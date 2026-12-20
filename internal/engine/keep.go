package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Keeping only recent logs (Options.Keep, --keep).
//
// Every Load ends by cutting what is older than the newest log less Keep
// (or now less Keep, when now is earlier), at a whole hour:
//   - the rows go from the tables, and from their summaries in the same
//     transaction (the summaries are per minute and per hour, so they still
//     add up);
//   - downloaded copies (sources with Mirror set: S3) from days before the
//     cut are deleted, and the S3 sync is not asked for those days again;
//   - files in the user's own folders are never touched. Their old rows
//     leave the cache, and the files table remembers them, so they are not
//     imported again.
//
// Where the cut is, and the newest log it was counted from, are kept in the
// meta table: the next run reads files from about there on (keepDates), and
// a longer Keep, or none, imports again the files whose rows were cut
// (untrim).

const (
	keepNewestKey = "keep:newest" // the newest log when the tables were last cut
	keepCutKey    = "keep:cutoff" // rows before this were dropped
	keepTimeFmt   = time.RFC3339Nano
)

// KeepCutoff is where a keep of d cuts: rows before it go. It counts back
// from newest, the newest log, or from now when that is earlier (or newest
// is unknown), and falls on a whole hour.
func KeepCutoff(newest, now time.Time, d time.Duration) time.Time {
	if newest.IsZero() || newest.After(now) {
		newest = now
	}
	return newest.Add(-d).UTC().Truncate(time.Hour)
}

// KeepFrom is the first day of files a keep of d reads: the cutoff's day,
// and the day before, for files that hold a few minutes past midnight.
func KeepFrom(newest, now time.Time, d time.Duration) time.Time {
	return keepFromDay(KeepCutoff(newest, now, d))
}

func keepFromDay(cut time.Time) time.Time {
	return cut.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
}

// keepState reads, once, where an earlier run cut the tables.
func (e *Engine) keepState(ctx context.Context) {
	if e.keepRead {
		return
	}
	e.keepRead = true
	if e.opts.Lazy || !e.tableExists(ctx, e.db, metaTable) {
		return
	}
	read := func(key string) time.Time {
		var v string
		_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = ?", key).Scan(&v)
		t, err := time.Parse(keepTimeFmt, v)
		if err != nil {
			return time.Time{}
		}
		return t.UTC()
	}
	e.keepNewest, e.keepCut = read(keepNewestKey), read(keepCutKey)
}

// keepDates is the range of files a Load reads: Options.Dates, from the
// keep's first day on when that is later. Until a load has counted the
// newest log (the first run with Keep), it is Options.Dates.
func (e *Engine) keepDates(ctx context.Context) DateRange {
	d := e.opts.Dates
	if e.opts.Keep <= 0 || e.opts.Lazy {
		return d
	}
	e.keepState(ctx)
	if e.keepNewest.IsZero() {
		return d
	}
	if from := KeepFrom(e.keepNewest, time.Now(), e.opts.Keep); d.Since.Before(from) {
		d.Since = from
	}
	return d
}

// untrim forgets the files whose rows an earlier cut may have dropped, when
// the cut is now earlier (a longer Keep) or gone (no Keep), so that the
// load imports them again in full. Those are the files from the old cut's
// day and the day after, back to the new first day, and every file whose
// path has no date. It runs in loadTables, before the files table is read.
func (e *Engine) untrim(ctx context.Context, byFormat map[string]*tableSet) error {
	e.keepState(ctx)
	old := e.keepCut
	if old.IsZero() {
		return nil
	}
	var from time.Time // the new first day; zero: every day
	if e.opts.Keep > 0 {
		cut := KeepCutoff(e.keepNewest, time.Now(), e.opts.Keep)
		if !cut.Before(old) {
			return nil
		}
		from = keepFromDay(cut)
	}
	last := old.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1)
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime, coalesce(format, 'alb') FROM "+filesTable)
	if err != nil {
		return err
	}
	var files []fileInfo
	for rows.Next() {
		var f fileInfo
		if err := rows.Scan(&f.path, &f.size, &f.mtime, &f.format); err != nil {
			rows.Close()
			return err
		}
		day, ok := PathDate(e.underSource(f.path))
		if !ok || (!day.After(last) && (from.IsZero() || !day.Before(from))) {
			files = append(files, f)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(files) > 0 {
		for _, t := range byFormat {
			if t.rollupKept {
				e.setRollup(t.name, false, false)
			}
		}
		if err := e.forget(ctx, files, byFormat); err != nil {
			return err
		}
	}
	if e.opts.Keep <= 0 {
		// Nothing is cut any more: forget the cut, so this happens once.
		if err := e.exec(ctx, "DELETE FROM "+metaTable+" WHERE key IN ('"+keepNewestKey+"', '"+keepCutKey+"')"); err != nil {
			return err
		}
		e.keepNewest, e.keepCut = time.Time{}, time.Time{}
	}
	return nil
}

// underSource is a file's path under the source it was found in (as
// DateRange.KeepPath reads it), or the path itself.
func (e *Engine) underSource(p string) string {
	s := filepath.ToSlash(p)
	for _, src := range e.byRoot {
		if strings.HasPrefix(s, src.root+"/") {
			return strings.TrimPrefix(s, src.root)
		}
	}
	return s
}

// trim cuts the tables at the keep's cutoff and deletes the downloaded
// copies from before it, filling in stats. It runs at the end of a load,
// before the summaries are brought up to date.
func (e *Engine) trim(ctx context.Context, tables []*tableSet, stats *LoadStats) error {
	if e.opts.Keep <= 0 || e.opts.Lazy {
		return nil
	}
	var newest time.Time
	for _, t := range tables {
		var m sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&m); err != nil {
			return err
		}
		if m.Valid && m.Time.After(newest) {
			newest = m.Time.UTC()
		}
	}
	if newest.IsZero() {
		return nil // no rows: nothing to count back from
	}
	cut := KeepCutoff(newest, time.Now(), e.opts.Keep)
	lit := tsLiteral(cut)
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var dropped int64
	for _, t := range tables {
		res, err := tx.ExecContext(ctx, "DELETE FROM "+t.name+" WHERE time < "+lit)
		if err != nil {
			return fmt.Errorf("dropping rows of %s from before %s: %w", t.name, FormatTime(cut, "TIMESTAMP"), err)
		}
		n, _ := res.RowsAffected()
		dropped += n
		// The summaries' minutes and hours before the cut hold only rows
		// before it, so they go whole and the rest still add up.
		for name, col := range map[string]string{
			rollupTable(t.name): "minute", rollhistTable(t.name): "minute",
			hourlyTable(t.name): "hour", hourhistTable(t.name): "hour",
		} {
			if !e.tableExists(ctx, tx, name) {
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+name+" WHERE "+col+" < "+lit); err != nil {
				return fmt.Errorf("dropping summaries of %s from before %s: %w", t.name, FormatTime(cut, "TIMESTAMP"), err)
			}
		}
	}
	for key, v := range map[string]time.Time{keepNewestKey: newest, keepCutKey: cut} {
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO "+metaTable+" VALUES (?, ?)", key, v.Format(keepTimeFmt)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	e.keepNewest, e.keepCut = newest, cut
	stats.KeptFrom, stats.RowsDropped = FormatTime(cut, "TIMESTAMP"), dropped
	if dropped > 0 && e.opts.DBPath != "" {
		// Writes the deletes out, so that the space they free is used
		// again rather than the file growing (it does not shrink).
		_ = e.exec(ctx, "CHECKPOINT")
	}
	// The downloads are looked through once a day of them is past keeping
	// (and on the first load), not on every check --follow makes.
	if from := keepFromDay(cut); !from.Equal(e.keepSwept) {
		stats.CopiesDeleted, stats.CopyBytesDeleted = e.deleteOldCopies(from)
		e.keepSwept = from
	}
	return nil
}

// deleteOldCopies deletes the log files from days before from in the
// sources local-athena downloaded (Mirror), and the folders that leaves
// empty. Only plain files with a date in their path, that the source reads,
// go; it works through each source's folder as an os.Root, so a link in it
// cannot lead outside. It reports how many files went and their size.
func (e *Engine) deleteOldCopies(from time.Time) (n int, bytes int64) {
	for _, s := range e.sources {
		if !s.mirror || !s.dir {
			continue
		}
		root, err := os.OpenRoot(s.path)
		if err != nil {
			continue
		}
		emptied := map[string]bool{}
		_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return nil
			case d.IsDir():
				if p != "." && strings.HasPrefix(d.Name(), ".") {
					return fs.SkipDir
				}
				return nil
			case !d.Type().IsRegular() || !IsLogFile(p) || !s.keeps(filepath.Join(s.path, filepath.FromSlash(p))):
				return nil
			}
			day, ok := PathDate("/" + p)
			if !ok || !day.Before(from) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if root.Remove(filepath.FromSlash(p)) == nil {
				n++
				bytes += info.Size()
				emptied[path.Dir(p)] = true
			}
			return nil
		})
		// Deepest first: a day's folder, then its month's, and so on, as
		// long as each is empty (Remove refuses a folder that is not).
		dirs := make([]string, 0, len(emptied))
		for d := range emptied {
			dirs = append(dirs, d)
		}
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
		gone := map[string]bool{}
		for _, d := range dirs {
			for ; d != "." && d != "/" && !gone[d]; d = path.Dir(d) {
				if err := root.Remove(filepath.FromSlash(d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					break
				}
				gone[d] = true
			}
		}
		root.Close()
	}
	return n, bytes
}
