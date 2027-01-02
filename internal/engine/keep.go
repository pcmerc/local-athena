package engine

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Keeping only recent logs (Options.Keep and Options.KeepBytes, --keep).
//
// Every Load ends by cutting the logs, at a whole hour:
//   - with Keep, what is older than the newest log less Keep (or now less
//     Keep, when now is earlier);
//   - with KeepBytes, once the logs take more than that many bytes, what
//     does not fit in a little less (1/keepSlack less), counting the
//     newest hours first: the cache file's used space, shared out over the
//     rows by hour, and the downloaded copies the cut leaves, by day;
//   - with both, the later of the two cuts.
//
// Then:
//   - the rows go from the tables, and from their summaries in the same
//     transaction (the summaries are per minute and per hour, so they still
//     add up);
//   - downloaded copies (sources with Mirror set: S3) from days before the
//     cut are deleted, and the S3 sync is not asked for those days again;
//   - files in the user's own folders are never touched. Their old rows
//     leave the cache, and the files table remembers them, so they are not
//     imported again.
//
// Where the cut is, the newest log it was counted from, the size limit and
// where it alone cut are kept in the meta table: the next run reads files
// from about there on (keepDates), and a longer Keep, a larger limit, or
// none, imports again the files whose rows were cut (untrim).

const (
	keepNewestKey  = "keep:newest"  // the newest log when the tables were last cut
	keepCutKey     = "keep:cutoff"  // rows before this were dropped
	keepSizeKey    = "keep:size"    // the size limit then, in bytes
	keepSizeCutKey = "keep:sizecut" // where the size limit alone cut
	keepTimeFmt    = time.RFC3339Nano
	// A size limit, once over, cuts to 1/keepSlack under it.
	keepSlack = 32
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

// KeepDays picks, from the bytes of log files there are for each day, the
// first day of the newest days that together take no more than limit:
// what a size limit can keep of them at most, since the copies count
// towards it. The newest day is always picked. Zero: every day fits.
func KeepDays(bytes map[time.Time]int64, limit int64) time.Time {
	days := make([]time.Time, 0, len(bytes))
	for d := range bytes {
		days = append(days, d)
	}
	sort.Slice(days, func(i, j int) bool { return days[i].After(days[j]) })
	var sum int64
	for i, d := range days {
		sum += bytes[d]
		if sum > limit && i > 0 {
			return days[i-1]
		}
	}
	return time.Time{}
}

// keeping says whether the logs are cut at all.
func (e *Engine) keeping() bool {
	return (e.opts.Keep > 0 || e.opts.KeepBytes > 0) && !e.opts.Lazy && !e.opts.KeepHold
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
	read := func(key string) string {
		var v string
		_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = ?", key).Scan(&v)
		return v
	}
	at := func(key string) time.Time {
		t, err := time.Parse(keepTimeFmt, read(key))
		if err != nil {
			return time.Time{}
		}
		return t.UTC()
	}
	e.keepNewest, e.keepCut, e.keepSizeCut = at(keepNewestKey), at(keepCutKey), at(keepSizeCutKey)
	if n, err := strconv.ParseInt(read(keepSizeKey), 10, 64); err == nil && n > 0 {
		e.keepSize = n
	}
}

// keepBound is the earliest the next cut can fall, from what the last one
// found: the age's cut counted from the newest log then (logs only get
// newer), and, while the size limit is no larger than then, where it alone
// cut (rows are only added after it). Zero: there is no telling, and every
// day is read.
func (e *Engine) keepBound(now time.Time) time.Time {
	var b time.Time
	if e.opts.Keep > 0 && !e.keepNewest.IsZero() {
		b = KeepCutoff(e.keepNewest, now, e.opts.Keep)
	}
	if e.opts.KeepBytes > 0 && e.keepSize > 0 && e.opts.KeepBytes <= e.keepSize && e.keepSizeCut.After(b) {
		b = e.keepSizeCut
	}
	return b
}

// keepDates is the range of files a Load reads: Options.Dates, from the
// keep's first day on when that is later. Until a load has cut the tables
// (the first run with a keep), it is Options.Dates.
func (e *Engine) keepDates(ctx context.Context) DateRange {
	d := e.opts.Dates
	if e.opts.KeepHold && !e.opts.Lazy {
		// The days the cut left, as it left them: no day it kept goes, and
		// none it cut comes back.
		e.keepState(ctx)
		if !e.keepCut.IsZero() {
			if from := keepFromDay(e.keepCut); d.Since.Before(from) {
				d.Since = from
			}
		}
		return d
	}
	if !e.keeping() {
		return d
	}
	e.keepState(ctx)
	if b := e.keepBound(time.Now()); !b.IsZero() {
		if from := keepFromDay(b); d.Since.Before(from) {
			d.Since = from
		}
	}
	return d
}

// untrim forgets the files whose rows an earlier cut may have dropped, when
// the cut may now be earlier (a longer Keep, a larger KeepBytes) or gone
// (no keep), so that the load imports them again in full. Those are the
// files from the old cut's day and the day after, back to the new first
// day, and every file whose path has no date. It runs in loadTables,
// before the files table is read.
func (e *Engine) untrim(ctx context.Context, byFormat map[string]*tableSet) error {
	files, longer, err := e.cutFiles(ctx)
	if err != nil || !longer {
		return err
	}
	// Those that were deleted once read, and couldn't be fetched again, stay
	// as they were cut.
	files = slices.DeleteFunc(files, func(f fileInfo) bool { _, ok := e.goneNow[f.path]; return ok })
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
	e.keepSized = false
	if !e.keeping() {
		// Nothing is cut any more: forget the cut, so this happens once.
		if err := e.exec(ctx, "DELETE FROM "+metaTable+" WHERE key IN ('"+keepNewestKey+"', '"+keepCutKey+"', '"+keepSizeKey+"', '"+keepSizeCutKey+"')"); err != nil {
			return err
		}
		e.keepNewest, e.keepCut, e.keepSizeCut, e.keepSize = time.Time{}, time.Time{}, time.Time{}, 0
	}
	return nil
}

// cutFiles are the files that untrim forgets, and whether the cut may be
// earlier than it was, or gone, at all.
func (e *Engine) cutFiles(ctx context.Context) (files []fileInfo, longer bool, err error) {
	if e.opts.KeepHold || e.opts.Lazy {
		return nil, false, nil
	}
	e.keepState(ctx)
	old := e.keepCut
	if old.IsZero() || !e.tableExists(ctx, e.db, filesTable) {
		return nil, false, nil
	}
	var from time.Time // the new first day; zero: every day
	if e.keeping() {
		if b := e.keepBound(time.Now()); !b.IsZero() {
			if !b.Before(old) {
				return nil, false, nil
			}
			from = keepFromDay(b)
		}
	}
	last := old.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1)
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime, coalesce(format, 'alb') FROM "+filesTable)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var f fileInfo
		if err := rows.Scan(&f.path, &f.size, &f.mtime, &f.format); err != nil {
			return nil, false, err
		}
		day, ok := PathDate(e.underSource(f.path))
		if !ok || (!day.After(last) && (from.IsZero() || !day.Before(from))) {
			files = append(files, f)
		}
	}
	return files, true, rows.Err()
}

// underSource is a file's path under the source it was found in (as
// DateRange.KeepPath reads it), or the path itself.
func (e *Engine) underSource(p string) string {
	if src := e.sourceOf(p); src != nil {
		return strings.TrimPrefix(filepath.ToSlash(p), src.root)
	}
	return filepath.ToSlash(p)
}

// sourceOf is the source a file was found in, or nil.
func (e *Engine) sourceOf(p string) *source {
	s := filepath.ToSlash(p)
	for _, src := range e.byRoot {
		if strings.HasPrefix(s, src.root+"/") {
			return src
		}
	}
	return nil
}

// trim cuts the tables at the keep's cutoff and deletes the downloaded
// copies from before it, filling in stats. It runs at the end of a load,
// before the summaries are brought up to date.
func (e *Engine) trim(ctx context.Context, tables []*tableSet, stats *LoadStats) error {
	if !e.keeping() {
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
	var cut time.Time // zero: nothing is cut
	if e.opts.Keep > 0 {
		cut = KeepCutoff(newest, time.Now(), e.opts.Keep)
	}
	var sizes *keepSizes
	if e.opts.KeepBytes > 0 {
		// Measured again when rows came in (not when files only went:
		// that takes no more room), the limit changed, or the process is
		// new. A cut's deletes free their room at the next checkpoint
		// once a table spans a few row groups (122,880 rows each), as
		// tables of a size worth limiting do; until then the cache file's
		// room is shared out over fewer rows, and the next measure cuts a
		// little more.
		if stats.FilesLoadedNow > 0 || !e.keepSized || e.keepSize != e.opts.KeepBytes {
			s, err := e.measureKeep(ctx, tables)
			if err != nil {
				return err
			}
			sizes = s
			limit := e.opts.KeepBytes
			// What was cut stays cut while the limit is no larger: the
			// rows left fit, being what fit then. (A larger limit has
			// untrim import them again, and the fit starts afresh.)
			var sc time.Time
			if e.keepSize > 0 && limit <= e.keepSize {
				sc = e.keepSizeCut
			}
			if s.kept(sc) > limit {
				// Over: cut to a little under the limit, so that the logs
				// coming in do not have every check cut again, and a cut
				// drops whole row groups more often.
				sc, _ = s.fit(limit - limit/keepSlack)
			}
			e.keepSizeCut, e.keepOver, e.keepSized = sc, s.kept(sc) > limit, true
		}
		if e.keepSizeCut.After(cut) {
			cut = e.keepSizeCut
		}
	} else {
		e.keepSizeCut, e.keepSized = time.Time{}, false
	}
	var dropped int64
	if !cut.IsZero() {
		lit := tsLiteral(cut)
		e.record.write.Lock() // a day being written would be a conflict
		defer e.record.write.Unlock()
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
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
			// So do the days of who was flagged, and of who opened how many records.
			for _, name := range []string{recordTable, recordDaysTable, openedTable, openedDaysTable} {
				if _, err := tx.ExecContext(ctx, "DELETE FROM "+name+" WHERE src = "+quote(t.name)+" AND day < CAST("+lit+" AS DATE)"); err != nil {
					return fmt.Errorf("dropping what is kept of the days before %s: %w", FormatTime(cut, "TIMESTAMP"), err)
				}
			}
		}
		if err := e.keepMeta(ctx, tx, newest, cut); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	} else if err := e.keepMeta(ctx, e.db, newest, cut); err != nil {
		return err
	}
	e.keepNewest, e.keepCut, e.keepSize = newest, cut, e.opts.KeepBytes
	stats.RowsDropped = dropped
	if !cut.IsZero() {
		stats.KeptFrom = FormatTime(cut, "TIMESTAMP")
	}
	if dropped > 0 && e.opts.DBPath != "" {
		// Writes the deletes out, so that the space they free is used
		// again rather than the file growing (it does not shrink).
		_ = e.exec(ctx, "CHECKPOINT")
	}
	// The downloads are looked through once a day of them is past keeping
	// (and on the first load), not on every check --follow makes.
	if from := keepFromDay(cut); !cut.IsZero() && !from.Equal(e.keepSwept) {
		stats.CopiesDeleted, stats.CopyBytesDeleted = e.oldCopies(from, true)
		e.keepSwept = from
	}
	if e.opts.KeepBytes > 0 {
		switch {
		case sizes != nil:
			e.keptBytes = sizes.kept(cut)
		case dropped > 0:
			// The age cut moved on: the next load measures again.
			e.keepSized = false
		}
		stats.KeptBytes, stats.KeepOver = e.keptBytes, e.keepOver
	}
	return nil
}

// keepMeta writes down where the tables were cut, in tx or the database.
// A zero cut (nothing cut) and no size limit leave their keys out.
func (e *Engine) keepMeta(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, newest, cut time.Time) error {
	set := map[string]string{keepNewestKey: newest.Format(keepTimeFmt)}
	if !cut.IsZero() {
		set[keepCutKey] = cut.Format(keepTimeFmt)
	}
	if e.opts.KeepBytes > 0 {
		set[keepSizeKey] = strconv.FormatInt(e.opts.KeepBytes, 10)
		if !e.keepSizeCut.IsZero() {
			set[keepSizeCutKey] = e.keepSizeCut.Format(keepTimeFmt)
		}
	}
	for _, key := range []string{keepNewestKey, keepCutKey, keepSizeKey, keepSizeCutKey} {
		var err error
		if v, ok := set[key]; ok {
			_, err = db.ExecContext(ctx, "INSERT OR REPLACE INTO "+metaTable+" VALUES (?, ?)", key, v)
		} else {
			_, err = db.ExecContext(ctx, "DELETE FROM "+metaTable+" WHERE key = ?", key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// keepSizes is what the logs take, for a size limit to be fitted to.
type keepSizes struct {
	perRow  float64     // the cache file's used bytes, shared out over the rows
	hours   []time.Time // the hours with rows, newest first
	rows    []int64     // rows in each of hours
	undated int64       // rows with no time, never cut
	days    []time.Time // the days with downloaded copies, newest first
	copies  []int64     // bytes of copies on each of days
	fixed   int64       // bytes of copies with no date in their path, never deleted
}

// measureKeep reads what the logs take: the cache file's used space (after
// writing out what the load added), the rows per hour of every table, and
// the downloaded copies per day, from the files table.
func (e *Engine) measureKeep(ctx context.Context, tables []*tableSet) (*keepSizes, error) {
	var used int64
	if e.opts.DBPath != "" {
		_ = e.exec(ctx, "CHECKPOINT")
		if err := e.db.QueryRowContext(ctx, "SELECT coalesce(sum(used_blocks * block_size), 0) FROM pragma_database_size() WHERE database_name = current_database()").Scan(&used); err != nil {
			return nil, fmt.Errorf("reading the cache file's size: %w", err)
		}
	}
	s := &keepSizes{}
	byHour := map[time.Time]int64{}
	var total int64
	for _, t := range tables {
		rows, err := e.db.QueryContext(ctx, "SELECT date_trunc('hour', time), count(*) FROM "+t.name+" GROUP BY 1")
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var h sql.NullTime
			var n int64
			if err := rows.Scan(&h, &n); err != nil {
				rows.Close()
				return nil, err
			}
			total += n
			if h.Valid {
				byHour[h.Time.UTC()] += n
			} else {
				s.undated += n
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if total > 0 {
		s.perRow = float64(used) / float64(total)
	}
	s.hours, s.rows = newestFirst(byHour)

	byDay := map[time.Time]int64{}
	rows, err := e.db.QueryContext(ctx, "SELECT path, size FROM "+filesTable+" WHERE NOT coalesce("+goneCol+", false)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		var size int64
		if err := rows.Scan(&p, &size); err != nil {
			return nil, err
		}
		src := e.sourceOf(p)
		if src == nil || !src.mirror {
			continue
		}
		if day, ok := PathDate(e.underSource(p)); ok {
			byDay[day] += size
		} else {
			s.fixed += size
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.days, s.copies = newestFirst(byDay)
	return s, nil
}

// newestFirst lists a map's times, the latest first, with their values.
func newestFirst(m map[time.Time]int64) ([]time.Time, []int64) {
	ts := make([]time.Time, 0, len(m))
	for t := range m {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].After(ts[j]) })
	ns := make([]int64, len(ts))
	for i, t := range ts {
		ns[i] = m[t]
	}
	return ts, ns
}

// kept is about how much the logs take once cut at cut (zero: not cut):
// the rows from cut on, and the copies from the day before its day on.
func (s *keepSizes) kept(cut time.Time) int64 {
	rows := s.undated
	for i, h := range s.hours {
		if !cut.IsZero() && h.Before(cut) {
			break
		}
		rows += s.rows[i]
	}
	b := int64(float64(rows)*s.perRow) + s.fixed
	from := keepFromDay(cut)
	for i, d := range s.days {
		if !cut.IsZero() && d.Before(from) {
			break
		}
		b += s.copies[i]
	}
	return b
}

// fit is the earliest hour to cut at so that what is kept takes no more
// than limit: zero when everything fits. The newest hour is always kept,
// and over says it alone takes more.
func (s *keepSizes) fit(limit int64) (cut time.Time, over bool) {
	if len(s.hours) == 0 || s.kept(time.Time{}) <= limit {
		return time.Time{}, false
	}
	// What is kept only grows as the cut moves back, so the earliest hour
	// that fits is the one before the first, counting back, that does not.
	rows := s.undated
	copies, next := s.fixed, 0 // the copies from the days counted so far
	for i, h := range s.hours {
		rows += s.rows[i]
		from := keepFromDay(h)
		for ; next < len(s.days) && !s.days[next].Before(from); next++ {
			copies += s.copies[next]
		}
		if int64(float64(rows)*s.perRow)+copies > limit {
			if i == 0 {
				return h, true
			}
			return s.hours[i-1], false
		}
	}
	// The rows all fit, and the copies from before their first day do not.
	return s.hours[len(s.hours)-1], false
}

// oldCopies finds the log files from days before from in the sources
// local-athena downloaded (Mirror) and, with remove, deletes them and the
// folders that leaves empty. Only plain files with a date in their path,
// that the source reads, count; it works through each source's folder as
// an os.Root, so a link in it cannot lead outside. It reports how many
// files there were (with remove: that went) and their size.
func (e *Engine) oldCopies(from time.Time, remove bool) (n int, bytes int64) {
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
			if !remove {
				n++
				bytes += info.Size()
				return nil
			}
			if root.Remove(filepath.FromSlash(p)) == nil {
				n++
				bytes += info.Size()
				emptied[path.Dir(p)] = true
			}
			return nil
		})
		removeEmptied(root, emptied)
		root.Close()
	}
	return n, bytes
}
