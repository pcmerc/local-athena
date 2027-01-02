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
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// Downloads that aren't kept: the files local-athena fetched itself (from
// S3, and events from CloudWatch Logs) still hold what the rules of Hide
// mask, so once their rows are in the cache they are deleted.
//
//   - The files table says which ones went (gone). They count as there: their
//     rows stay, and Refresh is told not to fetch them again (Downloads).
//   - When the rules change, or a new version makes a table otherwise, their
//     rows aren't dropped with the rest. They are masked as they are, in the
//     tables (carry). What was hidden before stays hidden in them.
//   - Rebuild forgets them, and they are fetched anew.
//
// Another local-athena may be reading the same files: each says so while it
// does (filelock), and none are deleted meanwhile.

// Fetched says that local-athena brought a Source's files here.
type Fetched struct {
	// Dir is the folder whose lock says who uses the files: Path or one
	// above it.
	Dir string
	// Deleting, if set, is told before any of the files are deleted.
	Deleting func() error
}

// PartPrefix starts the name of a file that is being downloaded.
const PartPrefix = ".part-"

// goneCol is in the files table: the file was deleted once it was read.
const goneCol = "gone"

// filesColumns adds to an older version's files table what it lacks.
var filesColumns = []string{
	"ALTER TABLE " + filesTable + " ADD COLUMN IF NOT EXISTS format VARCHAR DEFAULT 'alb'",
	"ALTER TABLE " + filesTable + " ADD COLUMN IF NOT EXISTS " + goneCol + " BOOLEAN DEFAULT false",
}

// downloads is an Engine's part of it. Load's.
type downloads struct {
	// locks are the folders of the Fetched sources, while they are used; nil
	// for one that can't be locked, whose files are kept, as lockErr says.
	locks   map[string]*filelock.Lock
	lockErr error
	// goneNow are the files this Load reads the rows of from the cache, as
	// they were deleted.
	goneNow map[string]fileInfo
	// stand are, by source, the deleted files that Refresh last said are to
	// count.
	stand map[string]map[string]bool
}

// Downloads tells a Refresh what it needn't fetch.
type Downloads struct {
	e     *Engine
	read  map[string]int64 // the deleted files' sizes, by path
	fixed bool
}

type downloadsKey struct{}

// DownloadsOf is the Downloads in a Refresh's context; nil, which is one too,
// if there is none.
func DownloadsOf(ctx context.Context) *Downloads {
	d, _ := ctx.Value(downloadsKey{}).(*Downloads)
	return d
}

// Read reports whether the cache has the rows of the file at p, of size bytes
// (-1: any), which was deleted once they were read.
func (d *Downloads) Read(p string, size int64) bool {
	if d == nil {
		return false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	n, ok := d.read[abs]
	return ok && (size < 0 || n == size)
}

// Fixed reports whether the cache is a copy of one another local-athena has
// open, which may have read more since: a file that is neither here nor in
// this cache isn't lost.
func (d *Downloads) Fixed() bool { return d != nil && d.fixed }

// Stand says which deleted files of the source at path still count: the rows
// of others go, as what is in them is fetched anew.
func (d *Downloads) Stand(path string, files []string) {
	if d == nil {
		return
	}
	m := map[string]bool{}
	for _, f := range files {
		m[f] = true
	}
	d.e.stand[path] = m
}

// useDownloads says that this engine uses the Fetched sources' files, until
// the function it returns is called. With Lazy, it does until it is closed.
func (e *Engine) useDownloads() (func(), error) {
	if e.locks != nil {
		return func() {}, nil
	}
	e.locks, e.lockErr = map[string]*filelock.Lock{}, nil
	for _, s := range e.sources {
		if s.fetched == nil {
			continue
		}
		dir := s.fetched.Dir
		if _, ok := e.locks[dir]; ok {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		l, err := filelock.Use(dir, 30*time.Second)
		if err != nil {
			l, e.lockErr = nil, err
		}
		e.locks[dir] = l
	}
	if e.opts.Lazy {
		return func() {}, nil
	}
	return e.leaveDownloads, nil
}

func (e *Engine) leaveDownloads() {
	for _, l := range e.locks {
		l.Close()
	}
	e.locks = nil
}

// dropsDownloads reports whether files that were fetched are deleted once
// they are read.
func (e *Engine) dropsDownloads() bool {
	return !e.opts.KeepDownloads && !e.opts.SharedDownloads && !e.opts.KeepHold && e.opts.DBPath != "" && e.copied == nil && e.hide.Load().Active()
}

// Downloaded says what becomes of the files fetched from elsewhere once
// something is hidden, for the page to tell: "" when none are, "deleted"
// after they are read, "next" when that starts with the next run, or "kept".
func (e *Engine) Downloaded() string {
	switch {
	case !slices.ContainsFunc(e.sources, func(s *source) bool { return s.fetched != nil }):
		return ""
	case e.opts.KeepDownloads || e.opts.DBPath == "":
		return "kept"
	case e.opts.SharedDownloads:
		return "next"
	}
	return "deleted"
}

// goneFiles are the files whose rows the cache has though they were deleted.
func (e *Engine) goneFiles(ctx context.Context) (map[string]fileInfo, error) {
	gone := map[string]fileInfo{}
	if e.opts.Lazy || e.opts.Rebuild || e.opts.DBPath == "" || !e.tableExists(ctx, e.db, filesTable) {
		return gone, nil
	}
	for _, sql := range filesColumns {
		if err := e.exec(ctx, sql); err != nil {
			return nil, err
		}
	}
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime, coalesce(format, 'alb'), coalesce("+goneCol+", false) FROM "+filesTable)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var f fileInfo
		var went bool
		if err := rows.Scan(&f.path, &f.size, &f.mtime, &f.format, &went); err != nil {
			return nil, err
		}
		if !went && e.copied != nil {
			// The cache this is a copy of may have deleted it since.
			if src := e.sourceOf(f.path); src != nil && src.fetched != nil {
				_, err := os.Lstat(f.path)
				went = errors.Is(err, os.ErrNotExist)
			}
		}
		if went {
			gone[f.path] = f
		}
	}
	return gone, rows.Err()
}

// refresh runs Options.Refresh, telling it what the cache has.
func (e *Engine) refresh(ctx context.Context, dates DateRange, gone map[string]fileInfo) error {
	if e.opts.Refresh == nil {
		return nil
	}
	d := &Downloads{e: e, read: map[string]int64{}, fixed: e.copied != nil}
	for p, f := range gone {
		d.read[p] = f.size
	}
	// The rows of some were cut by a --keep that is longer now.
	cut, _, err := e.cutFiles(ctx)
	if err != nil {
		return err
	}
	for _, f := range cut {
		delete(d.read, f.path)
	}
	return e.opts.Refresh(context.WithValue(ctx, downloadsKey{}, d), dates)
}

// addGone adds the deleted files that this load would read to groups.
func (e *Engine) addGone(gone map[string]fileInfo, seen map[string]bool, dates DateRange, groups map[*logformat.Format][]string) {
	e.goneNow = map[string]fileInfo{}
	forced := logformat.ByName(e.opts.Format)
	for p, f := range gone {
		src, kind := e.sourceOf(p), logformat.ByName(f.format)
		if seen[p] || src == nil || src.fetched == nil || !src.keeps(p) || kind == nil || forced != nil && kind != forced ||
			!dates.KeepPath(strings.TrimPrefix(filepath.ToSlash(p), src.root)) {
			continue // here again, or not this load's: its rows go, as any file's
		}
		if stand := e.stand[src.path]; stand != nil && !stand[p] {
			continue
		}
		e.goneNow[p] = f
		groups[kind] = append(groups[kind], p)
	}
}

// removeRead deletes the fetched files whose rows are in the tables, and those
// no Load would read, as they are of other days. What couldn't be read stays:
// it would only be fetched again.
func (e *Engine) removeRead(ctx context.Context, dates DateRange, stats *LoadStats) error {
	if !e.dropsDownloads() {
		return nil
	}
	have := map[string]fileInfo{}
	rows, err := e.db.QueryContext(ctx, "SELECT path, size, mtime FROM "+filesTable)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f fileInfo
		if err := rows.Scan(&f.path, &f.size, &f.mtime); err != nil {
			rows.Close()
			return err
		}
		have[f.path] = f
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var problem error
	for _, src := range e.sources {
		if src.fetched == nil || !src.dir {
			continue
		}
		l := e.locks[src.fetched.Dir]
		if l == nil {
			problem = e.lockErr
			continue
		}
		ok, err := l.Alone(func() error { return e.removeFrom(ctx, src, dates, have, stats) })
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			problem = err
		case !ok:
			problem = errors.New("another local-athena is reading them")
		}
	}
	if problem != nil {
		stats.DownloadsLeft = e.hideError(problem).Error()
	}
	return nil
}

func (e *Engine) removeFrom(ctx context.Context, src *source, dates DateRange, have map[string]fileInfo, stats *LoadStats) error {
	root, err := os.OpenRoot(src.path)
	if err != nil {
		return err
	}
	defer root.Close()
	var read, other []fileInfo // by their path under root
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			if p == "." {
				return err
			}
			return nil
		case p != "." && strings.HasPrefix(d.Name(), "."):
			if d.IsDir() {
				return fs.SkipDir
			}
			if strings.HasPrefix(d.Name(), PartPrefix) && d.Type().IsRegular() {
				other = append(other, fileInfo{path: p}) // nobody else is here, so nobody writes it
			}
			return nil
		case !d.Type().IsRegular():
			return nil
		}
		full := filepath.Join(src.path, filepath.FromSlash(p))
		fi, err := d.Info()
		if err != nil || e.sourceOf(full) != src {
			return nil
		}
		f, ok := have[full]
		switch {
		case ok && f.size == fi.Size() && f.mtime == fi.ModTime().UnixNano():
			read = append(read, fileInfo{path: p, size: f.size})
		case !ok && !dates.KeepPath("/"+p) || !src.keeps(full):
			other = append(other, fileInfo{path: p, size: fi.Size()})
		default:
			stats.DownloadsUnread++
		}
		return nil
	})
	if err != nil || len(read)+len(other) == 0 {
		return err
	}
	if src.fetched.Deleting != nil {
		if err := src.fetched.Deleting(); err != nil {
			return err
		}
	}
	// The cache first: a file that is gone though it doesn't say so is
	// fetched again, and one that is there though it does is deleted yet.
	if err := e.noteGone(ctx, src, read); err != nil {
		return err
	}
	emptied := map[string]bool{}
	defer func() { removeEmptied(root, emptied) }()
	var failed error
	for _, f := range append(read, other...) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := root.Remove(filepath.FromSlash(f.path)); err != nil {
			failed = err
			continue
		}
		emptied[path.Dir(f.path)] = true
		stats.DownloadsDeleted++
		stats.DownloadBytesDeleted += f.size
	}
	return failed
}

// noteGone writes down that files, by their path under src's, are deleted.
func (e *Engine) noteGone(ctx context.Context, src *source, files []fileInfo) error {
	if len(files) == 0 {
		return nil
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := txExec(ctx, tx, "CREATE OR REPLACE TEMP TABLE _gone (path VARCHAR)"); err != nil {
		return err
	}
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, "INSERT INTO _gone VALUES (?)", filepath.Join(src.path, filepath.FromSlash(f.path))); err != nil {
			return err
		}
	}
	if err := txExec(ctx, tx, "UPDATE "+filesTable+" SET "+goneCol+" = true WHERE path IN (SELECT path FROM _gone)", "DROP TABLE _gone"); err != nil {
		return err
	}
	return tx.Commit()
}

// removeEmptied removes the folders in emptied, and those above them, as long
// as each is empty.
func removeEmptied(root *os.Root, emptied map[string]bool) {
	// Deepest first: a day's folder, then its month's, and so on (Remove
	// refuses a folder that is not empty).
	dirs := make([]string, 0, len(emptied))
	for d := range emptied {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	gone := map[string]bool{}
	for _, d := range dirs {
		for ; d != "." && d != "/" && !gone[d]; d = path.Dir(d) {
			if err := root.Remove(filepath.FromSlash(d)); err != nil && !errors.Is(err, os.ErrNotExist) {
				break
			}
			gone[d] = true
		}
	}
}

// carryTable is what rows are in while they move to a new table.
const carryTable = "_local_athena_carry"

// carry makes a format's two tables anew, in tx, with only the rows of files,
// in the columns this version has and masked by the rules there are now.
// Columns the old tables lack are empty in them.
func (e *Engine) carry(ctx context.Context, tx *sql.Tx, f *logformat.Format, table string, files []fileInfo) error {
	if err := txExec(ctx, tx, "CREATE OR REPLACE TEMP TABLE _carry (source VARCHAR)"); err != nil {
		return err
	}
	for _, file := range files {
		if _, err := tx.ExecContext(ctx, "INSERT INTO _carry VALUES (?)", e.sourceFor(file.path)); err != nil {
			return err
		}
	}
	all := "SELECT * FROM " + carryTable
	parse, unparsed := e.hideSQL(f, all, all, false)
	if r := e.hide.Load(); hasRecords(f, r) {
		parse = withMade(f, hideParsed(f, all, r, true), false)
	}
	for _, t := range []struct{ name, empty, read string }{
		{table, e.tableSQL(f), parse},
		{table + "_unparsed", f.UnparsedSQL(emptyLines, "filename"), unparsed},
	} {
		stmts := []string{"CREATE OR REPLACE TABLE " + carryTable + " AS " + t.empty}
		if e.tableExists(ctx, tx, t.name) {
			had, err := parquetColumns(ctx, tx, t.name)
			if err != nil {
				return err
			}
			has, err := parquetColumns(ctx, tx, "("+t.empty+")")
			if err != nil {
				return err
			}
			types := map[string]string{}
			for _, c := range had {
				types[strings.ToLower(c.Name)] = c.Type
			}
			var cols []string
			for _, c := range has {
				name := alb.SQLIdent(c.Name)
				switch old, ok := types[strings.ToLower(c.Name)]; {
				case !ok:
				case old == c.Type:
					cols = append(cols, name)
				default:
					// Another version's: as far as it can be read as this one's.
					cast := "TRY_CAST(" + name + " AS " + c.Type + ")"
					if _, err := parquetColumns(ctx, e.db, "(SELECT "+cast+" FROM (SELECT CAST(NULL AS "+old+") AS "+name+"))"); err == nil {
						cols = append(cols, cast+" AS "+name)
					}
				}
			}
			if len(cols) > 0 {
				stmts = append(stmts, "INSERT INTO "+carryTable+" BY NAME SELECT "+strings.Join(cols, ", ")+" FROM "+t.name+" WHERE source_file IN (SELECT source FROM _carry)")
			}
		}
		stmts = append(stmts, "DROP TABLE IF EXISTS "+t.name, "CREATE TABLE "+t.name+" AS "+t.read, "DROP TABLE "+carryTable)
		if err := txExec(ctx, tx, stmts...); err != nil {
			return err
		}
	}
	return txExec(ctx, tx, "DROP TABLE _carry",
		"INSERT OR REPLACE INTO "+metaTable+" VALUES ("+logformat.SQLString(metaKey(f))+", "+logformat.SQLString(e.layout(f))+")")
}

func txExec(ctx context.Context, tx *sql.Tx, stmts ...string) error {
	for _, s := range stmts {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// carryHidden is what dropShown does when some files are gone: the tables are
// made anew with only those files' rows, masked. All at once, so that a
// crash leaves the tables as they were, to be made anew at the next start.
func (e *Engine) carryHidden(ctx context.Context, gone map[string]fileInfo) error {
	byFormat := map[string][]fileInfo{}
	for _, f := range gone {
		byFormat[f.format] = append(byFormat[f.format], f)
	}
	ours, _, err := e.cacheTables(ctx)
	if err != nil {
		return err
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// carry notes the layouts of the tables it makes.
	if err := txExec(ctx, tx, "DELETE FROM "+metaTable+" WHERE key LIKE 'layout%' OR key LIKE 'rollup:%'",
		"DELETE FROM "+filesTable+" WHERE NOT coalesce("+goneCol+", false)"); err != nil {
		return err
	}
	made := map[string]bool{}
	for name, files := range byFormat {
		f := logformat.ByName(name)
		if f == nil {
			continue
		}
		table := f.Table
		if t := e.opts.Table; t != "" && !e.tableExists(ctx, tx, table) {
			table = t // --table names the only one there is
		}
		if err := e.carry(ctx, tx, f, table, files); err != nil {
			return fmt.Errorf("hiding more in the %s table: %w", table, err)
		}
		made[table], made[table+"_unparsed"] = true, true
	}
	for _, name := range ours {
		if !made[name] {
			if err := txExec(ctx, tx, "DROP TABLE IF EXISTS "+alb.SQLIdent(name)); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// anyGone reports whether the cache has rows of files that were deleted.
func (e *Engine) anyGone(ctx context.Context) bool {
	gone, err := e.goneFiles(ctx)
	return err == nil && len(gone) > 0
}

// carryOver makes t's tables anew for this version with the rows of the files
// that were deleted, and forgets its other files, to be read again. With no
// such files it does nothing, and reports false: the tables are dropped.
func (e *Engine) carryOver(ctx context.Context, t *tableSet) (bool, error) {
	var files []fileInfo
	for _, f := range e.goneNow {
		if f.format == t.format.Name {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return false, nil
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := e.carry(ctx, tx, t.format, t.name, files); err != nil {
		return false, err
	}
	if err := txExec(ctx, tx, "DELETE FROM "+filesTable+" WHERE NOT coalesce("+goneCol+", false) AND coalesce(format, 'alb') = "+logformat.SQLString(t.format.Name)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
