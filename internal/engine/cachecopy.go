package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/cache"
)

// DuckDB lets one process at a time open a database it may write to. A run
// that only reads what is there, such as the report command while the web UI
// is open, works on a copy of the cache instead (Options.CopyDir): it opens
// that, brings it up to date with the log files as any run does, and removes
// it when it ends. The other process is never asked for anything.
//
// The files are copied while the other process has them open, so the copy is
// only used if nothing was written to them meanwhile. It is then what the
// disk would hold had that process been killed at that moment, which DuckDB
// is made to open.

// copyStep is how much is copied between looks at whether the files changed.
const copyStep = 64 << 20

// copyFor bounds how long a copy waits for a cache that is being written to
// all the time, by an import say. Shorter in tests.
var copyFor = 30 * time.Second

// CacheCopy says that an engine reads a copy of the cache, and why.
type CacheCopy struct {
	Path  string // the copy
	Bytes int64  // how much was copied; 0 when it starts empty
	// Fresh says why the logs are read again instead: "" for a copy.
	Fresh string
}

// inUseError is what opening a cache another process has open gives.
type inUseError struct{ error }

func (e inUseError) Unwrap() error { return e.error }

// CacheCopy is the copy of the cache this engine reads, or nil when it has
// the cache itself.
func (e *Engine) CacheCopy() *CacheCopy { return e.copied }

// openCopy opens an engine on a copy of the cache at opts.DBPath, which
// another process has open.
func openCopy(opts Options) (*Engine, error) {
	if err := os.MkdirAll(opts.CopyDir, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(opts.CopyDir, cache.CopyPrefix+"*") // 0700
	if err != nil {
		return nil, fmt.Errorf("copying the cache, which another local-athena has open: %w", err)
	}
	from := opts.DBPath
	// The file keeps its name: DuckDB names the database after it.
	c := &CacheCopy{Path: filepath.Join(dir, filepath.Base(from))}
	opts.DBPath = c.Path
	opts.LeavePlain = true // it is the other's to take over
	e, err := func() (*Engine, error) {
		if opts.Rebuild {
			c.Fresh = "--rebuild"
			return openHiding(opts)
		}
		n, err := copyDatabase(context.Background(), from, c.Path, copyFor)
		if err == nil {
			c.Bytes = n
			e, err := openHiding(opts)
			if err == nil || !damaged(err) {
				return e, err
			}
			c.Bytes, c.Fresh = 0, "the copy could not be opened"
		} else if errors.Is(err, errChanging) {
			c.Fresh = "it is being written to"
		} else if fileInUse(err) {
			c.Fresh = "this system does not let two programs read it"
		} else {
			return nil, fmt.Errorf("another local-athena has the cache %s open, and copying it failed: %w\n\nClose the other one, or pass --db with another path or --no-cache", from, err)
		}
		if err := removeDatabase(c.Path); err != nil {
			return nil, err
		}
		return openHiding(opts)
	}()
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	e.copied, e.copyDir = c, dir
	return e, nil
}

var errChanging = errors.New("another program is writing to the cache")

// damaged is whether err is DuckDB's for a file that isn't whole: only a
// copy that went wrong unnoticed gives it.
func damaged(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "corrupt") || strings.Contains(m, "checksum") ||
		strings.Contains(m, "does not match database file") || strings.Contains(m, "not a valid duckdb database")
}

// databaseFiles are a DuckDB database and what it keeps next to it: the
// write-ahead log, the one it writes during a checkpoint, and the one it
// makes when it recovers.
func databaseFiles(db string) []string {
	return []string{db, db + ".wal", db + ".wal.checkpoint", db + ".wal.recovery"}
}

func removeDatabase(db string) error {
	for _, p := range databaseFiles(db) {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// fileState is what tells whether a file was written to.
type fileState struct {
	fi fs.FileInfo // nil when there is none
}

func databaseState(db string) ([]fileState, error) {
	var out []fileState
	for _, p := range databaseFiles(db) {
		fi, err := os.Stat(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err != nil {
			fi = nil
		}
		out = append(out, fileState{fi})
	}
	return out, nil
}

func sameState(a, b []fileState) bool {
	for i := range a {
		x, y := a[i].fi, b[i].fi
		if (x == nil) != (y == nil) {
			return false
		}
		if x != nil && (!os.SameFile(x, y) || x.Size() != y.Size() || !x.ModTime().Equal(y.ModTime())) {
			return false
		}
	}
	return true
}

// settled is whether the files were last written to long enough ago for a
// write from now on to show in their times.
func settled(state []fileState, now time.Time) bool {
	for _, s := range state {
		if s.fi == nil {
			continue
		}
		t, tick := s.fi.ModTime(), 250*time.Millisecond
		if t.Nanosecond() == 0 { // a file system that keeps seconds only
			tick = 2100 * time.Millisecond
		}
		if age := now.Sub(t); age >= 0 && age < tick {
			return false
		}
	}
	return true
}

// copyDatabase copies the DuckDB database from, which another process has
// open, to to, and returns how much it copied. It starts over when the
// other process writes meanwhile, and gives up with errChanging after
// patience.
func copyDatabase(ctx context.Context, from, to string, patience time.Duration) (int64, error) {
	stop := time.Now().Add(patience)
	for {
		before, err := databaseState(from)
		if err != nil {
			return 0, err
		}
		if before[0].fi == nil {
			return 0, &fs.PathError{Op: "copy", Path: from, Err: fs.ErrNotExist}
		}
		if settled(before, time.Now()) {
			unchanged := func() (bool, error) {
				now, err := databaseState(from)
				return err == nil && sameState(before, now), err
			}
			n, ok, err := copyFiles(ctx, from, to, before, unchanged)
			if err != nil {
				return 0, err
			}
			if ok {
				return n, nil
			}
		}
		if time.Now().After(stop) {
			return 0, errChanging
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// copyFiles copies the files that are there, and says whether all of them
// were as they are when it ended.
func copyFiles(ctx context.Context, from, to string, state []fileState, unchanged func() (bool, error)) (total int64, ok bool, err error) {
	if err := removeDatabase(to); err != nil {
		return 0, false, err
	}
	dst := databaseFiles(to)
	for i, p := range databaseFiles(from) {
		if state[i].fi == nil {
			continue
		}
		n, ok, err := copyFile(ctx, p, dst[i], unchanged)
		if errors.Is(err, fs.ErrNotExist) {
			return 0, false, nil // it went meanwhile
		}
		if err != nil || !ok {
			return 0, false, err
		}
		total += n
	}
	ok, err = unchanged()
	return total, ok, err
}

func copyFile(ctx context.Context, from, to string, unchanged func() (bool, error)) (int64, bool, error) {
	in, err := os.Open(from)
	if err != nil {
		return 0, false, err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, false, err
	}
	defer out.Close()
	var total int64
	for {
		// Between files, Linux copies in the kernel, sharing the blocks
		// where the file system can.
		n, err := io.CopyN(out, in, copyStep)
		total += n
		if err == io.EOF {
			return total, true, out.Close()
		}
		if err != nil {
			return 0, false, err
		}
		if err := ctx.Err(); err != nil {
			return 0, false, err
		}
		if ok, err := unchanged(); err != nil || !ok {
			return 0, false, err
		}
	}
}
