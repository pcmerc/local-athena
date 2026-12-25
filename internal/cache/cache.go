// Package cache keeps --cache-dir from growing without end. Each run marks
// the cache of the source it reads as used (the cache database's time, and a
// marker file in the source's S3 download folder or log group's folder);
// what no run has used for a while can then be removed: whole cache
// databases, S3 downloads that no recently used source covers, and log
// groups' events.
//
// Only db/, s3/, cloudwatch/, cloudwatch-enc/ and downloads/ under the cache
// folder are ever touched. GeoIP databases, dashboard events, the REPL history and
// anything else are left alone. Removal never follows a link: it goes
// through os.Root, and links found inside are skipped. The cache folder, and
// those in it, must be this user's alone (see package private): someone else
// who could change them could point s3/ at any of the user's folders, and
// its contents would go.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/private"
)

const (
	// Marker is the file in an S3 download folder whose time says when a
	// source last used it.
	Marker = ".local-athena-used"
	// sinceFile is made the first time a run keeps track. Whatever was
	// cached before it gets a fresh start then, rather than being judged by
	// times that said nothing about use.
	sinceFile = ".cleanup-since"
)

// Entry is one thing in the cache: a source's cache database, a source's
// S3 downloads, the events pulled from a log group, or what is downloaded for
// one cache database alone.
type Entry struct {
	Kind     string    `json:"kind"` // "database", "s3", "cloudwatch" or "downloads"
	Name     string    `json:"name"` // the file name, the s3:// URI, cloudwatch: and the group, or the database's name
	Path     string    `json:"path"`
	Bytes    int64     `json:"bytes"`
	Files    int       `json:"files"`
	LastUsed time.Time `json:"last_used"`
}

const (
	// KeepEvery is how often a running local-athena marks its source as
	// used again.
	KeepEvery = 20 * time.Minute
	// MinAge is the least age Prune takes, so that it never removes the
	// cache of a local-athena that is running now.
	MinAge = time.Hour
)

// subdirs are the folders under the cache folder that this package looks
// after, besides the folder itself.
var subdirs = []string{"db", "s3", "cloudwatch", "cloudwatch-enc", downloadsDir}

// downloadsDir has a folder for each cache database whose downloads are
// deleted once they are read.
const downloadsDir = "downloads"

// DownloadsDir is the folder under cacheDir for what is downloaded for the
// cache database db alone. It has s3/ and cloudwatch/ in it, as cacheDir has.
func DownloadsDir(cacheDir, db string) string {
	name := strings.TrimSuffix(filepath.Base(db), ".duckdb")
	abs, err := filepath.Abs(db)
	if err != nil {
		abs = db
	}
	if dir, err := filepath.Abs(filepath.Join(cacheDir, "db")); err != nil || filepath.Dir(abs) != dir {
		sum := sha256.Sum256([]byte(abs)) // --db: any name, in any folder
		name = "db-" + hex.EncodeToString(sum[:])[:16]
	}
	return filepath.Join(cacheDir, downloadsDir, name)
}

// cloudwatchDirs hold log groups' events, plain and sealed:
// <dir>/<account>/<region>/<group>.
var cloudwatchDirs = []string{"cloudwatch", "cloudwatch-enc"}

// KeepUsing marks db and dirs as used every KeepEvery until ctx is done,
// so that a long-running local-athena's cache never looks unused.
func KeepUsing(ctx context.Context, cacheDir, db string, dirs []string) {
	t := time.NewTicker(KeepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			Use(cacheDir, db, dirs, now)
		}
	}
}

// Check reports why cacheDir cannot be trusted, or nil: it, and the folders
// in it this package looks after when they are there, must be folders owned
// by this user that nobody else can change. A link is judged by the folder
// it leads to. A cache folder that does not exist yet is fine.
func Check(cacheDir string) error {
	dirs := []string{cacheDir}
	for _, d := range subdirs {
		dirs = append(dirs, filepath.Join(cacheDir, d))
	}
	for i, p := range dirs {
		err := private.CheckDir(p)
		if errors.Is(err, fs.ErrNotExist) {
			if i == 0 {
				return nil
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("the cache folder is not safe to use: %w", err)
		}
	}
	return nil
}

// Use records that this run reads db (a cache database; "" for none) and
// dirs (S3 download folders, log groups' folders) at now.
func Use(cacheDir, db string, dirs []string, now time.Time) error {
	if err := Check(cacheDir); err != nil {
		return err
	}
	start(cacheDir, now)
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if db != "" {
		for _, p := range dbFiles(db) {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				keep(os.Chtimes(p, now, now))
			}
		}
	}
	for _, d := range dirs {
		keep(touchMarker(d, now))
	}
	return first
}

func dbFiles(db string) []string { return []string{db, db + ".wal"} }

func touchMarker(dir string, now time.Time) error {
	p := filepath.Join(dir, Marker)
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		f.Close()
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return nil // not ours; leave it
	}
	return os.Chtimes(p, now, now)
}

// start gives what was cached before tracking began its fresh start, once.
func start(cacheDir string, now time.Time) {
	since := filepath.Join(cacheDir, sinceFile)
	if _, err := os.Lstat(since); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if _, err := os.Stat(cacheDir); err != nil {
		return // nothing cached yet
	}
	if ents, err := os.ReadDir(filepath.Join(cacheDir, "db")); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() && (strings.HasSuffix(e.Name(), ".duckdb") || strings.HasSuffix(e.Name(), ".duckdb.wal")) {
				os.Chtimes(filepath.Join(cacheDir, "db", e.Name()), now, now)
			}
		}
	}
	if ents, err := os.ReadDir(filepath.Join(cacheDir, "s3")); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				touchMarker(filepath.Join(cacheDir, "s3", e.Name()), now)
			}
		}
	}
	if f, err := os.OpenFile(since, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
		f.WriteString(now.UTC().Format(time.RFC3339) + "\n")
		f.Close()
	}
}

// file is one S3 download, with the time the newest use of any source
// covering it says.
type file struct {
	rel   string // slash path under s3/
	group string // the folder of the nearest marker, or the bucket's
	bytes int64
	used  time.Time
}

// List returns what is in the cache, most recently used first.
func List(cacheDir string) ([]Entry, error) {
	cacheDir, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	if err := Check(cacheDir); err != nil {
		return nil, err
	}
	start(cacheDir, time.Now())
	dbs, err := listDBs(cacheDir)
	if err != nil {
		return nil, err
	}
	files, markers, err := listS3(cacheDir)
	if err != nil {
		return nil, err
	}
	out := append(dbs, groupS3(cacheDir, files, markers, nil)...)
	groups, err := listCloudWatch(cacheDir)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		out = append(out, g.Entry)
	}
	own, err := listDownloads(cacheDir)
	if err != nil {
		return nil, err
	}
	for _, en := range own {
		if en.Files > 0 { // mostly they were all deleted
			out = append(out, en)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastUsed.After(out[j].LastUsed) })
	return out, nil
}

func listDBs(cacheDir string) ([]Entry, error) {
	dir := filepath.Join(cacheDir, "db")
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".duckdb") {
			continue
		}
		en := Entry{Kind: "database", Name: e.Name(), Path: filepath.Join(dir, e.Name())}
		for _, p := range dbFiles(en.Path) {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				en.Bytes += fi.Size()
				en.Files++
				if fi.ModTime().After(en.LastUsed) {
					en.LastUsed = fi.ModTime()
				}
			}
		}
		en.Bytes += dirSize(en.Path + ".tmp")
		out = append(out, en)
	}
	return out, nil
}

// dirSize is the size of the plain files in a folder (DuckDB's spill
// folder), not following links.
func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// listS3 walks s3/, giving each file the newest time of the markers above it
// (and its own, for a download newer than any of them).
func listS3(cacheDir string) ([]file, map[string]time.Time, error) {
	root, err := os.OpenRoot(filepath.Join(cacheDir, "s3"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	var files []file
	markers := map[string]time.Time{}
	var walk func(rel, group string, used time.Time) error
	walk = func(rel, group string, used time.Time) error {
		f, err := root.Open(rel)
		if err != nil {
			return err
		}
		ents, err := f.ReadDir(-1)
		f.Close()
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.Name() == Marker && e.Type().IsRegular() {
				if fi, err := e.Info(); err == nil {
					markers[rel] = fi.ModTime()
					group = rel
					if fi.ModTime().After(used) {
						used = fi.ModTime()
					}
				}
			}
		}
		if group == "" && rel != "." {
			group = rel // a bucket's folder, for downloads no marker covers
		}
		for _, e := range ents {
			p := path.Join(rel, e.Name())
			switch {
			case e.IsDir():
				if err := walk(p, group, used); err != nil {
					return err
				}
			case e.Type().IsRegular() && e.Name() != Marker && e.Name() != filelock.Name:
				fi, err := e.Info()
				if err != nil {
					continue
				}
				t := used
				if fi.ModTime().After(t) {
					t = fi.ModTime()
				}
				files = append(files, file{rel: p, group: group, bytes: fi.Size(), used: t})
			}
		}
		return nil
	}
	return files, markers, walk(".", "", time.Time{})
}

func groupS3(cacheDir string, files []file, markers map[string]time.Time, only func(file) bool) []Entry {
	by := map[string]*Entry{}
	var order []string
	for _, f := range files {
		if only != nil && !only(f) {
			continue
		}
		en := by[f.group]
		if en == nil {
			en = &Entry{Kind: "s3", Name: "s3://" + f.group + "/", Path: filepath.Join(cacheDir, "s3", filepath.FromSlash(f.group)),
				LastUsed: markers[f.group]}
			by[f.group] = en
			order = append(order, f.group)
		}
		en.Files++
		en.Bytes += f.bytes
		if f.used.After(en.LastUsed) {
			en.LastUsed = f.used
		}
	}
	out := make([]Entry, 0, len(order))
	for _, g := range order {
		out = append(out, *by[g])
	}
	return out
}

// listDownloads lists the folders in downloads/. Each was last used when its
// marker says, which is when its database was.
func listDownloads(cacheDir string) ([]Entry, error) {
	root, err := os.OpenRoot(filepath.Join(cacheDir, downloadsDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		en := Entry{Kind: "downloads", Name: "for " + e.Name(), Path: filepath.Join(cacheDir, downloadsDir, e.Name())}
		if fi, err := root.Lstat(path.Join(e.Name(), Marker)); err == nil && fi.Mode().IsRegular() {
			en.LastUsed = fi.ModTime()
		} else if fi, err := e.Info(); err == nil {
			en.LastUsed = fi.ModTime()
		}
		fs.WalkDir(root.FS(), e.Name(), func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil || !d.Type().IsRegular(), d.Name() == Marker, d.Name() == filelock.Name, d.Name() == ".lock", strings.HasPrefix(d.Name(), ".state."):
				// What is kept about the files, without their logs.
			default:
				if fi, err := d.Info(); err == nil {
					en.Bytes += fi.Size()
					en.Files++
				}
			}
			return nil
		})
		out = append(out, en)
	}
	return out, nil
}

// CopyPrefix starts the name of a folder in db/ that holds a run's own copy
// of a cache database another run had open (engine.Options.CopyDir).
const CopyPrefix = ".copy-"

// PruneCopies removes the copies of cache databases that runs which ended
// badly left behind: those no run has marked as used for MinAge. A run
// removes its own when it ends.
func PruneCopies(cacheDir string, now time.Time) error {
	if err := Check(cacheDir); err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Join(cacheDir, "db"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	ents, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	var first error
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), CopyPrefix) {
			continue
		}
		used := time.Time{}
		see := func(fi fs.FileInfo, err error) {
			if err == nil && fi.ModTime().After(used) {
				used = fi.ModTime()
			}
		}
		see(e.Info())
		in, _ := fs.ReadDir(root.FS(), e.Name())
		for _, f := range in {
			see(f.Info())
		}
		if now.Sub(used) < MinAge {
			continue
		}
		if err := root.RemoveAll(e.Name()); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// PruneOptions control Prune.
type PruneOptions struct {
	// OlderThan: what no run has used for this long goes; at least MinAge.
	OlderThan time.Duration
	// Keep are the cache database, S3 download folders and log groups'
	// folders this run uses, which stay whatever their times say.
	Keep   []string
	DryRun bool
	Now    time.Time
}

// removeParts removes what DuckDB keeps next to a database, and what a change
// of its key that was cut short left.
func removeParts(root *os.Root, name string) error {
	var first error
	for _, end := range []string{".wal", ".tmp", ".rekey", ".rekey.wal", ".rekey.tmp"} {
		if err := root.RemoveAll(name + end); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Prune removes what has not been used for o.OlderThan and returns it.
func Prune(cacheDir string, o PruneOptions) ([]Entry, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.OlderThan < MinAge {
		return nil, fmt.Errorf("only what no run has used for an hour or more can go: a running local-athena marks its cache as used every %d minutes", int(KeepEvery/time.Minute))
	}
	cacheDir, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	if err := Check(cacheDir); err != nil {
		return nil, err
	}
	start(cacheDir, o.Now)
	cutoff := o.Now.Add(-o.OlderThan)
	var keep []string
	for _, k := range o.Keep {
		if k == "" {
			continue
		}
		if abs, err := filepath.Abs(k); err == nil {
			keep = append(keep, abs)
		}
	}
	kept := func(p string) bool {
		for _, k := range keep {
			if p == k || strings.HasPrefix(p, k+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	var out []Entry
	var first error
	note := func(err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
	}

	dbs, err := listDBs(cacheDir)
	note(err)
	if len(dbs) > 0 {
		root, err := os.OpenRoot(filepath.Join(cacheDir, "db"))
		note(err)
		for _, en := range dbs {
			if root == nil || !en.LastUsed.Before(cutoff) || kept(en.Path) {
				continue
			}
			out = append(out, en)
			if !o.DryRun {
				note(root.Remove(en.Name))
				note(removeParts(root, en.Name))
			}
		}
		if root != nil {
			root.Close()
		}
	}

	files, markers, err := listS3(cacheDir)
	note(err)
	gone := func(f file) bool {
		return f.used.Before(cutoff) && !kept(filepath.Join(cacheDir, "s3", filepath.FromSlash(f.rel)))
	}
	out = append(out, groupS3(cacheDir, files, markers, gone)...)
	if !o.DryRun && len(files) > 0 {
		root, err := os.OpenRoot(filepath.Join(cacheDir, "s3"))
		if err == nil {
			for _, f := range files {
				if gone(f) {
					note(root.Remove(f.rel))
				}
			}
			// An old marker with nothing left under it goes, then the folders
			// left empty.
			for dir, t := range markers {
				if t.Before(cutoff) && !kept(filepath.Join(cacheDir, "s3", filepath.FromSlash(dir))) && empty(root, dir) {
					note(root.Remove(path.Join(dir, Marker)))
				}
			}
			removeEmptyDirs(root, ".")
			root.Close()
		} else {
			note(err)
		}
	}

	groups, err := listCloudWatch(cacheDir)
	note(err)
	for _, g := range groups {
		if !g.LastUsed.Before(cutoff) || kept(g.Path) {
			continue
		}
		out = append(out, g.Entry)
		if o.DryRun {
			continue
		}
		root, err := os.OpenRoot(filepath.Join(cacheDir, g.top))
		if err != nil {
			note(err)
			continue
		}
		note(root.RemoveAll(g.rel))
		// The region's and account's folders, once nothing is left in them.
		for dir := path.Dir(g.rel); dir != "." && root.Remove(dir) == nil; dir = path.Dir(dir) {
		}
		root.Close()
	}

	own, err := listDownloads(cacheDir)
	note(err)
	for _, en := range own {
		if !en.LastUsed.Before(cutoff) || kept(en.Path) {
			continue
		}
		if en.Files > 0 {
			out = append(out, en)
		}
		if o.DryRun {
			continue
		}
		root, err := os.OpenRoot(filepath.Join(cacheDir, downloadsDir))
		if err != nil {
			note(err)
			continue
		}
		note(root.RemoveAll(filepath.Base(en.Path)))
		root.Close()
	}
	return out, first
}

// Unfinished starts the name of the folder that a log group's encrypted events
// are being put in plain text in, next to where they go. One is there on its
// own if that was cut short.
const Unfinished = ".decrypt-"

// cwGroup is a log group's folder.
type cwGroup struct {
	Entry
	top, rel string // cloudwatch or cloudwatch-enc; account/region/group
}

// stateFiles say when a log group was last pulled.
var stateFiles = []string{Marker, ".state.json", ".state.sealed"}

// listCloudWatch finds the log groups' folders,
// <cloudwatch|cloudwatch-enc>/<account>/<region>/<group>, each last used
// when its marker or state file was last written (the folder's own time
// when it has neither), and what is Unfinished. Links are skipped.
func listCloudWatch(cacheDir string) ([]cwGroup, error) {
	var out []cwGroup
	for _, top := range cloudwatchDirs {
		root, err := os.OpenRoot(filepath.Join(cacheDir, top))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rfs := root.FS()
		dirs := func(rel, also string) []string {
			ents, err := fs.ReadDir(rfs, rel)
			if err != nil {
				return nil
			}
			var names []string
			for _, e := range ents {
				if e.IsDir() && (!strings.HasPrefix(e.Name(), ".") || also != "" && strings.HasPrefix(e.Name(), also)) {
					names = append(names, path.Join(rel, e.Name()))
				}
			}
			return names
		}
		for _, acct := range dirs(".", "") {
			for _, region := range dirs(acct, "") {
				for _, rel := range dirs(region, Unfinished) {
					g := cwGroup{top: top, rel: rel}
					g.Kind = "cloudwatch"
					g.Path = filepath.Join(cacheDir, top, filepath.FromSlash(rel))
					parts := strings.Split(rel, "/")
					folder, unfinished := strings.CutPrefix(parts[2], Unfinished)
					g.Name = "cloudwatch:" + groupName(folder) + " (" + parts[0] + ", " + parts[1]
					if top == "cloudwatch-enc" {
						g.Name += ", encrypted"
					}
					if unfinished {
						g.Name += ", left by a cache decrypt that was cut short"
					}
					g.Name += ")"
					for _, f := range stateFiles {
						if fi, err := root.Lstat(path.Join(rel, f)); err == nil && fi.Mode().IsRegular() && fi.ModTime().After(g.LastUsed) {
							g.LastUsed = fi.ModTime()
						}
					}
					if fi, err := root.Lstat(rel); err == nil && g.LastUsed.IsZero() {
						g.LastUsed = fi.ModTime()
					}
					fs.WalkDir(rfs, rel, func(p string, d fs.DirEntry, err error) error {
						if err == nil && d.Type().IsRegular() && d.Name() != Marker {
							if fi, err := d.Info(); err == nil {
								g.Bytes += fi.Size()
								g.Files++
							}
						}
						return nil
					})
					out = append(out, g)
				}
			}
		}
		root.Close()
	}
	return out, nil
}

// groupName undoes a log group folder's escapes (~2F for /, and so on). A
// long or capitalized name's folder holds only its start, then = and a
// hash: that start is shown, then ….
func groupName(dir string) string {
	short := false
	if i := strings.IndexByte(dir, '='); i >= 0 {
		dir, short = dir[:i], true
	}
	var b strings.Builder
	for i := 0; i < len(dir); i++ {
		if dir[i] == '~' && i+2 < len(dir) {
			var c byte
			if _, err := fmt.Sscanf(dir[i+1:i+3], "%02X", &c); err == nil {
				b.WriteByte(c)
				i += 2
				continue
			}
		}
		b.WriteByte(dir[i])
	}
	if short {
		b.WriteString("…")
	}
	return b.String()
}

// empty reports whether dir holds nothing but its marker and empty folders.
func empty(root *os.Root, dir string) bool {
	f, err := root.Open(dir)
	if err != nil {
		return false
	}
	ents, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return false
	}
	for _, e := range ents {
		switch {
		case e.Name() == Marker && e.Type().IsRegular():
		case e.IsDir() && empty(root, path.Join(dir, e.Name())) && !hasMarker(root, path.Join(dir, e.Name())):
		default:
			return false
		}
	}
	return true
}

func hasMarker(root *os.Root, dir string) bool {
	_, err := root.Lstat(path.Join(dir, Marker))
	return err == nil
}

// removeEmptyDirs removes the empty folders under dir, deepest first, and
// reports whether dir itself is empty now.
func removeEmptyDirs(root *os.Root, dir string) bool {
	f, err := root.Open(dir)
	if err != nil {
		return false
	}
	ents, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return false
	}
	left := 0
	for _, e := range ents {
		p := path.Join(dir, e.Name())
		if e.IsDir() && removeEmptyDirs(root, p) && root.Remove(p) == nil {
			continue
		}
		left++
	}
	return left == 0
}
