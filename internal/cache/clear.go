package cache

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/filelock"
)

// Cleared is something in the cache that was to go.
type Cleared struct {
	Entry
	// InUse says that it stays: a running local-athena is using it.
	InUse bool
}

// ClearOptions say what Clear removes.
type ClearOptions struct {
	// All is everything this package looks after. The rest says what goes
	// without it.
	All bool
	// Databases are file names in db/, each with what was downloaded for it
	// alone.
	Databases []string
	// S3 are s3:// prefixes whose downloads go, as bucket/key.
	S3 []string
	// Groups are the log groups whose events go.
	Groups []GroupMatch
	// Plain leaves what is encrypted (--encrypt-cache).
	Plain  bool
	DryRun bool
}

// sealed is whether a database, by its file's name, is an encrypted one.
func sealed(db string) bool { return strings.HasSuffix(db, ".enc.duckdb") }

// A GroupMatch picks log groups' folders.
type GroupMatch struct {
	Region string // "": any
	Folder func(name string) bool
}

func (o *ClearOptions) group(rel string) bool {
	parts := strings.Split(rel, "/") // account/region/group
	return o.All || slices.ContainsFunc(o.Groups, func(g GroupMatch) bool {
		return (g.Region == "" || g.Region == parts[1]) && g.Folder(strings.TrimPrefix(parts[2], Unfinished))
	})
}

// Clear removes what o says, however lately it was used, and returns it. What
// a running local-athena uses stays, and is returned as such: it would go on
// with files that aren't there, or write to them later. Nothing outside the
// folders of this package is touched, and no link is followed.
func Clear(cacheDir string, o ClearOptions) ([]Cleared, error) {
	cacheDir, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	if err := Check(cacheDir); err != nil {
		return nil, err
	}
	c := &clearing{dir: cacheDir, o: o}
	c.databases()
	c.s3()
	for _, top := range cloudwatchDirs {
		c.cloudwatch(top)
	}
	c.strayDownloads()
	return c.out, c.err
}

type clearing struct {
	dir string
	o   ClearOptions
	out []Cleared
	err error           // the first
	own map[string]bool // folders in downloads/ dealt with, by their database
}

func (c *clearing) note(err error) {
	if err != nil && !errors.Is(err, fs.ErrNotExist) && c.err == nil {
		c.err = err
	}
}

func (c *clearing) add(en Entry, inUse bool) {
	c.out = append(c.out, Cleared{Entry: en, InUse: inUse})
}

// open opens a folder in the cache; nil if it isn't there.
func (c *clearing) open(sub string) *os.Root {
	root, err := os.OpenRoot(filepath.Join(c.dir, sub))
	if err != nil {
		c.note(err)
		return nil
	}
	return root
}

// alone runs fn while no other local-athena uses the files in dir, or
// reports false.
func (c *clearing) alone(dir string, fn func()) bool {
	if c.o.DryRun {
		if _, err := os.Lstat(filepath.Join(dir, filelock.Name)); errors.Is(err, fs.ErrNotExist) {
			return true // nobody ever did
		}
		fn = func() {}
	}
	l, err := filelock.Use(dir, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		c.note(err)
		return false
	}
	defer l.Close()
	ok, err := l.Alone(func() error { fn(); return nil })
	c.note(err)
	return ok
}

func (c *clearing) databases() {
	c.own = map[string]bool{}
	dbs, err := listDBs(c.dir)
	c.note(err)
	own, err := listDownloads(c.dir)
	c.note(err)
	root := c.open("db")
	if root == nil {
		return
	}
	defer root.Close()
	for _, en := range dbs {
		if !c.o.All && !slices.Contains(c.o.Databases, en.Name) || c.o.Plain && sealed(en.Name) {
			c.own[filepath.Base(DownloadsDir(c.dir, en.Path))] = true
			continue
		}
		free := c.removeDatabase(root, en.Name)
		c.add(en, !free)
		// What is downloaded for it alone says nothing without it.
		name := filepath.Base(DownloadsDir(c.dir, en.Path))
		c.own[name] = true
		for _, d := range own {
			if filepath.Base(d.Path) == name {
				c.downloads(d, free)
			}
		}
	}
	if !c.o.All || c.o.Plain || c.o.DryRun {
		return
	}
	// What runs that ended badly left behind.
	ents, err := fs.ReadDir(root.FS(), ".")
	c.note(err)
	for _, e := range ents {
		db, _, isPart := strings.Cut(e.Name(), ".duckdb.")
		switch {
		case e.IsDir() && strings.HasPrefix(e.Name(), CopyPrefix):
			if !c.removeCopy(root, e.Name()) {
				c.add(Entry{Kind: "database", Name: e.Name(), Path: filepath.Join(c.dir, "db", e.Name())}, true)
			}
		case isPart && !slices.ContainsFunc(dbs, func(en Entry) bool { return en.Name == db+".duckdb" }):
			c.note(root.RemoveAll(e.Name()))
		}
	}
}

// removeDatabase removes a database in root, unless a program has it open.
func (c *clearing) removeDatabase(root *os.Root, name string) (free bool) {
	f, err := root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		if filelock.Shut(err) {
			return false
		}
		c.note(err)
		return errors.Is(err, fs.ErrNotExist)
	}
	free, err = filelock.Take(f)
	if err != nil {
		c.note(fmt.Errorf("is %s in use? %w", name, err))
	}
	if !free {
		f.Close()
		return false
	}
	if c.o.DryRun {
		f.Close()
		return true
	}
	// The lock is given up once the file is gone, so that no program opens
	// it meanwhile; but Windows removes no file that is open.
	if filelock.CloseFirst {
		f.Close()
	}
	defer f.Close()
	if err := root.Remove(name); err != nil {
		if filelock.Shut(err) {
			return false
		}
		c.note(err)
		return true
	}
	c.note(removeParts(root, name))
	return true
}

// removeCopy removes the folder of a run's own copy of a database.
func (c *clearing) removeCopy(root *os.Root, dir string) bool {
	in, err := fs.ReadDir(root.FS(), dir)
	c.note(err)
	for _, f := range in {
		if f.Type().IsRegular() && strings.HasSuffix(f.Name(), ".duckdb") && !c.removeDatabase(root, path.Join(dir, f.Name())) {
			return false
		}
	}
	c.note(root.RemoveAll(dir))
	return true
}

// RemoveCopies removes the copies of cache databases that commands made to
// read (engine.Options.CopyDir) and that no program has open.
func RemoveCopies(cacheDir string) error {
	c := &clearing{dir: cacheDir}
	root := c.open("db")
	if root == nil {
		return c.err
	}
	defer root.Close()
	ents, err := fs.ReadDir(root.FS(), ".")
	c.note(err)
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), CopyPrefix) {
			c.removeCopy(root, e.Name())
		}
	}
	return c.err
}

// downloads removes a folder in downloads/, unless its database stays.
func (c *clearing) downloads(en Entry, free bool) {
	root := c.open(downloadsDir)
	if root == nil {
		return
	}
	defer root.Close()
	name := filepath.Base(en.Path)
	if free {
		free = c.alone(en.Path, func() { c.removeAll(root, name) })
	}
	if free && !c.o.DryRun {
		root.Remove(path.Join(name, filelock.Name))
		c.note(root.Remove(name))
	}
	if en.Files > 0 {
		c.add(en, !free)
	}
}

// removeAll removes what is in a folder, other than its lock's file.
func (c *clearing) removeAll(root *os.Root, dir string) {
	ents, err := fs.ReadDir(root.FS(), dir)
	c.note(err)
	for _, e := range ents {
		if e.Name() != filelock.Name {
			c.note(root.RemoveAll(path.Join(dir, e.Name())))
		}
	}
}

func (c *clearing) s3() {
	if !c.o.All && len(c.o.S3) == 0 {
		return
	}
	files, markers, err := listS3(c.dir)
	c.note(err)
	root := c.open("s3")
	if root == nil {
		return
	}
	defer root.Close()
	dir := filepath.Join(c.dir, "s3")
	if c.o.All {
		free := c.alone(dir, func() { c.removeAll(root, ".") })
		for _, en := range groupS3(c.dir, files, markers, nil) {
			c.add(en, !free)
		}
		return
	}
	for _, prefix := range c.o.S3 {
		en := Entry{Kind: "s3", Name: "s3://" + prefix, Path: filepath.Join(dir, filepath.FromSlash(prefix))}
		var gone []string
		files = slices.DeleteFunc(files, func(f file) bool {
			if !strings.HasPrefix(f.rel, prefix) {
				return false
			}
			en.Files++
			en.Bytes += f.bytes
			if f.used.After(en.LastUsed) {
				en.LastUsed = f.used
			}
			gone = append(gone, f.rel)
			return true
		})
		if en.Files == 0 {
			continue
		}
		free := c.alone(dir, func() {
			for _, rel := range gone {
				c.note(root.Remove(rel))
			}
			// The marks of folders that have nothing left, deepest first.
			for _, d := range slices.Backward(slices.Sorted(maps.Keys(markers))) {
				if (strings.HasPrefix(d+"/", prefix) || strings.HasPrefix(prefix, d+"/")) && empty(root, d) {
					c.note(root.Remove(path.Join(d, Marker)))
				}
			}
			removeEmptyDirs(root, ".")
		})
		c.add(en, !free)
	}
}

func (c *clearing) cloudwatch(top string) {
	if !c.o.All && len(c.o.Groups) == 0 || c.o.Plain && top == "cloudwatch-enc" {
		return
	}
	groups, err := listCloudWatch(c.dir)
	c.note(err)
	groups = slices.DeleteFunc(groups, func(g cwGroup) bool { return g.top != top || !c.o.group(g.rel) })
	if len(groups) == 0 && !c.o.All {
		return
	}
	root := c.open(top)
	if root == nil {
		return
	}
	defer root.Close()
	free := c.alone(filepath.Join(c.dir, top), func() {
		if c.o.All {
			c.removeAll(root, ".")
			return
		}
		for _, g := range groups {
			c.note(root.RemoveAll(g.rel))
			for dir := path.Dir(g.rel); dir != "." && root.Remove(dir) == nil; dir = path.Dir(dir) {
			}
		}
	})
	for _, g := range groups {
		c.add(g.Entry, !free)
	}
}

// strayDownloads removes what was downloaded for databases that aren't in
// db/: those that --db put elsewhere, or that are gone.
func (c *clearing) strayDownloads() {
	if !c.o.All {
		return
	}
	own, err := listDownloads(c.dir)
	c.note(err)
	for _, en := range own {
		if !c.own[filepath.Base(en.Path)] {
			c.downloads(en, true)
		}
	}
}

// LogGroupPlaces are the accounts and regions whose log groups have a folder
// in the cache, as ACCOUNT/REGION.
func LogGroupPlaces(cacheDir string) ([]string, error) {
	if err := Check(cacheDir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(cacheDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dirs := func(dir string) []string {
		ents, _ := fs.ReadDir(root.FS(), dir)
		var out []string
		for _, e := range ents {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				out = append(out, e.Name())
			}
		}
		return out
	}
	tops := slices.Clone(cloudwatchDirs)
	for _, d := range dirs(downloadsDir) {
		tops = append(tops, path.Join(downloadsDir, d, "cloudwatch"))
	}
	var out []string
	for _, top := range tops {
		for _, account := range dirs(top) {
			for _, region := range dirs(path.Join(top, account)) {
				if p := account + "/" + region; !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	slices.Sort(out)
	return out, nil
}
