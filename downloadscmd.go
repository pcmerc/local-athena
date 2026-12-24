package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/cwlogs"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/s3sync"
)

// downloads is where the logs this run downloads from S3 and CloudWatch go.
type downloads struct {
	// dir has s3/ and cloudwatch/ in it: the cache folder, or a folder in
	// there for this run's cache database alone.
	dir string
	// own says that it is the latter. What was read may be deleted there, as
	// no other cache needs it; and once there is one, it is used, as the
	// database says which of its files were deleted.
	own bool
}

// using is the folder whose lock says that the downloads in kind ("s3" or
// "cloudwatch") are being read.
func (d downloads) using(kind string) string {
	if d.own {
		return d.dir
	}
	return filepath.Join(d.dir, kind)
}

// downloadsFor works out where the downloads go, with drop when they are to
// be deleted once they are read: db is the cache database, "" for none.
func downloadsFor(cacheDir, db string, drop bool) downloads {
	if db != "" {
		own := cache.DownloadsDir(cacheDir, db)
		if st, err := os.Stat(own); drop || err == nil && st.IsDir() {
			return downloads{own, true}
		}
	}
	return downloads{cacheDir, false}
}

// takeOver moves what was downloaded to the shared folders, which still has
// what is hidden, into this cache's own, to be deleted once it is read. What
// this cache downloaded for itself already is deleted there. dirs gives the
// folders a run in a cache folder downloads to, by kind. It reports false when
// it can't be done now, as another local-athena is reading them.
func (d downloads) takeOver(cacheDir string, dirs func(string) map[string][]string) (bool, error) {
	root, err := os.OpenRoot(cacheDir)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	type move struct{ from, to string }
	moves := map[string][]move{}
	own := dirs(d.dir)
	for kind, shared := range dirs(cacheDir) {
		for i, dir := range shared {
			from, err := filepath.Rel(cacheDir, dir)
			if err != nil {
				return false, err
			}
			to, err := filepath.Rel(cacheDir, own[kind][i])
			if err != nil {
				return false, err
			}
			if st, err := root.Lstat(from); err == nil && st.IsDir() {
				moves[kind] = append(moves[kind], move{from, to})
			}
		}
	}
	do := func() error {
		for _, kind := range slices.Sorted(maps.Keys(moves)) {
			for _, m := range moves[kind] {
				err := root.MkdirAll(filepath.Dir(m.to), 0o700)
				if err == nil {
					if _, there := root.Lstat(m.to); there == nil {
						err = root.RemoveAll(m.from)
					} else {
						err = root.Rename(m.from, m.to)
					}
				}
				// One source's folder can be inside another's.
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				for up := filepath.Dir(m.from); up != kind && up != "." && root.Remove(up) == nil; up = filepath.Dir(up) {
				}
			}
		}
		return nil
	}
	// Each kind's folder is locked before anything is moved.
	alone := true
	for kind := range moves {
		l, err := filelock.Use(filepath.Join(cacheDir, kind), 0)
		if err != nil {
			return false, err
		}
		defer l.Close()
		next := do
		do = func() error {
			ok, err := l.Alone(next)
			alone = alone && ok
			return err
		}
	}
	err = do()
	return alone && err == nil, err
}

func downloadsLeft(st engine.LoadStats) string {
	return "downloaded files that still have what is hidden could not be deleted (" + st.DownloadsLeft + "): the next refresh or start tries again."
}

// downloadsLines says what became of the files a load read, of which some
// have what is hidden. off says that nothing is hidden now.
func downloadsLines(st engine.LoadStats, dir string, off bool) []string {
	var out []string
	switch {
	case st.MaskedFiles > 0 && off:
		out = append(out, "note: "+plural(st.MaskedFiles, "file")+" had been deleted once read, so what was hidden in their rows stays hidden. --rebuild downloads them again.")
	case st.MaskedFiles > 0:
		out = append(out, "note: "+plural(st.MaskedFiles, "file")+" had been deleted once read, so their rows were masked where they are. What was hidden in them before stays hidden, and a new pattern can't match it. --rebuild downloads them again.")
	}
	if st.DownloadsDeleted > 0 {
		out = append(out, "Deleted "+plural(st.DownloadsDeleted, "downloaded file")+" ("+s3sync.HumanBytes(st.DownloadBytesDeleted)+") now that the cache has their rows: they still had what is hidden. --keep-downloads keeps them.")
	}
	if st.DownloadsLeft != "" {
		out = append(out, "warning: "+downloadsLeft(st))
	}
	if st.DownloadsUnread > 0 {
		out = append(out, "note: "+plural(st.DownloadsUnread, "downloaded file")+" couldn't be read, so they are kept as they are, in "+dir)
	}
	return out
}

// hold keeps another local-athena from taking over the shared folders while
// this one runs, which would have it download the logs again, and "cache
// clear" from deleting what is in them. sealed: with --encrypt-cache.
func (d downloads) hold(specs []sourceSpec, sealed bool) (release func()) {
	var locks []*filelock.Lock
	held := map[string]bool{}
	for _, sp := range specs {
		kind := "cloudwatch"
		if s3sync.IsS3(sp.Source) {
			if sealed {
				continue // read where they are
			}
			kind = "s3"
		} else if !cwlogs.IsCloudWatch(sp.Source) {
			continue
		} else if sealed {
			kind = "cloudwatch-enc"
		}
		if dir := filepath.Join(d.dir, kind); !d.own && !held[kind] && os.MkdirAll(dir, 0o700) == nil {
			held[kind] = true
			if l, err := filelock.Use(dir, 0); err == nil {
				locks = append(locks, l)
			}
		}
	}
	return func() {
		for _, l := range locks {
			l.Close()
		}
	}
}

// place puts the log groups' folders where the downloads go.
func (d downloads) place(cws []*cwlogs.Client) {
	using := ""
	if d.own {
		using = d.dir
	}
	for _, cw := range cws {
		if cw != nil {
			cw.Place(d.dir, using)
		}
	}
}

// placeDownloads works out where the downloads go, and moves there what was
// downloaded before.
func (c *cli) placeDownloads(db string, drop bool, specs []sourceSpec, cws []*cwlogs.Client) downloads {
	_, err := os.Stat(cache.DownloadsDir(c.cacheDir, db))
	had := err == nil
	d := downloadsFor(c.cacheDir, db, drop)
	if d.own && drop {
		ok, err := d.takeOver(c.cacheDir, func(dir string) map[string][]string {
			out := map[string][]string{}
			for i, sp := range specs {
				if cwlogs.IsCloudWatch(sp.Source) {
					if cws[i] != nil {
						cws[i].Place(dir, "")
						out["cloudwatch"] = append(out["cloudwatch"], cws[i].Dirs()...)
					}
				} else if u, err := s3sync.ParseURI(sp.Source); err == nil {
					out["s3"] = append(out["s3"], s3sync.LocalDir(filepath.Join(dir, "s3"), u))
				}
			}
			return out
		})
		switch {
		case err != nil:
			eprintf("warning: logs downloaded before anything was hidden are still in %s and could not be deleted: %v\n", c.cacheDir, err)
		case !ok:
			eprintf("note: another local-athena is reading logs downloaded before anything was hidden, in %s. They are deleted at the next start without it.\n", c.cacheDir)
		}
		if !ok && !had {
			d = downloads{dir: c.cacheDir} // as the other one, for now
		}
	}
	d.place(cws)
	return d
}
