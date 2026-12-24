package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The engine deletes a group's files once their rows are in its cache, when
// they hold what is to be hidden (engine.Fetched). So the state lists the
// files there should be (state.Files), and one that is neither here nor read
// is lost: its hour is pulled again, whole.

// isChunk reports whether rel, a path under a group's folder, is a file of
// events.
func isChunk(rel string) bool {
	name := path.Base(rel)
	_, err := time.Parse("20060102T15", name[:min(len(name), 11)])
	return err == nil && logformat.FromChunkName(strings.TrimSuffix(name, ".sealed")) != nil
}

// chunkHour is when the hour a file is of starts, in Unix ms.
func chunkHour(rel string) int64 {
	t, _ := time.Parse("20060102T15", path.Base(rel)[:11])
	return t.UnixMilli()
}

// path is where the file rel is, as the engine names it.
func (g *Group) path(rel string) string { return filepath.Join(g.dir, filepath.FromSlash(rel)) }

// stand tells the engine which of the files it deleted still count.
func (g *Group) stand(ctx context.Context, st *state) {
	files := make([]string, len(st.Files))
	for i, f := range st.Files {
		files[i] = g.path(f)
	}
	engine.DownloadsOf(ctx).Stand(g.dir, files)
}

// reconcile brings the list of files in line with those there are, and
// forgets the hours of dates with a file that is lost, to be pulled again.
func (r *run) reconcile(dates engine.DateRange, have *engine.Downloads) error {
	here := r.chunkFiles(time.Time{}, time.Time{})
	was := len(r.st.Files)
	listed := did(r.st.Files, nil)
	r.st.Files = slices.Compact(sortedAll(listed, here))
	changed := len(r.st.Files) != was
	on := map[string]bool{}
	for _, f := range here {
		on[f] = true
	}
	lost := map[int64]bool{}
	for _, f := range listed {
		if !on[f] && !have.Fixed() && dates.KeepPath("/"+f) && !have.Read(r.g.path(f), -1) {
			lost[chunkHour(f)] = true
		}
	}
	if len(lost) == 0 {
		if changed {
			return r.do(nil)
		}
		return nil
	}
	var steps []step
	r.st.Files = slices.DeleteFunc(r.st.Files, func(f string) bool {
		if !lost[chunkHour(f)] {
			return false
		}
		if on[f] {
			steps = append(steps, step{From: f})
		}
		return true
	})
	for h := range lost {
		r.st.lose(h, h+hourMS-1)
		r.st.Lost = append(r.st.Lost, h)
	}
	slices.Sort(r.st.Lost)
	r.st.Lost = slices.Compact(r.st.Lost)
	if !r.quiet {
		r.g.c.o.Logf("%s%s: what was pulled of %s is no longer here, so it is pulled again", Scheme, r.g.Name, hoursText(len(lost)))
	}
	return r.do(steps)
}

// lost are the times to pull again within dates, the first first, and the
// hours they are.
func (r *run) lost(dates engine.DateRange) (times [][2]int64, hours map[int64]bool) {
	hours = map[int64]bool{}
	for _, h := range r.st.Lost {
		if !dates.KeepPath("/" + time.UnixMilli(h).UTC().Format("2006/01/02") + "/") {
			continue
		}
		hours[h] = true
		if n := len(times); n > 0 && times[n-1][1] == h-1 {
			times[n-1][1] += hourMS
		} else {
			times = append(times, [2]int64{h, h + hourMS - 1})
		}
	}
	return times, hours
}

const hourMS = int64(time.Hour / time.Millisecond)

func hoursText(n int) string {
	if n == 1 {
		return "an hour"
	}
	return fmt.Sprintf("%d hours", n)
}

func sortedAll(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	sort.Strings(out)
	return out
}

// deleting makes sure the state lists the files, before the engine deletes
// some.
func (g *Group) deleting() error {
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if ok, err := tryLock(lock); err != nil {
		return err
	} else if !ok {
		return errors.New("another local-athena is pulling " + Scheme + g.Name)
	}
	st, err := g.loadState(root)
	if err != nil {
		return err
	}
	r := &run{g: g, root: root, st: st}
	all := slices.Compact(sortedAll(st.Files, r.chunkFiles(time.Time{}, time.Time{})))
	if len(all) == len(st.Files) {
		return nil
	}
	st.Files = all
	return r.do(nil)
}
