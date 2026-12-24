package cwlogs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// state is what a group's folder holds besides the events: what has been
// pulled, and how.
type state struct {
	V     int    `json:"v"`
	Group string `json:"group"`
	// Format is the group's kind of log, told from its first events: a
	// logformat name, or "" before any event was seen. Events of other
	// kinds go to cloudwatch_logs.
	Format string `json:"format,omitempty"`
	// LagMS is how late events have been arriving (ingestion time less
	// event time), at most: a pull goes back over about this much.
	LagMS int64  `json:"lag_ms,omitempty"`
	Spans []span `json:"spans,omitempty"`
	// Files are the files the spans' events are in, by path under the
	// folder. The engine may delete one once it has read it
	// (engine.Fetched). None: a version that kept no list wrote this.
	Files []string `json:"files,omitempty"`
	// Lost are the hours (by their start) whose files were lost, until they
	// are pulled again.
	Lost []int64 `json:"lost,omitempty"`
	// Journal is what the last commit was to do to the files: if it was
	// cut short, the next run does the rest.
	Journal []step `json:"journal,omitempty"`
}

const stateVersion = 1

// A span is a time (Unix ms, both ends in) whose events have been pulled,
// up to those that had arrived when the pull ran.
type span struct {
	Lo int64 `json:"lo"`
	Hi int64 `json:"hi"`
	// HiFrom is where a pull that carries the span on starts: before Hi,
	// for events that came in late, or just after it, when what came next
	// was lost. Tail are the events from HiFrom on (time,
	// hash of the event ID), which that pull skips.
	HiFrom int64      `json:"hi_from"`
	Tail   [][2]int64 `json:"tail,omitempty"`
}

// A step moves a file into place (From to To), or deletes one (To "").
// Paths are under the group's folder, with slashes.
type step struct {
	From string `json:"from"`
	To   string `json:"to,omitempty"`
}

const (
	stagingDir = ".staging"
	lockName   = ".lock"
)

func (g *Group) stateName() string {
	if g.c.key != nil {
		return ".state.sealed"
	}
	return ".state.json"
}

// readState reads the group's state as the last commit left it.
func (g *Group) readState(root *os.Root) (*state, error) {
	st := &state{V: stateVersion, Group: g.Name}
	data, err := root.ReadFile(g.stateName())
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if g.c.key != nil {
			if data, err = g.c.key.OpenFor(data, g.sub+"/"+g.stateName()); err != nil {
				if errors.Is(err, sealed.ErrKey) {
					return nil, fmt.Errorf("%s: what local-athena has kept of %s was encrypted with another key, or is damaged (delete the folder to start again)", g.dir, g.Name)
				}
				return nil, err
			}
		}
		st = &state{}
		if err := json.Unmarshal(data, st); err != nil {
			return nil, fmt.Errorf("%s: %s can't be read (%v): delete the folder to pull %s again", g.dir, g.stateName(), err, g.Name)
		}
		switch {
		case st.V > stateVersion:
			return nil, fmt.Errorf("%s was written by a newer local-athena", g.dir)
		case st.Group != g.Name:
			return nil, fmt.Errorf("%s holds the events of %q, not of %q", g.dir, st.Group, g.Name)
		}
		if err := st.check(); err != nil {
			return nil, fmt.Errorf("%s: %w: delete the folder to pull %s again", g.dir, err, g.Name)
		}
	}
	return st, nil
}

// loadState reads the group's state, finishing what a commit that was cut
// short left undone and clearing .staging of what no commit took.
func (g *Group) loadState(root *os.Root) (*state, error) {
	st, err := g.readState(root)
	if err != nil {
		return nil, err
	}
	if len(st.Journal) > 0 {
		if err := g.apply(root, st.Journal); err != nil {
			return nil, err
		}
		st.Journal = nil
		if err := g.saveState(root, st); err != nil {
			return nil, err
		}
	}
	if ents, err := fs.ReadDir(root.FS(), stagingDir); err == nil {
		for _, e := range ents {
			root.Remove(stagingDir + "/" + e.Name())
		}
	}
	return st, nil
}

// check refuses a state that makes no sense, rather than pull by it.
func (st *state) check() error {
	for i, s := range st.Spans {
		if s.Hi < s.Lo || s.HiFrom > s.Hi+1 || (i > 0 && s.Lo <= st.Spans[i-1].Hi) {
			return errors.New("the state's spans of time are out of order")
		}
	}
	for _, j := range st.Journal {
		if !safeRel(j.From) || (j.To != "" && !safeRel(j.To)) {
			return fmt.Errorf("the state names a file outside the folder (%q)", j.From)
		}
	}
	for _, f := range st.Files {
		if !safeRel(f) || !isChunk(f) {
			return fmt.Errorf("the state names a file that is not one of a log group's (%q)", f)
		}
	}
	return nil
}

// safeRel reports whether p is a plain path under the folder.
func safeRel(p string) bool {
	return p != "" && fs.ValidPath(p) && !strings.Contains(p, "\\") && path.Clean(p) == p && p != "."
}

// saveState writes the state in one go: a new file, then a rename over the
// old one.
func (g *Group) saveState(root *os.Root, st *state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if g.c.key != nil {
		if data, err = g.c.key.SealFor(data, g.sub+"/"+g.stateName()); err != nil {
			return err
		}
	}
	tmp := stagingDir + "/state.tmp"
	if err := root.MkdirAll(stagingDir, 0o700); err != nil {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, g.stateName())
	}
	if err != nil {
		root.Remove(tmp)
	}
	return err
}

// apply does a commit's steps. A move whose file is gone, or a delete of
// one, was done already.
func (g *Group) apply(root *os.Root, steps []step) error {
	for _, s := range steps {
		if s.To == "" {
			if err := root.Remove(s.From); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			removeEmpty(root, path.Dir(s.From))
			continue
		}
		if _, err := root.Lstat(s.From); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := root.MkdirAll(path.Dir(s.To), 0o700); err != nil {
			return err
		}
		if err := root.Rename(s.From, s.To); err != nil {
			return err
		}
	}
	return nil
}

// removeEmpty removes dir and the folders above it, up to the group's
// folder, while they are empty.
func removeEmpty(root *os.Root, dir string) {
	for ; dir != "." && dir != "/" && dir != ""; dir = path.Dir(dir) {
		if root.Remove(dir) != nil {
			return
		}
	}
}

// insert adds a span, keeping them in order, and returns its index.
func (st *state) insert(s span) int {
	i := sort.Search(len(st.Spans), func(i int) bool { return st.Spans[i].Lo > s.Lo })
	st.Spans = append(st.Spans, span{})
	copy(st.Spans[i+1:], st.Spans[i:])
	st.Spans[i] = s
	return i
}

// trim forgets what was pulled before cut (Unix ms): the files of those
// days are deleted.
func (st *state) trim(cut int64) {
	var out []span
	for _, s := range st.Spans {
		switch {
		case s.Hi < cut:
			continue
		case s.Lo < cut:
			s.Lo = cut
			if s.HiFrom < cut {
				s.HiFrom = cut
				s.Tail = tailFrom(s.Tail, cut)
			}
		}
		out = append(out, s)
	}
	st.Spans = out
}

// lose forgets that lo to hi was pulled.
func (st *state) lose(lo, hi int64) {
	var out []span
	for _, s := range st.Spans {
		if s.Hi < lo || s.Lo > hi {
			out = append(out, s)
			continue
		}
		if s.Lo < lo {
			l := s
			l.Hi, l.HiFrom = lo-1, min(s.HiFrom, lo)
			l.Tail = s.Tail[:len(s.Tail)-len(tailFrom(s.Tail, lo))]
			out = append(out, l)
		}
		if s.Hi > hi {
			s.Lo = hi + 1
			if s.HiFrom < s.Lo {
				s.HiFrom, s.Tail = s.Lo, tailFrom(s.Tail, s.Lo)
			}
			out = append(out, s)
		}
	}
	st.Spans = out
}

// did is the list of files once steps are done.
func did(files []string, steps []step) []string {
	gone := map[string]bool{}
	var out []string
	for _, s := range steps {
		switch {
		case s.To == "":
			gone[s.From] = true
		default:
			out = append(out, s.To)
		}
	}
	for _, f := range files {
		if !gone[f] {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// tailFrom is the part of a tail from time t on.
func tailFrom(tail [][2]int64, t int64) [][2]int64 {
	i := sort.Search(len(tail), func(i int) bool { return tail[i][0] >= t })
	return tail[i:]
}

// A gap is a time to pull, both ends in. prev, if not -1, is the span that
// ends just before it, which the pull carries on.
type gap struct {
	lo, hi int64
	prev   int
}

// nextGap is the first time from c to end that no span covers.
func (st *state) nextGap(c, end int64) (gap, bool) {
	prev := -1
	for i, s := range st.Spans {
		if s.Hi+1 < c {
			continue
		}
		if s.Lo <= c {
			c, prev = s.Hi+1, i
			continue
		}
		if c > end {
			return gap{}, false
		}
		return gap{lo: c, hi: min(s.Lo-1, end), prev: prev}, true
	}
	if c > end {
		return gap{}, false
	}
	return gap{lo: c, hi: end, prev: prev}, true
}
