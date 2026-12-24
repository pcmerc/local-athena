package cwlogs

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

func sources(t *testing.T, c *Client) []engine.Source {
	t.Helper()
	s, err := c.Sources()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// reader is an engine that pulls a log group, and deletes its files once it
// has read them.
type reader struct {
	t    *testing.T
	fake *fakeLogs
	clk  *clock
	c    *Client
	opts engine.Options
	e    *engine.Engine
}

func newReader(t *testing.T) *reader {
	t.Helper()
	r := &reader{t: t, fake: &fakeLogs{page: 100, groups: map[string]*fakeGroup{"/app": {}}}, clk: &clock{t: testNow}}
	r.c = openTest(t, r.fake, "cloudwatch:/app", t.TempDir(), r.clk, "")
	rules := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(rules, []byte("text quimby\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hide, err := hidepaths.Open(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	r.opts = engine.Options{Sources: sources(t, r.c), DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Hide: hide, RollupRows: -1,
		Refresh: func(ctx context.Context, d engine.DateRange) error {
			_, err := r.c.Pull(ctx, d, false)
			return err
		}}
	r.open()
	t.Cleanup(func() { r.e.Close() })
	return r
}

func (r *reader) open() {
	r.t.Helper()
	if r.e != nil {
		r.e.Close()
	}
	var err error
	if r.e, err = engine.Open(r.opts); err != nil {
		r.t.Fatal(err)
	}
}

func (r *reader) add(at time.Time) {
	r.fake.add("/app", at, fmt.Sprintf("event %d of quimby", len(r.fake.groups["/app"].events)+1))
}

// check loads, and compares the rows with the events from since on: each is
// there once. No file of events is left.
func (r *reader) check(what string, since time.Time) engine.LoadStats {
	r.t.Helper()
	st, err := r.e.Load(context.Background())
	if err != nil {
		r.t.Fatalf("%s: %v", what, err)
	}
	if st.DownloadsLeft != "" || st.HideProblem != "" {
		r.t.Errorf("%s: %q, %q", what, st.DownloadsLeft, st.HideProblem)
	}
	var want []string
	for _, ev := range r.fake.groups["/app"].events {
		if ev.TS >= since.UnixMilli() && ev.TS <= r.clk.now().UnixMilli() {
			want = append(want, strings.ReplaceAll(ev.Msg, "quimby", hidepaths.Hidden))
		}
	}
	got := strings.Split(queryRow(r.t, r.e, "SELECT string_agg(message, '|') FROM cloudwatch_logs"), "|")
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		var diff []string
		for i := range max(len(got), len(want)) {
			if i >= len(got) || i >= len(want) || got[i] != want[i] {
				diff = append(diff, fmt.Sprint(got[min(i, len(got)):min(i+3, len(got))], want[min(i, len(want)):min(i+3, len(want))]))
				break
			}
		}
		r.t.Fatalf("%s: %d rows, want %d: from %s on", what, len(got), len(want), diff)
	}
	if left := files(r.t, r.c.Groups()[0].dir); len(left) > 0 {
		r.t.Errorf("%s: left %v", what, left)
	}
	return st
}

func (r *reader) state() *state {
	r.t.Helper()
	g := r.c.Groups()[0]
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	defer root.Close()
	st, err := g.readState(root)
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

func TestPullDeleted(t *testing.T) {
	r := newReader(t)
	day := testNow.Add(-24 * time.Hour)
	for h := range 6 {
		for m := range 3 {
			r.add(testNow.Add(-time.Duration(h*3)*time.Hour - time.Duration(m*7+1)*time.Minute))
		}
	}
	st := r.check("the first", day)
	if st.DownloadsDeleted != 6 || len(r.state().Files) != 6 {
		t.Errorf("%d deleted, %d listed", st.DownloadsDeleted, len(r.state().Files))
	}
	// On from there: nothing is pulled twice.
	r.clk.set(testNow.Add(10 * time.Minute))
	r.add(testNow.Add(-time.Minute))
	r.add(testNow.Add(5 * time.Minute))
	r.fake.starts = nil
	r.check("ten minutes on", day)
	if len(r.fake.starts) != 1 || r.fake.starts[0] < testNow.Add(-10*time.Minute).UnixMilli() {
		t.Errorf("pulled again from %v", r.fake.starts)
	}
	// Two days on, only what is new is asked for; then the cache goes, and
	// what was in it is pulled again, though it is from before the last day.
	r.clk.set(testNow.Add(48 * time.Hour))
	r.add(testNow.Add(47 * time.Hour))
	r.check("two days on", day)
	r.e.Close()
	r.e = nil
	if err := os.Remove(r.opts.DBPath); err != nil {
		t.Fatal(err)
	}
	r.open()
	r.fake.failAt = r.fake.calls + 2 // it stops half way
	if _, err := r.e.Load(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if len(r.state().Lost) == 0 {
		t.Error("what is still to be pulled again is not written down")
	}
	r.check("a new cache", day)
	if n := len(r.state().Lost); n != 0 {
		t.Errorf("%d hours still count as lost", n)
	}
	// --rebuild, and the refresh after it.
	r.opts.Rebuild = true
	r.open()
	r.check("--rebuild", day)
	calls := r.fake.calls
	if st := r.check("after --rebuild", day); r.fake.calls > calls+1 || st.FilesLoadedNow != 0 {
		t.Errorf("a refresh after --rebuild pulled %d times and read %d files", r.fake.calls-calls, st.FilesLoadedNow)
	}
	r.opts.Rebuild = false
	// --since for a day, and without it again.
	r.opts.Dates = engine.DateRange{Since: testNow.Add(48 * time.Hour).Truncate(24 * time.Hour)}
	r.c.o.Since = r.opts.Dates.Since
	r.open()
	if _, err := r.e.Load(context.Background()); err != nil && !strings.Contains(err.Error(), "no") {
		t.Fatal(err)
	}
	r.opts.Dates, r.c.o.Since = engine.DateRange{}, time.Time{}
	r.open()
	r.check("without --since again", day)
}

// A state an earlier version wrote lists no files: they are listed before
// any is deleted.
func TestPullDeletedOldState(t *testing.T) {
	r := newReader(t)
	r.add(testNow.Add(-3 * time.Hour))
	r.add(testNow.Add(-time.Hour))
	if _, err := r.c.Pull(context.Background(), engine.DateRange{}, true); err != nil {
		t.Fatal(err)
	}
	g := r.c.Groups()[0]
	old := func() {
		t.Helper()
		st := r.state()
		st.Files = nil
		b, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(g.dir, ".state.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old()
	// Nothing is pulled this time, say because another is pulling.
	pull := r.opts.Refresh
	r.opts.Refresh = nil
	r.open()
	r.check("read with no pull", testNow.Add(-24*time.Hour))
	if n := len(r.state().Files); n != 2 {
		t.Errorf("%d files listed", n)
	}
	r.opts.Refresh = pull
	r.open()
	calls := r.fake.calls
	r.check("and then with one", testNow.Add(-24*time.Hour))
	if r.fake.calls > calls+1 {
		t.Errorf("%d calls", r.fake.calls-calls)
	}
}

// Whatever happens to the files and the cache, the rows are the events.
func TestPullDeletedAtRandom(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	rnd := rand.New(rand.NewPCG(seed, 1))
	t.Logf("seed %d", seed)
	r := newReader(t)
	now := testNow
	first := now.Add(-24 * time.Hour)
	r.add(now.Add(-time.Hour))
	r.check("the first", first)
	for step := range 25 {
		if t.Failed() {
			t.Fatalf("at step %d", step)
		}
		what := fmt.Sprintf("step %d", step)
		for range rnd.IntN(4) {
			r.add(now.Add(-time.Duration(rnd.IntN(100)) * time.Second))
		}
		now = now.Add(time.Duration(1+rnd.IntN(50)) * time.Minute)
		r.clk.set(now)
		g := r.c.Groups()[0]
		switch rnd.IntN(9) {
		case 0:
			what += ", the cache forgets a file"
			files := strings.Split(queryRow(t, r.e, "SELECT DISTINCT source_file FROM cloudwatch_logs ORDER BY 1"), "\n")
			f := files[rnd.IntN(len(files))]
			if f != "" {
				if _, err := r.e.DB().Exec("DELETE FROM _local_athena_files WHERE ends_with(replace(path, '\\', '/'), ?)", strings.TrimPrefix(f, "cloudwatch:/app")); err != nil {
					t.Fatal(err)
				}
				if _, err := r.e.DB().Exec("DELETE FROM cloudwatch_logs WHERE source_file = ?", f); err != nil {
					t.Fatal(err)
				}
			}
		case 1:
			what += ", pulled and not read, and one deleted"
			if _, err := r.c.Pull(context.Background(), engine.DateRange{}, true); err == nil {
				for _, names := range files(t, g.dir) {
					os.Remove(filepath.Join(g.dir, names[rnd.IntN(len(names))]))
				}
			}
		case 2:
			what += ", --rebuild"
			r.opts.Rebuild = true
			r.open()
			r.opts.Rebuild = false
		case 3:
			what += ", failing first"
			r.fake.failAt = r.fake.calls + 1 + rnd.IntN(2)
			r.e.Load(context.Background())
			r.fake.failAt = 0
		case 4:
			what += ", the folder is gone"
			if err := os.RemoveAll(g.dir); err != nil {
				t.Fatal(err)
			}
		}
		r.add(now.Add(-time.Duration(rnd.IntN(60)) * time.Second))
		now = now.Add(time.Minute)
		r.clk.set(now)
		r.check(what, first)
	}
}

func TestLose(t *testing.T) {
	at := func(lo, hi, from int64, tail ...int64) span {
		s := span{Lo: lo, Hi: hi, HiFrom: from}
		for _, x := range tail {
			s.Tail = append(s.Tail, [2]int64{x, x})
		}
		return s
	}
	for _, c := range []struct {
		name   string
		lo, hi int64
		want   []span
	}{
		{"the middle", 40, 49, []span{at(10, 39, 40), at(50, 100, 90, 92, 95), at(200, 300, 300)}},
		{"in the tail", 93, 95, []span{at(10, 92, 90, 92), at(96, 100, 96), at(200, 300, 300)}},
		{"the end", 80, 150, []span{at(10, 79, 80), at(200, 300, 300)}},
		{"one whole", 5, 199, []span{at(200, 300, 300)}},
		{"across", 60, 250, []span{at(10, 59, 60), at(251, 300, 300)}},
		{"none", 101, 199, []span{at(10, 100, 90, 92, 95), at(200, 300, 300)}},
	} {
		st := &state{Spans: []span{at(10, 100, 90, 92, 95), at(200, 300, 300)}}
		st.lose(c.lo, c.hi)
		if fmt.Sprint(st.Spans) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", c.name, st.Spans, c.want)
		}
		if err := st.check(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
