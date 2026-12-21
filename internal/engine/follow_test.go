package engine

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Following picks up new files, counts a generation only when the data
// changed, and keeps the data it has when a check fails.
func TestFollow(t *testing.T) {
	for _, mode := range []string{"cache", "memory", "lazy"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "logs")
			writeGz(t, filepath.Join(src, "2018/07/02/a.log.gz"), lineFull)
			var fail atomic.Bool
			o := Options{Source: src, Refresh: func(context.Context, DateRange) error {
				if fail.Load() {
					return errors.New("access denied")
				}
				return nil
			}}
			switch mode {
			case "cache":
				o.DBPath = filepath.Join(dir, "cache.duckdb")
			case "lazy":
				o.Lazy = true
			}
			e := open(t, o)
			if _, err := e.Load(context.Background()); err != nil {
				t.Fatal(err)
			}
			if g := e.Status().Generation; g != 1 {
				t.Fatalf("generation after the first load: %d", g)
			}
			if e.Info().Follow != nil {
				t.Fatal("Info().Follow is set before following")
			}

			var mu sync.Mutex
			var checks []error
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				e.Follow(ctx, 20*time.Millisecond, func(_ LoadStats, err error) {
					mu.Lock()
					checks = append(checks, err)
					mu.Unlock()
				})
				close(done)
			}()
			defer func() { cancel(); <-done }()
			nChecks := func() int { mu.Lock(); defer mu.Unlock(); return len(checks) }
			waitFor := func(what string, ok func() bool) {
				t.Helper()
				deadline := time.Now().Add(10 * time.Second)
				for !ok() {
					if time.Now().After(deadline) {
						t.Fatalf("timed out waiting for %s; status %+v, follow %+v", what, e.Status(), e.Status().Follow)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}

			// Checks that find nothing new leave the generation alone.
			waitFor("3 checks", func() bool { return nChecks() >= 3 })
			if st := e.Status(); st.Generation != 1 || st.Follow == nil || st.Follow.CheckedAt == "" || st.Follow.EverySeconds != 0.02 {
				t.Fatalf("after quiet checks: %+v, follow %+v", st, st.Follow)
			}

			// A new file: the next check imports it.
			writeGz(t, filepath.Join(src, "2018/07/03/b.log.gz"), lineOld, lineOld)
			waitFor("the new file", func() bool { return e.Status().Rows == 3 })
			st := e.Status()
			if st.Generation != 2 || st.Files != 2 || st.ChangedAt == "" {
				t.Fatalf("after a new file: %+v", st)
			}
			if got := one(t, e, "SELECT count(*) FROM alb_logs"); got[0] != int64(3) {
				t.Fatalf("rows in the table: %v", got[0])
			}

			// A failing check (an S3 sync, say) is reported, keeps the data,
			// and backs off; the next good one clears the error.
			fail.Store(true)
			waitFor("a failed check", func() bool { f := e.Status().Follow; return f.Error != "" })
			f := e.Status().Follow
			if f.Error != "access denied" || f.Failures < 1 {
				t.Fatalf("failed check: %+v", f)
			}
			next, _ := time.Parse(time.RFC3339, f.NextAt)
			checked, _ := time.Parse(time.RFC3339, f.CheckedAt)
			if next.Before(checked) {
				t.Fatalf("next check %s before the last one %s", f.NextAt, f.CheckedAt)
			}
			if st := e.Status(); st.Rows != 3 || st.Generation != 2 {
				t.Fatalf("data after a failed check: %+v", st)
			}
			fail.Store(false)
			waitFor("recovery", func() bool { return e.Status().Follow.Error == "" })
			if f := e.Status().Follow; f.Failures != 0 {
				t.Fatalf("after recovery: %+v", f)
			}
			mu.Lock()
			sawErr := false
			for _, err := range checks {
				sawErr = sawErr || err != nil
			}
			mu.Unlock()
			if !sawErr {
				t.Fatal("report was not told about the failed check")
			}
			if e.Info().Follow == nil {
				t.Fatal("Info().Follow is nil while following")
			}
		})
	}
}

// Follow stops when its context ends, and does nothing with no interval.
func TestFollowStops(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.Follow(context.Background(), 0, nil) // returns at once
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Follow(ctx, time.Hour, nil); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Follow did not return when its context ended")
	}
}

// A Wake checks at once, says so to Refresh, and leaves the interval be.
func TestFollowWake(t *testing.T) {
	defer func(g, p time.Duration) { wakeGather, wakeGap = g, p }(wakeGather, wakeGap)
	wakeGather, wakeGap = 5*time.Millisecond, 50*time.Millisecond
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	woken := make(chan bool, 10)
	e := open(t, Options{Source: dir, Refresh: func(ctx context.Context, _ DateRange) error {
		woken <- Woken(ctx)
		return nil
	}})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w := <-woken; w {
		t.Fatal("the first load was woken")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.Wake()
	e.Wake() // one check for both
	go e.Follow(ctx, time.Hour, nil)
	started := time.Now()
	select {
	case w := <-woken:
		if !w {
			t.Error("the check for a Wake did not say so")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no check after a Wake")
	}
	e.Wake()
	select {
	case <-woken:
		if time.Since(started) < wakeGap {
			t.Errorf("checks %s apart, closer than %s", time.Since(started), wakeGap)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no check after a second Wake")
	}
	select {
	case <-woken:
		t.Error("two Wakes made two checks")
	case <-time.After(100 * time.Millisecond):
	}
	if f := e.Status().Follow; f == nil || f.CheckedAt == "" || f.EverySeconds != 3600 {
		t.Errorf("status: %+v", f)
	}
	if Woken(context.Background()) || !Woken(WokenContext(context.Background())) {
		t.Error("Woken")
	}
}
