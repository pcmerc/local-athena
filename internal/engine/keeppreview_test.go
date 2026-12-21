package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeepPreview(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	local, mirror := filepath.Join(dir, "logs"), filepath.Join(dir, "s3", "b", "AWSLogs")
	day := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	dayDir := func(root string, d int) string { return filepath.Join(root, day(d).Format("2006/01/02")) }
	for d := 1; d <= 10; d++ {
		var lines []string
		for h := 0; h < 24; h++ {
			lines = append(lines, albLine(day(d).Add(time.Duration(h)*time.Hour+30*time.Minute), 200, "10.0.0.1:80", "/a", 0.01))
		}
		writeGz(t, filepath.Join(dayDir(local, d), "f.log.gz"), lines...)
		writeGz(t, filepath.Join(dayDir(mirror, d), "m.log.gz"), albLine(day(d).Add(12*time.Hour), 503, "10.0.0.2:80", "/m", 0.02))
	}
	if err := os.WriteFile(filepath.Join(dayDir(mirror, 1), "notes.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "cache.duckdb")
	opts := Options{
		Sources: []Source{{Path: local}, {Path: mirror, Label: "s3://b/AWSLogs", Mirror: true}},
		DBPath:  db,
	}
	load := func(e *Engine) LoadStats {
		t.Helper()
		st, err := e.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	copies := func() int {
		n := 0
		for d := 1; d <= 10; d++ {
			if _, err := os.Stat(filepath.Join(dayDir(mirror, d), "m.log.gz")); err == nil {
				n++
			}
		}
		return n
	}
	const all = 10*24 + 10

	e := open(t, opts)
	load(e)
	if _, err := e.KeepPreview(ctx, 0, 0); err == nil {
		t.Error("a preview of no keep should be refused")
	}
	// 3 days back from Nov 10 23:30: rows from Nov 7 23:00 on, files from
	// Nov 6 on, as TestKeep cuts.
	p, err := e.KeepPreview(ctx, 72*time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	kept := int64(1 + 3*24 + 3)
	if p.Cut != "2026-11-07 23:00:00" || p.By != "age" || p.From != "2026-11-06" || p.Newest != "2026-11-10 23:30:00" {
		t.Errorf("cut %q by %q, from %q, newest %q", p.Cut, p.By, p.From, p.Newest)
	}
	if p.Rows != all || p.Drop != all-kept || len(p.Tables) != 1 || p.Tables[0].Drop != p.Drop || p.Tables[0].Kept != "2026-11-07 23:30:00" || p.Tables[0].Oldest != "2026-11-01 00:30:00" {
		t.Errorf("rows %d, drop %d (want %d of %d); tables %+v", p.Rows, p.Drop, all-kept, all, p.Tables)
	}
	if !p.Mirrors || p.Copies != 5 || p.CopyBytes <= 0 || p.KeptFrom != "" {
		t.Errorf("copies %d (%d bytes), mirrors %v, kept from %q", p.Copies, p.CopyBytes, p.Mirrors, p.KeptFrom)
	}
	if st := e.Stats(); st.Rows != all || copies() != 10 {
		t.Errorf("a preview deleted something: %d rows, %d copies", st.Rows, copies())
	}

	// By size: a limit the logs fit in cuts nothing; one they cannot fit
	// in keeps the newest hour, and says so.
	if p, err = e.KeepPreview(ctx, 0, 1<<40); err != nil || p.Cut != "" || p.Drop != 0 || p.SizeNow <= 0 || p.SizeKept != p.SizeNow || p.Copies != 0 {
		t.Errorf("a size that fits: %+v %v", p, err)
	}
	if p, err = e.KeepPreview(ctx, 72*time.Hour, 1); err != nil || p.By != "size" || !p.Over || p.Cut != "2026-11-10 23:00:00" || p.Drop != all-1 || p.AgeCut != "2026-11-07 23:00:00" {
		t.Errorf("a size too small: %+v %v", p, err)
	}
	e.Close()

	// Cut for real, then a run that holds the cut reads the same files,
	// imports nothing and cuts nothing.
	o := opts
	o.Keep = 72 * time.Hour
	e = open(t, o)
	if st := load(e); st.Rows != kept || st.CopiesDeleted != 5 {
		t.Fatalf("the keep: %d rows, %d copies deleted", st.Rows, st.CopiesDeleted)
	}
	e.Close()
	o = opts
	o.KeepHold = true
	e = open(t, o)
	if st := load(e); st.Rows != kept || st.FilesLoadedNow != 0 || st.RowsDropped != 0 || st.KeptFrom != "" {
		t.Errorf("held: %d rows, %d files imported, %d dropped, kept from %q", st.Rows, st.FilesLoadedNow, st.RowsDropped, st.KeptFrom)
	}
	// A shorter keep: Nov 9 23:00 on, files from Nov 8.
	if p, err = e.KeepPreview(ctx, 24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if want := int64(1 + 25 + 23 + 1); p.KeptFrom != "2026-11-07 23:00:00" || p.Cut != "2026-11-09 23:00:00" || p.Drop != want || p.Copies != 2 {
		t.Errorf("shorter: kept from %q, cut %q, drop %d (want %d), copies %d", p.KeptFrom, p.Cut, p.Drop, want, p.Copies)
	}
	// A longer one finds nothing left to cut: that went with the last.
	if p, err = e.KeepPreview(ctx, 120*time.Hour, 0); err != nil || p.Drop != 0 || p.Copies != 0 || p.Cut != "2026-11-05 23:00:00" {
		t.Errorf("longer: %+v %v", p, err)
	}
	e.Close()
	e = open(t, opts)
	defer e.Close()
	var left int
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+metaTable+" WHERE key LIKE 'keep:%'").Scan(&left)
	if left == 0 {
		t.Error("holding the keep forgot where it cut")
	}

	// A preview waits for a load, as long as it is let.
	e.loadMu.Lock()
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := e.KeepPreview(cctx, time.Hour, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("while a load runs: %v", err)
	}
	e.loadMu.Unlock()
}

func TestKeepPreviewLazy(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "2026", "11", "01", "f.log.gz"), albLine(time.Date(2026, 11, 1, 1, 0, 0, 0, time.UTC), 200, "10.0.0.1:80", "/a", 0.01))
	e := open(t, Options{Sources: []Source{{Path: dir}}, Lazy: true})
	defer e.Close()
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.KeepPreview(context.Background(), time.Hour, 0); !errors.Is(err, ErrKeepLazy) {
		t.Errorf("lazy: %v", err)
	}
}
