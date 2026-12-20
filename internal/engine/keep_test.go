package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeepCutoff(t *testing.T) {
	at := func(s string) time.Time { tm, _ := time.Parse(time.RFC3339, s); return tm }
	now := at("2026-12-20T10:30:00Z")
	for _, c := range []struct {
		newest    string
		d         time.Duration
		cut, from string
	}{
		{"2026-11-10T23:30:00Z", 72 * time.Hour, "2026-11-07T23:00:00Z", "2026-11-06T00:00:00Z"},
		{"2026-11-10T00:10:00Z", 24 * time.Hour, "2026-11-09T00:00:00Z", "2026-11-08T00:00:00Z"},
		// Logs from the future (a clock off): counted from now.
		{"2027-01-01T00:00:00Z", 24 * time.Hour, "2026-12-19T10:00:00Z", "2026-12-18T00:00:00Z"},
		// No logs yet: from now.
		{"", 2 * time.Hour, "2026-12-20T08:00:00Z", "2026-12-19T00:00:00Z"},
	} {
		var newest time.Time
		if c.newest != "" {
			newest = at(c.newest)
		}
		if got := KeepCutoff(newest, now, c.d); !got.Equal(at(c.cut)) {
			t.Errorf("KeepCutoff(%s, %s) = %s, want %s", c.newest, c.d, got, c.cut)
		}
		if got := KeepFrom(newest, now, c.d); !got.Equal(at(c.from)) {
			t.Errorf("KeepFrom(%s, %s) = %s, want %s", c.newest, c.d, got, c.from)
		}
	}
}

func TestKeep(t *testing.T) {
	old := hourlyMaxShare
	hourlyMaxShare = 0 // hourly summaries however small the table
	t.Cleanup(func() { hourlyMaxShare = old })
	ctx := context.Background()
	dir := t.TempDir()
	local, mirror, outside := filepath.Join(dir, "logs"), filepath.Join(dir, "s3", "b", "AWSLogs"), filepath.Join(dir, "outside")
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
	// A file with no date in its path, holding an old row and a recent one.
	writeGz(t, filepath.Join(local, "extra", "undated.log.gz"),
		albLine(day(2).Add(5*time.Hour), 404, "10.0.0.1:80", "/u", 0.01),
		albLine(day(9).Add(5*time.Hour), 404, "10.0.0.1:80", "/u", 0.01))
	// In the downloads, a note and a link to an old dated file elsewhere:
	// neither is a download to delete.
	writeGz(t, filepath.Join(outside, "2026", "11", "01", "x.log.gz"), albLine(day(1), 200, "10.0.0.1:80", "/x", 0.01))
	if err := os.WriteFile(filepath.Join(dayDir(mirror, 1), "notes.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dayDir(mirror, 2), "link.log.gz")
	if err := os.Symlink(filepath.Join(outside, "2026", "11", "01", "x.log.gz"), link); err != nil {
		t.Fatal(err)
	}

	db := filepath.Join(dir, "cache.duckdb")
	opts := func(keep time.Duration) Options {
		return Options{
			Sources:    []Source{{Path: local}, {Path: mirror, Label: "s3://b/AWSLogs", Mirror: true}},
			DBPath:     db,
			Keep:       keep,
			RollupRows: 1,
		}
	}
	count := func(e *Engine, where string) int64 {
		t.Helper()
		var n int64
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM alb_logs WHERE "+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	addsUp := func(e *Engine, cut time.Time) {
		t.Helper()
		if ok, err := e.rollupAddsUp(ctx, "alb_logs"); err != nil || !ok {
			t.Errorf("summaries don't add up to the table: %v %v", ok, err)
		}
		for name, col := range map[string]string{rollupTable("alb_logs"): "minute", hourlyTable("alb_logs"): "hour"} {
			if !e.tableExists(ctx, e.db, name) {
				t.Errorf("no %s", name)
				continue
			}
			var early int64
			if err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %s WHERE %s < %s", name, col, tsLiteral(cut))).Scan(&early); err != nil {
				t.Fatal(err)
			}
			if early > 0 {
				t.Errorf("%s has %d rows before the cut", name, early)
			}
		}
	}
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	load := func(e *Engine) LoadStats {
		t.Helper()
		st, err := e.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	// 3 days back from the newest log (Nov 10 23:30): rows from Nov 7
	// 23:00 on, files from Nov 6 on.
	cut := time.Date(2026, 11, 7, 23, 0, 0, 0, time.UTC)
	e := open(t, opts(72*time.Hour))
	st := load(e)
	if st.KeptFrom != "2026-11-07 23:00:00" {
		t.Errorf("kept from %q", st.KeptFrom)
	}
	const all = 10*24 + 10 + 2
	kept := int64(1 + 3*24 + 3 + 1) // Nov 7 23:30, Nov 8-10; the copies of Nov 8-10; the undated row of Nov 9
	if st.Rows != kept || st.RowsDropped != all-kept || count(e, "time < "+tsLiteral(cut)) != 0 {
		t.Errorf("rows %d, dropped %d; want %d and %d", st.Rows, st.RowsDropped, kept, all-kept)
	}
	if st.CopiesDeleted != 5 || st.CopyBytesDeleted <= 0 {
		t.Errorf("copies deleted: %d (%d bytes), want 5", st.CopiesDeleted, st.CopyBytesDeleted)
	}
	addsUp(e, cut)
	for d := 1; d <= 10; d++ {
		if !exists(filepath.Join(dayDir(local, d), "f.log.gz")) {
			t.Errorf("a file in your own folder was deleted: day %d", d)
		}
		m := filepath.Join(dayDir(mirror, d), "m.log.gz")
		if gone := !exists(m); gone != (d < 6) {
			t.Errorf("download of day %d: gone %v", d, gone)
		}
	}
	if !exists(filepath.Join(dayDir(mirror, 1), "notes.txt")) || !exists(link) || !exists(filepath.Join(outside, "2026", "11", "01", "x.log.gz")) {
		t.Error("deleted a file that is not a download, or followed a link")
	}
	if exists(dayDir(mirror, 3)) || !exists(dayDir(mirror, 1)) || !exists(dayDir(mirror, 6)) {
		t.Error("emptied day folders should go, and only those")
	}

	// The next load reads files from Nov 6 on: nothing is imported again.
	st = load(e)
	if st.Rows != kept || st.FilesLoadedNow != 0 || st.RowsDropped != 0 || st.CopiesDeleted != 0 {
		t.Errorf("second load: rows %d, %d files imported, %d dropped, %d deleted", st.Rows, st.FilesLoadedNow, st.RowsDropped, st.CopiesDeleted)
	}
	e.Close()

	// A new run starts from the cut it finds in the cache.
	e = open(t, opts(72*time.Hour))
	st = load(e)
	if st.Rows != kept || st.FilesLoadedNow != 0 {
		t.Errorf("after a restart: rows %d, %d files imported", st.Rows, st.FilesLoadedNow)
	}
	e.Close()

	// A longer keep imports again what it now covers: everything from Nov
	// 5 23:00 on, but for the downloads already deleted.
	cut = time.Date(2026, 11, 5, 23, 0, 0, 0, time.UTC)
	e = open(t, opts(120*time.Hour))
	st = load(e)
	kept = 1 + 5*24 + 5 + 1 // Nov 5 23:30, Nov 6-10; the copies left (Nov 6-10); the undated row
	if st.Rows != kept || count(e, "time < "+tsLiteral(cut)) != 0 || st.KeptFrom != "2026-11-05 23:00:00" {
		t.Errorf("longer keep: rows %d (want %d), kept from %q", st.Rows, kept, st.KeptFrom)
	}
	addsUp(e, cut)
	if st = load(e); st.FilesLoadedNow != 0 || st.Rows != kept {
		t.Errorf("longer keep, again: %d files imported, rows %d", st.FilesLoadedNow, st.Rows)
	}
	e.Close()

	// No keep: every row of every file still there comes back, once.
	e = open(t, opts(0))
	st = load(e)
	if want := int64(10*24 + 5 + 2); st.Rows != want || st.KeptFrom != "" {
		t.Errorf("no keep: rows %d, want %d; kept from %q", st.Rows, want, st.KeptFrom)
	}
	if ok, err := e.rollupAddsUp(ctx, "alb_logs"); err != nil || !ok {
		t.Errorf("summaries don't add up after the keep went: %v %v", ok, err)
	}
	if st = load(e); st.FilesLoadedNow != 0 {
		t.Errorf("no keep, again: %d files imported", st.FilesLoadedNow)
	}
	var left int
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+metaTable+" WHERE key LIKE 'keep:%'").Scan(&left)
	if left != 0 {
		t.Errorf("%d keep entries left in the meta table", left)
	}
}

// In memory (--no-cache), the cut is the same, and nothing is kept between
// runs.
func TestKeepInMemory(t *testing.T) {
	dir := t.TempDir()
	for d := 1; d <= 4; d++ {
		at := time.Date(2026, 11, d, 12, 0, 0, 0, time.UTC)
		writeGz(t, filepath.Join(dir, at.Format("2006/01/02"), "f.log.gz"), albLine(at, 200, "10.0.0.1:80", "/a", 0.01))
	}
	e := open(t, Options{Source: dir, Keep: 36 * time.Hour})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// From Nov 4 12:00 less 36 h: Nov 3 00:00.
	if st.Rows != 2 || st.RowsDropped != 2 || st.KeptFrom != "2026-11-03 00:00:00" || st.CopiesDeleted != 0 {
		t.Errorf("rows %d, dropped %d, kept from %q, %d deleted", st.Rows, st.RowsDropped, st.KeptFrom, st.CopiesDeleted)
	}
	if st, err = e.Load(context.Background()); err != nil || st.Rows != 2 || st.FilesLoadedNow != 0 {
		t.Errorf("again: rows %d, %d imported, %v", st.Rows, st.FilesLoadedNow, err)
	}
}
