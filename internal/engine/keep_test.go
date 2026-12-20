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

func TestKeepFit(t *testing.T) {
	h := func(d, hr int) time.Time { return time.Date(2026, 11, d, hr, 0, 0, 0, time.UTC) }
	day := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	// 10 bytes a row; 3 hours on each of Nov 8-10; copies of 100 bytes a
	// day; 5 bytes of copies with no date.
	s := &keepSizes{perRow: 10, fixed: 5}
	for d := 10; d >= 8; d-- {
		for hr := 2; hr >= 0; hr-- {
			s.hours, s.rows = append(s.hours, h(d, hr)), append(s.rows, 1)
		}
		s.days, s.copies = append(s.days, day(d)), append(s.copies, 100)
	}
	if got := s.kept(time.Time{}); got != 9*10+300+5 {
		t.Errorf("kept, uncut: %d", got)
	}
	// Cut at Nov 9 01:00: 5 rows, the copies of Nov 8-10.
	if got := s.kept(h(9, 1)); got != 5*10+300+5 {
		t.Errorf("kept from Nov 9 01:00: %d", got)
	}
	for _, c := range []struct {
		limit int64
		cut   time.Time
		over  bool
	}{
		{1000, time.Time{}, false},
		{395, time.Time{}, false},
		{394, h(8, 1), false},
		{365, h(9, 0), false}, // 6 rows and 3 days of copies
		{364, h(9, 1), false},
		{345, h(9, 2), false},
		{300, h(10, 0), false},
		// From Nov 10 on, the copies of Nov 9 and 10 stay: 205 and up.
		{235, h(10, 0), false},
		{215, h(10, 2), false},
		{214, h(10, 2), true},
		{0, h(10, 2), true},
	} {
		cut, over := s.fit(c.limit)
		if !cut.Equal(c.cut) || over != c.over {
			t.Errorf("fit(%d) = %s, %v; want %s, %v", c.limit, cut, over, c.cut, c.over)
		}
		if !over && s.kept(cut) > c.limit {
			t.Errorf("fit(%d) keeps %d", c.limit, s.kept(cut))
		}
	}
	// Copies from before the first row's day count too.
	s.days, s.copies = append(s.days, day(1)), append(s.copies, 1000)
	if cut, over := s.fit(500); !cut.Equal(h(8, 0)) || over {
		t.Errorf("with an old copy: %s %v", cut, over)
	}
}

func TestKeepDays(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	bytes := map[time.Time]int64{day(1): 50, day(2): 10, day(3): 10, day(5): 30}
	for _, c := range []struct {
		limit int64
		from  time.Time
	}{
		{100, time.Time{}}, {99, day(2)}, {50, day(2)}, {49, day(3)}, {30, day(5)}, {1, day(5)},
	} {
		if got := KeepDays(bytes, c.limit); !got.Equal(c.from) {
			t.Errorf("KeepDays(%d) = %s, want %s", c.limit, got, c.from)
		}
	}
	if got := KeepDays(nil, 1); !got.IsZero() {
		t.Errorf("no days: %s", got)
	}
}

// keepBySizeLogs writes Nov 1-10 of downloads, 24 rows a day, and a file
// of your own on Nov 3; it gives the downloads' folder and their sizes.
func keepBySizeLogs(t *testing.T) (dir, mirror string, size map[int]int64) {
	t.Helper()
	dir = t.TempDir()
	mirror = filepath.Join(dir, "s3", "b", "AWSLogs")
	size = map[int]int64{}
	for d := 1; d <= 10; d++ {
		at := time.Date(2026, 11, d, 0, 30, 0, 0, time.UTC)
		var lines []string
		for h := 0; h < 24; h++ {
			lines = append(lines, albLine(at.Add(time.Duration(h)*time.Hour), 200, "10.0.0.2:80", "/m", 0.02))
		}
		p := filepath.Join(mirror, at.Format("2006/01/02"), "m.log.gz")
		writeGz(t, p, lines...)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		size[d] = fi.Size()
	}
	writeGz(t, filepath.Join(dir, "logs", "2026", "11", "03", "f.log.gz"),
		albLine(time.Date(2026, 11, 3, 1, 0, 0, 0, time.UTC), 200, "10.0.0.1:80", "/a", 0.01))
	return dir, mirror, size
}

// In memory there is no cache file: a size limit counts the downloads
// only, which makes the cut exact. Once over, it cuts to 1/32 under the
// limit: room is the least limit that leaves n bytes after that.
func TestKeepBySize(t *testing.T) {
	ctx := context.Background()
	room := func(n int64) int64 {
		l := n
		for l-l/keepSlack < n {
			l++
		}
		return l
	}
	for _, c := range []struct {
		name    string
		keep    time.Duration
		limit   func(size map[int]int64) int64
		from    string
		rows    int64
		deleted int
		kept    func(size map[int]int64) int64
		over    bool
	}{
		{
			// Cut on Nov 9, the copies of Nov 8-10 stay: they fit.
			name:  "fits three days",
			limit: func(s map[int]int64) int64 { return room(s[8] + s[9] + s[10]) },
			from:  "2026-11-09 00:00:00", rows: 48, deleted: 7,
			kept: func(s map[int]int64) int64 { return s[8] + s[9] + s[10] },
		},
		{
			name:  "one byte short of three days",
			limit: func(s map[int]int64) int64 { return room(s[8]+s[9]+s[10]) - 1 },
			from:  "2026-11-10 00:00:00", rows: 24, deleted: 8,
			kept: func(s map[int]int64) int64 { return s[9] + s[10] },
		},
		{
			// The newest hour stays, however small the limit.
			name:  "too small",
			limit: func(map[int]int64) int64 { return 1 },
			from:  "2026-11-10 23:00:00", rows: 1, deleted: 8,
			kept: func(s map[int]int64) int64 { return s[9] + s[10] },
			over: true,
		},
		{
			name:  "everything fits",
			limit: func(map[int]int64) int64 { return 1 << 40 },
			rows:  241,
			kept: func(s map[int]int64) int64 {
				var n int64
				for _, b := range s {
					n += b
				}
				return n
			},
		},
		{
			// With an age too, the later cut wins: 12 hours.
			name: "age and size", keep: 12 * time.Hour,
			limit: func(map[int]int64) int64 { return 1 << 40 },
			from:  "2026-11-10 11:00:00", rows: 13, deleted: 8,
			kept: func(s map[int]int64) int64 { return s[9] + s[10] },
		},
		{
			name: "size and age", keep: 72 * time.Hour,
			limit: func(s map[int]int64) int64 { return room(s[9] + s[10]) },
			from:  "2026-11-10 00:00:00", rows: 24, deleted: 8,
			kept: func(s map[int]int64) int64 { return s[9] + s[10] },
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, mirror, size := keepBySizeLogs(t)
			e := open(t, Options{
				Sources:   []Source{{Path: filepath.Join(dir, "logs")}, {Path: mirror, Label: "s3://b/AWSLogs", Mirror: true}},
				Keep:      c.keep,
				KeepBytes: c.limit(size),
			})
			st, err := e.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.KeptFrom != c.from || st.Rows != c.rows || st.CopiesDeleted != c.deleted || st.KeptBytes != c.kept(size) || st.KeepOver != c.over {
				t.Errorf("kept from %q, rows %d, %d deleted, %d bytes kept, over %v; want %q, %d, %d, %d, %v",
					st.KeptFrom, st.Rows, st.CopiesDeleted, st.KeptBytes, st.KeepOver, c.from, c.rows, c.deleted, c.kept(size), c.over)
			}
			if _, err := os.Stat(filepath.Join(dir, "logs", "2026", "11", "03", "f.log.gz")); err != nil {
				t.Errorf("a file of your own: %v", err)
			}
			// Nothing new: the sizes are not measured again, and nothing
			// changes.
			again, err := e.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if again.KeptFrom != st.KeptFrom || again.Rows != st.Rows || again.RowsDropped != 0 || again.KeptBytes != st.KeptBytes || again.FilesLoadedNow != 0 {
				t.Errorf("again: kept from %q, rows %d, %d dropped, %d bytes, %d imported",
					again.KeptFrom, again.Rows, again.RowsDropped, again.KeptBytes, again.FilesLoadedNow)
			}
		})
	}
}

// With a cache file, its used space counts too, shared out over the rows.
// The cut is where it fits; a larger limit imports again what it now
// covers, and a smaller one cuts further.
func TestKeepBySizeCached(t *testing.T) {
	ctx := context.Background()
	dir, mirror, _ := keepBySizeLogs(t)
	local := filepath.Join(dir, "logs")
	// Enough rows that they, not the cache file's own space, take most of
	// it: 100 an hour.
	const perHour = 100
	for d := 1; d <= 10; d++ {
		at := time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC)
		var lines []string
		for m := 0; m < 24*perHour; m++ {
			lines = append(lines, albLine(at.Add(time.Duration(m)*time.Hour/perHour), 200, "10.0.0.1:80", fmt.Sprintf("/a/%d", m%50), 0.01))
		}
		writeGz(t, filepath.Join(local, at.Format("2006/01/02"), "g.log.gz"), lines...)
	}
	db := filepath.Join(dir, "cache.duckdb")
	opts := func(keep time.Duration, limit int64) Options {
		return Options{
			Sources: []Source{{Path: local}, {Path: mirror, Label: "s3://b/AWSLogs", Mirror: true}},
			DBPath:  db, Keep: keep, KeepBytes: limit, RollupRows: 1,
		}
	}
	load := func(e *Engine) LoadStats {
		t.Helper()
		st, err := e.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	cutOf := func(st LoadStats) time.Time {
		t.Helper()
		c, err := time.Parse("2006-01-02 15:04:05", st.KeptFrom)
		if err != nil {
			t.Fatalf("kept from %q: %v", st.KeptFrom, err)
		}
		return c
	}
	copiesLeft := func() (n int64) {
		for d := 1; d <= 10; d++ {
			if _, err := os.Stat(filepath.Join(mirror, "2026", "11", fmt.Sprintf("%02d", d), "m.log.gz")); err == nil {
				n += 24
			}
		}
		return n
	}
	const local240 = 10*24*perHour + 1

	// What it all takes, uncut.
	e := open(t, opts(0, 0))
	load(e)
	s, err := e.measureKeep(ctx, e.tables)
	if err != nil {
		t.Fatal(err)
	}
	total := s.kept(time.Time{})
	if s.perRow <= 0 || total <= 0 {
		t.Fatalf("measured %v bytes a row, %d in all", s.perRow, total)
	}
	e.Close()

	e = open(t, opts(0, total/2))
	st := load(e)
	cut := cutOf(st)
	if st.RowsDropped == 0 || st.KeptBytes > total/2 || st.KeptBytes <= 0 || st.KeepOver {
		t.Errorf("half: %d dropped, %d bytes kept of %d, over %v", st.RowsDropped, st.KeptBytes, total/2, st.KeepOver)
	}
	var early int64
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) FROM alb_logs WHERE time < "+tsLiteral(cut)).Scan(&early)
	if early != 0 {
		t.Errorf("%d rows before the cut", early)
	}
	for d := 1; d <= 10; d++ {
		day := time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC)
		_, err := os.Stat(filepath.Join(mirror, day.Format("2006/01/02"), "m.log.gz"))
		if gone := err != nil; gone != day.Before(keepFromDay(cut)) {
			t.Errorf("download of Nov %d: gone %v, cut %s", d, gone, cut)
		}
		if _, err := os.Stat(filepath.Join(local, day.Format("2006/01/02"), "g.log.gz")); err != nil {
			t.Errorf("a file of your own: %v", err)
		}
	}
	// Nothing new: nothing is imported again, or cut.
	for i := 0; i < 2; i++ {
		if st = load(e); st.FilesLoadedNow != 0 || st.RowsDropped != 0 || !cutOf(st).Equal(cut) || st.KeptBytes > total/2 {
			t.Errorf("half, again: %d imported, %d dropped, cut %s (was %s), %d bytes", st.FilesLoadedNow, st.RowsDropped, st.KeptFrom, cut, st.KeptBytes)
		}
	}
	e.Close()

	// A new run measures again: no file is imported again, and the cut
	// stays or moves on (in a cache this small, the room the cut's
	// deletes free is not given back yet).
	e = open(t, opts(0, total/2))
	st = load(e)
	if st.FilesLoadedNow != 0 || cutOf(st).Before(cut) {
		t.Errorf("after a restart: %d imported, cut %s (was %s)", st.FilesLoadedNow, st.KeptFrom, cut)
	}
	e.Close()

	// A limit everything fits in brings back every row still on disk.
	e = open(t, opts(0, 4*total))
	st = load(e)
	if want := local240 + copiesLeft(); st.KeptFrom != "" || st.Rows != want || st.FilesLoadedNow == 0 || st.KeptBytes <= 0 {
		t.Errorf("larger: kept from %q, rows %d (want %d), %d imported, %d bytes", st.KeptFrom, st.Rows, want, st.FilesLoadedNow, st.KeptBytes)
	}
	if ok, err := e.rollupAddsUp(ctx, "alb_logs"); err != nil || !ok {
		t.Errorf("summaries don't add up: %v %v", ok, err)
	}
	if st = load(e); st.FilesLoadedNow != 0 {
		t.Errorf("larger, again: %d imported", st.FilesLoadedNow)
	}
	e.Close()

	// With an age too, the later cut wins.
	e = open(t, opts(72*time.Hour, 4*total))
	if st = load(e); st.KeptFrom != "2026-11-07 23:00:00" {
		t.Errorf("age and size: kept from %q", st.KeptFrom)
	}
	e.Close()
	e = open(t, opts(72*time.Hour, total/4))
	if st = load(e); !cutOf(st).After(time.Date(2026, 11, 7, 23, 0, 0, 0, time.UTC)) || st.KeptBytes > total/4 {
		t.Errorf("a quarter and an age: kept from %q, %d bytes", st.KeptFrom, st.KeptBytes)
	}
	e.Close()

	// No keep: every row still on disk comes back, and the keep's notes go.
	e = open(t, opts(0, 0))
	st = load(e)
	if want := local240 + copiesLeft(); st.Rows != want || st.KeptFrom != "" {
		t.Errorf("no keep: rows %d, want %d", st.Rows, want)
	}
	var left int
	_ = e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+metaTable+" WHERE key LIKE 'keep:%'").Scan(&left)
	if left != 0 {
		t.Errorf("%d keep entries left in the meta table", left)
	}
}
