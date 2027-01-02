package engine

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/sample"
)

// A fetcher stands in for S3: what is under from is copied to to, unless it
// is there or the cache has read it.
type fetcher struct {
	t        *testing.T
	from, to string
	got      int // files copied by the last Refresh
}

func (f *fetcher) refresh(ctx context.Context, dates DateRange) error {
	f.got = 0
	have := DownloadsOf(ctx)
	return filepath.WalkDir(f.from, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(f.from, p)
		to := filepath.Join(f.to, rel)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if _, err := os.Stat(to); err == nil || !dates.KeepPath("/"+filepath.ToSlash(rel)) || have.Read(to, fi.Size()) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		f.got++
		if err := os.WriteFile(to, b, 0o600); err != nil {
			return err
		}
		return os.Chtimes(to, fi.ModTime(), fi.ModTime())
	})
}

// fetched is an engine's options for logs that are fetched from dir.
func fetched(t *testing.T, dir string, hide *hidepaths.File) (*fetcher, Options) {
	t.Helper()
	f := &fetcher{t: t, from: dir, to: filepath.Join(t.TempDir(), "s3", "logs")}
	if err := os.MkdirAll(f.to, 0o700); err != nil {
		t.Fatal(err)
	}
	return f, Options{
		Sources: []Source{{Path: f.to, Label: "s3://logs", Mirror: true, Fetched: &Fetched{Dir: filepath.Dir(f.to)}}},
		DBPath:  filepath.Join(t.TempDir(), "c.duckdb"),
		Refresh: f.refresh, Hide: hide, RollupRows: 1,
	}
}

func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	files := []string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, d.Name())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func sorted(s string) []string {
	l := strings.Split(s, "\n")
	slices.Sort(l)
	return l
}

// tableText is allText of the log tables alone, sorted.
func tableText(t *testing.T, e *Engine) []string {
	return slices.DeleteFunc(sorted(allText(t, e)), func(l string) bool { return strings.HasPrefix(l, "_local_athena_") })
}

func sameText(t *testing.T, what string, got, want []string) {
	t.Helper()
	if slices.Equal(got, want) {
		return
	}
	n := 0
	for i := 0; i < len(got) && i < len(want) && n < 8; i++ {
		if got[i] != want[i] {
			t.Errorf("%s:\n got %.300s\nwant %.300s", what, got[i], want[i])
			n++
		}
	}
	t.Errorf("%s: %d values, want %d", what, len(got), len(want))
}

func reload(t *testing.T, e *Engine) LoadStats {
	t.Helper()
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.HideProblem != "" || st.DownloadsLeft != "" {
		t.Errorf("problems: %q, %q", st.HideProblem, st.DownloadsLeft)
	}
	return st
}

// Of every kind of log, the files that were fetched go once they are read,
// and the rows stay, masked by whatever rules come later as if they had been
// read with them.
func TestDownloadsEveryFormat(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 60, Seed: 5, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	total := len(filesUnder(t, dir))
	rules := []string{"/api/*", "/*", "strict messages", "text us-east", "field user_agent", "addresses"}
	want := tableText(t, load(t, Options{Sources: []Source{{Path: dir, Label: "s3://logs"}}, Hide: hideFile(t, nil, rules...), HideKey: hideKeyFor("k"), RollupRows: -1}))
	hide := hideFile(t, nil, rules[0])
	f, o := fetched(t, dir, hide)
	o.HideKey, o.RollupRows = hideKeyFor("k"), -1
	e := open(t, o)
	st := reload(t, e)
	if st.DownloadsDeleted != total || st.DownloadBytesDeleted == 0 || st.FilesTotal != total || f.got != total {
		t.Errorf("deleted %d (%d bytes) of %d files read, %d fetched; there are %d", st.DownloadsDeleted, st.DownloadBytesDeleted, st.FilesTotal, f.got, total)
	}
	if left := filesUnder(t, filepath.Dir(f.to)); !slices.Equal(left, []string{filelock.Name}) {
		t.Errorf("left: %v", left)
	}
	again := reload(t, e)
	if f.got != 0 || again.FilesTotal != total || again.Rows != st.Rows || again.FilesRemoved != 0 || again.FilesLoadedNow != 0 || again.Generation != st.Generation {
		t.Errorf("the second load: %d fetched, %+v", f.got, again)
	}
	setHide(t, hide.Path(), rules...)
	st = reload(t, e)
	if f.got != 0 || st.MaskedFiles != total || st.Rows != again.Rows || st.UnparsedRows != again.UnparsedRows || st.Rebuilt != HideRebuilt {
		t.Errorf("with more hidden: %d fetched, %+v", f.got, st)
	}
	// The codes of the records that were hidden before stay as they were made
	// then, with the addresses and not their labels.
	sameText(t, "more hidden", anyCode(tableText(t, e)), anyCode(want))
	if e.meta(context.Background(), hideCodesOld) == "" {
		t.Error("nothing says that older rows have other codes")
	}
}

var codeText = regexp.MustCompile(`^(\w+\.` + recordCol + `\t)[0-9]+$`)

// anyCode is tableText with the same text for every code of a record.
func anyCode(lines []string) []string {
	for i, l := range lines {
		lines[i] = codeText.ReplaceAllString(l, "${1}code")
	}
	slices.Sort(lines)
	return lines
}

func hideAgain(t *testing.T, path string) *hidepaths.File {
	t.Helper()
	f, err := hidepaths.Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// downloadLogs writes three days of ALB logs, each with its own path.
func downloadLogs(t *testing.T, dir string) (days []string) {
	t.Helper()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	for i := 3; i >= 1; i-- {
		d := day.AddDate(0, 0, -i)
		p := filepath.Join(dir, d.Format("2006"), d.Format("01"), d.Format("02"), "a.log.gz")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		writeGz(t, p, strings.ReplaceAll(strings.ReplaceAll(downloadLine, "2026-07-28", d.Format("2006-01-02")), "/checkout", "/patients/quimby"+d.Format("02")))
		days = append(days, d.Format("2006-01-02"))
	}
	return days
}

const downloadLine = `https 2026-07-28T10:00:00.000000Z app/web/1 203.0.113.9:1000 10.0.0.1:80 0.001 0.002 0.000 200 200 34 366 "GET https://shop.example.com:443/checkout HTTP/1.1" "curl/7.46.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/73e2d6bc24d8a067 "Root=1-58337262-36d228ad5d99923122bbe354" "shop.example.com" "-" 0 2026-07-28T10:00:00.000000Z "forward" "-" "-" "10.0.0.1:80" "200" "-" "-"`

func TestDownloads(t *testing.T) {
	dir := t.TempDir()
	days := downloadLogs(t, dir)
	rows := func(t *testing.T, e *Engine, want int64) {
		t.Helper()
		if n := one(t, e, "SELECT count(*) FROM alb_logs")[0]; n != want {
			t.Errorf("%v rows, want %d", n, want)
		}
	}
	left := func(t *testing.T, f *fetcher, want int) {
		t.Helper()
		if n := len(filesUnder(t, f.to)); n != want {
			t.Errorf("%d files left, want %d", n, want)
		}
	}
	t.Run("kept", func(t *testing.T) {
		// With nothing hidden, or when asked to.
		f, o := fetched(t, dir, nil)
		load(t, o)
		left(t, f, 3)
		f, o = fetched(t, dir, hideFile(t, nil, "/patients/*"))
		o.KeepDownloads = true
		load(t, o)
		left(t, f, 3)
		// Without a cache they are read at every start.
		f, o = fetched(t, dir, hideFile(t, nil, "/patients/*"))
		o.DBPath = ""
		load(t, o)
		left(t, f, 3)
		// The user's own files are never touched.
		mine := t.TempDir()
		downloadLogs(t, mine)
		load(t, Options{Source: mine, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Hide: hideFile(t, nil, "/patients/*")})
		if n := len(filesUnder(t, mine)); n != 3 {
			t.Errorf("%d of the user's own 3 files left", n)
		}
	})
	t.Run("rebuild", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		e := load(t, o)
		left(t, f, 0)
		e.Close()
		o.Rebuild = true
		e = load(t, o)
		rows(t, e, 3)
		if f.got != 3 {
			t.Errorf("%d fetched, want all", f.got)
		}
		left(t, f, 0)
	})
	t.Run("new and odd files", func(t *testing.T) {
		src := t.TempDir()
		downloadLogs(t, src)
		f, o := fetched(t, src, hideFile(t, nil, "/patients/*"))
		e := load(t, o)
		writeGz(t, filepath.Join(src, "b.log.gz"), downloadLine, downloadLine)
		if err := os.WriteFile(filepath.Join(src, "c.log.gz"), []byte("\x1f\x8bnot really"), 0o600); err != nil {
			t.Fatal(err)
		}
		st := reload(t, e)
		if st.DownloadsDeleted != 1 || st.DownloadsUnread != 1 || f.got != 2 {
			t.Errorf("%d fetched, %+v", f.got, st)
		}
		rows(t, e, 5)
		left(t, f, 1)
		if st = reload(t, e); f.got != 0 || st.DownloadsUnread != 1 {
			t.Errorf("then %d fetched, %+v", f.got, st)
		}
		// One that changed is fetched and read again.
		writeGz(t, filepath.Join(src, "b.log.gz"), downloadLine, downloadLine, downloadLine+"x", strings.ReplaceAll(downloadLine, "checkout", "patients/tuttle"))
		if st = reload(t, e); f.got != 1 || st.DownloadsDeleted != 1 {
			t.Errorf("changed: %d fetched, %+v", f.got, st)
		}
		rows(t, e, 7)
	})
	t.Run("other days", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		// All are there from before.
		if err := f.refresh(context.Background(), DateRange{}); err != nil {
			t.Fatal(err)
		}
		since, _ := time.Parse("2006-01-02", days[2])
		o.Dates = DateRange{Since: since}
		e := open(t, o)
		if st := reload(t, e); st.DownloadsDeleted != 3 || st.FilesTotal != 1 {
			t.Errorf("%+v", st)
		}
		rows(t, e, 1)
		left(t, f, 0)
		e.Close()
		o.Dates = DateRange{}
		e = load(t, o)
		rows(t, e, 3)
		if f.got != 2 {
			t.Errorf("%d fetched, want the other two", f.got)
		}
	})
	t.Run("keep", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		o.Keep = 30 * time.Hour
		e := load(t, o)
		rows(t, e, 2)
		left(t, f, 0)
		e.Close()
		o.Keep = 0
		e = load(t, o)
		rows(t, e, 3)
		left(t, f, 0)
	})
	t.Run("in use", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		l, err := filelock.Use(filepath.Dir(f.to), 0)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		e := load(t, o)
		if s := e.Stats().DownloadsLeft; !strings.Contains(s, "another local-athena") {
			t.Errorf("DownloadsLeft = %q", s)
		}
		left(t, f, 3)
		l.Close()
		if st := reload(t, e); st.DownloadsDeleted != 3 {
			t.Errorf("%+v", st)
		}
		left(t, f, 0)
		rows(t, e, 3)
	})
	t.Run("stand", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		e := load(t, o)
		refresh := f.refresh
		e.opts.Refresh = func(ctx context.Context, d DateRange) error {
			var keep []string
			filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
				if rel, _ := filepath.Rel(dir, p); !d.IsDir() && !strings.Contains(filepath.ToSlash(rel), strings.ReplaceAll(days[0], "-", "/")) {
					keep = append(keep, filepath.Join(f.to, rel))
				}
				return nil
			})
			DownloadsOf(ctx).Stand(f.to, keep)
			return refresh(ctx, d)
		}
		reload(t, e)
		rows(t, e, 2)
	})
	t.Run("new version", func(t *testing.T) {
		hide := hideFile(t, nil, "/patients/*")
		f, o := fetched(t, dir, hide)
		e := load(t, o)
		e.Close()
		// One more file, not deleted yet; and a table as another version
		// made it: a column less, one more, and one of another type.
		e = open(t, o)
		for _, q := range []string{
			"ALTER TABLE alb_logs DROP COLUMN user_agent",
			"ALTER TABLE alb_logs ADD COLUMN bygone VARCHAR DEFAULT 'x'",
			"ALTER TABLE alb_logs ALTER elb_status_code TYPE VARCHAR",
			"UPDATE " + metaTable + " SET value = 'old+" + e.hide.Load().Signature() + "' WHERE key LIKE 'layout%'",
		} {
			if err := e.exec(context.Background(), q); err != nil {
				t.Fatal(q, err)
			}
		}
		e.Close()
		e = open(t, o)
		st := reload(t, e)
		if f.got != 0 || !strings.Contains(st.Rebuilt, "different version") {
			t.Errorf("%d fetched, %+v", f.got, st)
		}
		assertRow(t, one(t, e, "SELECT count(*), count(user_agent), sum(elb_status_code), min(url_extract_path(request_url)) FROM alb_logs"), []any{int64(3), int64(0), one(t, e, "SELECT sum(200) FROM range(3)")[0], "/patients/{hidden}"})
		if has, _ := parquetColumns(context.Background(), e.db, "alb_logs"); slices.ContainsFunc(has, func(c logformat.ParquetColumn) bool { return c.Name == "bygone" }) {
			t.Error("the other version's column is still there")
		}
		if st = reload(t, e); st.Rebuilt != "" {
			t.Errorf("made anew each time: %+v", st)
		}
	})
	t.Run("off", func(t *testing.T) {
		f, o := fetched(t, dir, hideFile(t, nil, "/patients/*"))
		load(t, o).Close()
		o.HideOff = true
		e := open(t, o)
		if st := reload(t, e); st.MaskedFiles != 3 || f.got != 0 {
			t.Errorf("%d fetched, %+v", f.got, st)
		}
		assertRow(t, one(t, e, "SELECT count(*), min(url_extract_path(request_url)) FROM alb_logs"), []any{int64(3), "/patients/{hidden}"})
		e.Close()
		o.Rebuild = true
		e = load(t, o)
		if p := one(t, e, "SELECT min(url_extract_path(request_url)) FROM alb_logs")[0].(string); !strings.Contains(p, "quimby") {
			t.Errorf("after --rebuild the path is %s", p)
		}
		left(t, f, 3)
	})
	t.Run("copy", func(t *testing.T) {
		src := t.TempDir()
		downloadLogs(t, src)
		f, o := fetched(t, src, hideFile(t, nil, "/patients/*"))
		// The copy is from before the files were deleted.
		o.KeepDownloads = true
		load(t, o).Close()
		o.KeepDownloads = false
		of := o
		of.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
		if _, err := copyDatabase(context.Background(), o.DBPath, of.DBPath, time.Minute); err != nil {
			t.Fatal(err)
		}
		e, c := open(t, o), open(t, of)
		c.copied = &CacheCopy{Path: of.DBPath}
		if st := reload(t, e); st.DownloadsDeleted != 3 {
			t.Errorf("%+v", st)
		}
		writeGz(t, filepath.Join(src, "b.log.gz"), downloadLine)
		var fixed bool
		refresh := f.refresh
		c.opts.Refresh = func(ctx context.Context, d DateRange) error {
			fixed = DownloadsOf(ctx).Fixed()
			return refresh(ctx, d)
		}
		st := reload(t, c)
		if !fixed || st.Rows != 4 || st.DownloadsDeleted != 0 || f.got != 1 {
			t.Errorf("%d fetched, fixed %v, %+v", f.got, fixed, st)
		}
		left(t, f, 1)
		if st := reload(t, e); st.Rows != 4 || st.DownloadsDeleted != 1 || f.got != 0 {
			t.Errorf("%d fetched, %+v", f.got, st)
		}
	})
}

// What was hidden later is nowhere in the cache file either.
func TestDownloadsScrubbed(t *testing.T) {
	src := t.TempDir()
	lines := make([]string, 3000)
	for i := range lines {
		lines[i] = strings.ReplaceAll(downloadLine, "/checkout", "/visits/quimbyish-"+strings.Repeat("ab", i%7))
	}
	writeGz(t, filepath.Join(src, "a.log.gz"), lines...)
	hide := hideFile(t, nil, "/patients/*")
	f, o := fetched(t, src, hide)
	e := open(t, o)
	uncompressed(t, e)
	reload(t, e)
	e.Close()
	if !fileHas(t, o.DBPath, "quimbyish") {
		t.Fatal("the test sees nothing")
	}
	setHide(t, hide.Path(), "/visits/*")
	o.Hide = hideAgain(t, hide.Path())
	e = open(t, o)
	uncompressed(t, e)
	if st := reload(t, e); st.MaskedFiles != 1 || f.got != 0 || st.Rows != 3000 {
		t.Errorf("%+v", st)
	}
	if st := reload(t, e); st.MaskedFiles != 0 || st.Rebuilt != "" {
		t.Errorf("masked at each load: %+v", st)
	}
	e.Close()
	if fileHas(t, o.DBPath, "quimbyish") {
		t.Error("the cache file still has a path that is hidden")
	}
}

// What the page tells of downloads.
func TestDownloaded(t *testing.T) {
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	got := []Source{{Path: dir, Fetched: &Fetched{Dir: dir}}}
	for want, o := range map[string]Options{
		"":        {Source: dir, DBPath: db},
		"deleted": {Sources: got, DBPath: db},
		"next":    {Sources: got, DBPath: db, SharedDownloads: true},
		"kept":    {Sources: got, DBPath: db, KeepDownloads: true, SharedDownloads: true},
	} {
		e := open(t, o)
		if s := e.Downloaded(); s != want {
			t.Errorf("%q, want %q", s, want)
		}
		e.Close()
	}
	if s := open(t, Options{Sources: got}).Downloaded(); s != "kept" {
		t.Errorf("in memory: %q", s)
	}
}
