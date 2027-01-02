package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sealed"
)

func watch(t *testing.T, e *Engine, paths ...string) (numbers []int) {
	t.Helper()
	for _, p := range paths {
		r, _, err := e.WatchRecord(p, "")
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		numbers = append(numbers, r.Number)
	}
	return numbers
}

func tableNamed(t *testing.T, e *Engine, name string) *tableSet {
	t.Helper()
	for _, x := range e.tablesNow() {
		if x.name == name {
			return x
		}
	}
	t.Fatalf("no table %s", name)
	return nil
}

// watching are options for an engine that keeps watched records.
func watching(t *testing.T, o Options) Options {
	t.Helper()
	if o.BlockedPath == "" {
		o.BlockedPath = filepath.Join(t.TempDir(), "x.blocklist.json")
	}
	if o.HideKey == nil {
		o.HideKey = hideKeyFor("k")
	}
	return o
}

// A record is found however a URL has its path written, and so is what is
// under it.
func TestWatchList(t *testing.T) {
	e := load(t, watching(t, Options{Source: recordLogs(t)}))
	for i, p := range []string{"/patients/17", "https://app.example.com/Files/Zelda%20Quimby.pdf?x=1", "/report?patientId=17", "?documentId=99", "/patients/20/labs", "team/plan/*"} {
		r, was, err := e.WatchRecord(p, "")
		if err != nil || was || r.Number != i+1 {
			t.Fatalf("%s: %+v, %v, %v", p, r, was, err)
		}
	}
	l := e.watching.Load()
	for _, c := range []struct {
		url, query string
		want       int
	}{
		{"/patients/17", "", 1},
		{"/patients/17/", "", 1},
		{"https://app.example.com:443/patients/17?tab=labs", "", 1},
		{"/patients/17/labs/4", "", 1},
		{"/Patients/17", "", 1},
		{"//patients//17", "", 1},
		{"/patients/./16/../17", "", 1},
		{"/patients/%31%37", "", 1},
		{"/patients/17;jsessionid=1A", "", 1},
		{"/patients/17;v=2/labs", "", 1},
		{"/patients/170", "", 0},
		{"/patients/1", "", 0},
		{"/patients", "", 0},
		{"/v2/patients/17", "", 0},
		{"/files/Zelda%20Quimby.pdf", "", 2},
		{"files/Zelda%2520Quimby.pdf", "", 2}, // as S3 has its keys
		{"/files/Zelda Quimby.pdf", "", 2},
		{"/files/Zelda%ZZQuimby.pdf", "", 0},
		{"/report?tab=2&patientId=17", "", 3},
		{"/report", "patientId=17&x=1", 3},
		{"/report/pdf?patientid=17", "", 3},
		{"/report?patientId=18", "", 0},
		{"/report", "", 0},
		{"/any/page?documentId=99", "", 4},
		{"/?documentId=99", "", 4},
		{"/patients/20", "", 0},
		{"/patients/20/labs/1", "", 5},
		{"/team/plan/a.pdf", "", 6},
		{"/", "", 0}, {"", "", 0}, {"-", "", 0}, {"/%", "", 0},
	} {
		if got := l.of(c.url, c.query); got != c.want {
			t.Errorf("%q %q is for %d, want %d", c.url, c.query, got, c.want)
		}
	}
	// What is there already, and what one that is there covers.
	if r, was, err := e.WatchRecord("/patients/17/?tab=x", "again"); err != nil || !was || r.Number != 1 || r.Note != "" {
		t.Errorf("again: %+v, %v, %v", r, was, err)
	}
	if _, _, err := e.WatchRecord("/patients/17/labs", ""); err == nil || !strings.Contains(err.Error(), "watched record 1 covers") || strings.Contains(err.Error(), "/17") {
		t.Errorf("under another: %v", err)
	}
	for _, bad := range []string{"", " ", "/", "/*", "//", "https://app.example.com", "/patients/{hidden}", "/pat*/17", "/a\x00b", strings.Repeat("/a", 4000)} {
		if _, _, err := e.WatchRecord(bad, ""); err == nil {
			t.Errorf("%q is a record", bad)
		}
	}
	for _, note := range []string{"two\nlines", strings.Repeat("n", maxWatchedNote+1)} {
		if _, _, err := e.WatchRecord("/patients/30", note); err == nil {
			t.Errorf("%q is a note", note)
		}
	}
	// A number is never given twice, and no path is in the file.
	if err := e.UnwatchRecord(6); err != nil {
		t.Fatal(err)
	}
	if err := e.UnwatchRecord(6); !errors.Is(err, ErrNotWatched) {
		t.Errorf("gone already: %v", err)
	}
	if n := watch(t, e, "/patients/31"); n[0] != 7 {
		t.Errorf("number %d", n[0])
	}
	b, err := os.ReadFile(e.opts.BlockedPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"patient", "quimby", "document", "report", "labs", "plan", "17"} {
		if s != "17" && bytes.Contains(bytes.ToLower(b), []byte(s)) || bytes.Contains(b, []byte(`"17"`)) {
			t.Errorf("the file has %q:\n%s", s, b)
		}
	}
	if got := mustWatched(t, e); len(got.Records) != 6 || got.Problem != "" || got.Hidden || got.Alert {
		t.Errorf("%+v", got)
	}
}

func mustWatched(t *testing.T, e *Engine) *WatchedRecords {
	t.Helper()
	w, err := e.WatchedRecords()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// The alert, the digest and a look at who opened a record say the same whether
// its path is hidden or not, and none has the path.
func TestWatched(t *testing.T) {
	ctx := context.Background()
	dir := recordLogs(t)
	path := filepath.Join(t.TempDir(), "x.blocklist.json")
	first := load(t, watching(t, Options{Source: dir, BlockedPath: path}))
	if n := watch(t, first, "/patients/17", "/report?patientId=17", "/files/plan.pdf"); !slices.Equal(n, []int{1, 2, 3}) {
		t.Fatal(n)
	}
	rules := []string{"/patients/*", "/files/*", "/report?*"}
	for name, o := range map[string]Options{
		"shown":  {},
		"hidden": {Hide: hideFile(t, nil, rules...)},
		"lazy":   {Hide: hideFile(t, nil, rules...), Lazy: true},
		"query":  {Hide: hideFile(t, nil, "/patients/*?*")},
	} {
		o.Source, o.BlockedPath, o.Redactor, o.Alerts = dir, path, redact.New([]byte("k")), signRules(t, "watched")
		var told []string
		o.OnAlert = func(c AlertChange) { told = append(told, c.Message) }
		e := load(t, watching(t, o))
		items, err := e.watchedIn(ctx, []*tableSet{tableNamed(t, e, "alb_logs")}, loginAt.Add(-time.Hour), loginAt.Add(48*time.Hour))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, it := range items {
			got = append(got, it.text)
		}
		who := func(name string) string { return e.userText(ctx, name) }
		want := []string{
			"record 1, by someone at 203.0.113.5 (1 request)", // longer after bob was named than a working day
			"record 3, by someone at 192.0.2.9 (1 request)",
			"record 2, by " + who("Jane") + " (1 request from 198.51.100.20)",
			"record 1, by " + who("kim") + " (1 request from 2001:db8::7)",
			"record 1, by " + who("bob") + " (1 request from 203.0.113.5)",
			"record 1, by " + who("Jane") + " (4 requests from 198.51.100.20)",
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}

		v, err := e.RecordOpens(ctx, RecordRequest{Watched: 1})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Requests != 10 || v.Users != 4 || v.Watched != 1 || !strings.Contains(v.Says[0], "asked for watched record 1 in 10 requests") {
			t.Errorf("%s: %+v", name, v)
		}
		if said := strings.Contains(strings.Join(v.Says, " "), "look for its path"); said != (o.Hide != nil) {
			t.Errorf("%s: %q", name, v.Says)
		}
		if v, err := e.RecordOpens(ctx, RecordRequest{Path: "/patients/17"}); err != nil || v.Watched != 1 || v.Requests != 9 {
			t.Errorf("%s: by its path: %+v, %v", name, v, err)
		}
		if v, err := e.RecordOpens(ctx, RecordRequest{Path: "/patients/18"}); err != nil || v.Watched != 0 {
			t.Errorf("%s: another: %+v, %v", name, v, err)
		}
		if _, err := e.RecordOpens(ctx, RecordRequest{Watched: 9}); !errors.Is(err, ErrNotWatched) {
			t.Errorf("%s: no such number: %v", name, err)
		}
		if _, err := e.RecordOpens(ctx, RecordRequest{Watched: 1, Path: "/patients/17"}); err == nil {
			t.Errorf("%s: a path and a number", name)
		}

		// The newest hour has the office's request of the day after.
		if got, want := strings.Join(told, "\n"), "Alert watched: 1 new opening of a watched record: record 1, by someone at 203.0.113.5 (1 request), in the newest 1 h of logs in alb_logs"; got != want {
			t.Errorf("%s: %s", name, got)
		}
		if got := messages(e.checkAlerts(ctx, time.Now())); strings.Contains(got, "Alert ") {
			t.Errorf("%s: told of again: %s", name, got)
		}
		day := loginAt.Truncate(24 * time.Hour)
		d, err := e.Digest(ctx, day, day.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(d.Watched)
		text := strings.Join(d.Lines(), "\n")
		if d.Watched == nil || d.Watched.Count != 5 || !strings.Contains(text, "\n5 openings of watched records: record 3, by someone at 192.0.2.9 (1 request); record 2, by user-") || strings.Contains(string(b), "/patients") {
			t.Errorf("%s: the digest:\n%s", name, text)
		}
		red, err := e.RedactedDigest(ctx, day, day.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(red); red.Watched == nil || anyAddress.MatchString(string(b)) || strings.Contains(string(b), "Jane") || !strings.Contains(string(b), "record 3, by someone at client-") {
			t.Errorf("%s: redacted: %s", name, b)
		}
		if name == "lazy" {
			continue
		}
		res, err := e.Backtest(ctx, signRules(t, "watched"), BacktestOptions{})
		if err != nil || len(res) != 1 {
			t.Fatalf("%s: %+v, %v", name, res, err)
		}
		if b, _ := json.Marshal(res); res[0].Fired == 0 || strings.Contains(string(b), "/patients/17") {
			t.Errorf("%s: tested on the logs: %s", name, b)
		}
	}
}

// With paths hidden, a request is for a record that was watched when it was
// read, and a cache from before there were any goes on as it is.
func TestWatchedHiddenLater(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	day := func(name string, n int) {
		writeGz(t, filepath.Join(dir, name), sizedLine(loginAt.AddDate(0, 0, n), recHome, winChrome, "10.0.0.1:80", "/patients/17", 200, 500))
	}
	day("a.log.gz", 0)
	o := watching(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Hide: hideFile(t, nil, "/patients/*")})
	e := load(t, o)
	alb := tableNamed(t, e, "alb_logs")
	old := e.layoutOf(alb.format, false)
	if e.layout(alb.format) == old {
		t.Fatal("the layout is the same")
	}
	if err := e.exec(ctx, "ALTER TABLE alb_logs DROP COLUMN "+watchedCol); err != nil {
		t.Fatal(err)
	}
	if err := e.setMeta(ctx, metaKey(alb.format), old); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = load(t, o)
	if s := e.Stats(); s.Rebuilt != "" || s.FilesLoadedNow != 0 {
		t.Errorf("read again: %+v", s)
	}
	watch(t, e, "/patients/17")
	requests := func() int64 {
		t.Helper()
		v, err := e.RecordOpens(ctx, RecordRequest{Watched: 1})
		if err != nil {
			t.Fatal(err)
		}
		return v.Requests
	}
	if n := requests(); n != 0 {
		t.Errorf("read before: %d requests", n)
	}
	day("b.log.gz", 1)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if n := requests(); n != 1 {
		t.Errorf("read after: %d requests", n)
	}
	if !mustWatched(t, e).Hidden {
		t.Error("it doesn't say that paths are hidden")
	}
	// Other rules hide what there is anew, and leave the marks.
	e.Close()
	o.Hide = hideFile(t, nil, "/patients/*", "/files/*")
	e = load(t, o)
	if n := requests(); n < 1 {
		t.Errorf("other rules: %d requests", n)
	}
	// The mark of one that is gone is nobody's.
	if err := e.UnwatchRecord(1); err != nil {
		t.Fatal(err)
	}
	if n := watch(t, e, "/patients/17"); n[0] != 2 {
		t.Errorf("number %d", n[0])
	}
	if v, err := e.RecordOpens(ctx, RecordRequest{Watched: 2}); err != nil || v.Requests != 0 {
		t.Errorf("the next one: %+v, %v", v, err)
	}
	if _, err := e.QueryReadOnly(ctx, "SELECT _watch_record('/patients/17', '')", 1, ""); err == nil {
		t.Error("SQL can try out paths")
	}
}

func TestWatchedRule(t *testing.T) {
	for _, s := range []string{"/patients/17 watched", "group=app/web/1 watched", "waf watched", "watched>2", "watched/25h"} {
		if _, err := ParseAlertRule(s); err == nil {
			t.Errorf("%q is a rule", s)
		}
	}
	path := filepath.Join(t.TempDir(), "x.json")
	for _, c := range []struct {
		o    Options
		want error
	}{
		{Options{}, errWatchedNoKeep},
		{Options{BlockedPath: path, BlockedSealed: true}, errWatchedSealed},
	} {
		c.o.Source, c.o.Alerts = t.TempDir(), signRules(t, "watched")
		if _, err := Open(c.o); !errors.Is(err, c.want) {
			t.Errorf("%v, want %v", err, c.want)
		}
	}
	// With none, security says nothing of them.
	dir := recordLogs(t)
	on := func(e *Engine) (out []string) {
		e.checkAlerts(context.Background(), loginAt.Add(27*time.Hour))
		for _, a := range e.Alerts() {
			if a.Rule == "watched" {
				out = append(out, a.Table+" "+a.Detail+a.Error)
			}
		}
		return out
	}
	e := load(t, watching(t, Options{Source: dir, Alerts: signRules(t, "security")}))
	if got := on(e); len(got) != 0 {
		t.Errorf("with none: %q", got)
	}
	watch(t, e, "/patients/17")
	if got := on(e); len(got) != 1 || !strings.HasPrefix(got[0], "alb_logs 1 opening of watched records in the newest") {
		t.Errorf("with one: %q", got)
	}
	// Another key makes other codes: it says so, rather than that nobody did.
	o := watching(t, Options{Source: dir, BlockedPath: e.opts.BlockedPath, HideKey: hideKeyFor("other"), Alerts: signRules(t, "security")})
	e = load(t, o)
	if w := mustWatched(t, e); w.Problem != errWatchedKey.Error() || len(w.Records) != 1 {
		t.Errorf("another key: %+v", w)
	}
	if got := on(e); len(got) != 1 || !strings.Contains(got[0], "another key") {
		t.Errorf("another key: %q", got)
	}
	if _, _, err := e.WatchRecord("/patients/18", ""); !errors.Is(err, errWatchedKey) {
		t.Errorf("another key: %v", err)
	}
	if err := e.UnwatchRecord(1); err != nil {
		t.Fatal(err)
	}
	if n := watch(t, e, "/patients/18"); n[0] != 2 {
		t.Errorf("number %d", n[0])
	}
}

// They share a file with the block list, and are encrypted with it.
func TestWatchedKept(t *testing.T) {
	dir := t.TempDir()
	plain, enc := filepath.Join(dir, "x.blocklist.json"), filepath.Join(dir, "x.blocklist.sealed")
	e := keptLogs(t, watching(t, Options{BlockedPath: plain}))
	watch(t, e, "/patients/17", "/patients/18")
	keep(t, e, BlockCheckRequest{List: keptList4, Last: -1})
	if err := e.ForgetBlocklist(); err != nil {
		t.Fatal(err)
	}
	if k, err := e.KeptBlocklist(); k != nil || err != nil || len(mustWatched(t, e).Records) != 2 {
		t.Errorf("the block list is gone, and they aren't: %+v, %v", k, err)
	}
	key, err := sealed.NewKey(strings.Repeat("k", 44), "events")
	if err != nil {
		t.Fatal(err)
	}
	s := keptLogs(t, watching(t, Options{BlockedPath: enc, BlockedWere: plain, EventsKey: key}))
	if got := s.TakenOver(); got.Blocked != 0 || got.Watched != 2 || got.Problem != "" || stampOf(plain) != nil {
		t.Errorf("%+v", got)
	}
	if w := mustWatched(t, s); len(w.Records) != 2 || w.Problem != "" {
		t.Errorf("%+v", w)
	}
	if b, err := os.ReadFile(enc); err != nil || !sealed.IsSealed(b) || bytes.Contains(b, []byte("watched")) {
		t.Errorf("not encrypted: %v", err)
	}
	if u, err := UnsealNotes(enc, sealed.Keys{key}, false, time.Now()); err != nil || u.Done != 1 || len(u.Left) > 0 {
		t.Fatalf("%+v, %v", u, err)
	}
	e = keptLogs(t, watching(t, Options{BlockedPath: plain}))
	if w := mustWatched(t, e); len(w.Records) != 2 || watch(t, e, "/patients/18")[0] != 2 {
		t.Errorf("decrypted: %+v", w)
	}
	for _, bad := range []string{`{"key":"k","next":2,"kept":"2026-12-15T10:00:00Z","records":[{"number":2,"code":"` + strings.Repeat("0", 32) + `","depth":1,"added":"2026-12-15T10:00:00Z"}]}`,
		`{"key":"k","next":1,"kept":"2026-12-15T10:00:00Z","records":[{"number":1,"code":"00","depth":1,"added":"2026-12-15T10:00:00Z"}]}`, `{"key":"","next":1,"kept":"2026-12-15T10:00:00Z","records":[]}`} {
		if err := os.WriteFile(plain, []byte(`{"kind":"`+blockedKind+`","of":"watched","kept":"2026-12-15T10:00:00Z","addresses":[],"watched":`+bad+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.WatchedRecords(); !errors.Is(err, errWatchedUnread) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestJoinWatched(t *testing.T) {
	of := func(key string, next int, recs ...keptWatchee) *keptWatched {
		return (&keptWatched{Key: key, Next: next}).with(recs, backAt(next, 0))
	}
	rec := func(n int, code byte) keptWatchee { return keptWatchee{Number: n, code: [16]byte{code}} }
	for _, c := range []struct {
		there, was, want *keptWatched
		n                int
	}{
		{nil, nil, nil, 0},
		{of("a", 2, rec(1, 1)), nil, of("a", 2, rec(1, 1)), 0},
		{nil, of("a", 2, rec(1, 1)), of("a", 2, rec(1, 1)), 1},
		{of("a", 2, rec(1, 1)), of("a", 2, rec(1, 1)), of("a", 2, rec(1, 1)), 0},
		{of("a", 2, rec(1, 1)), of("a", 4, rec(1, 2), rec(3, 3)), of("a", 5, rec(1, 1), rec(4, 2), rec(3, 3)), 2},
		{of("a", 9), of("a", 4, rec(3, 3)), of("a", 9, rec(3, 3)), 1},
		{of("a", 2, rec(1, 1)), of("b", 4, rec(1, 2)), of("a", 2, rec(1, 1)), 0},
	} {
		if got, n := joinWatched(c.there, c.was); n != c.n || !got.same(c.want) {
			t.Errorf("%+v and %+v: %d of %+v", c.there, c.was, n, got)
		}
	}
}
