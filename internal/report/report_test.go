package report

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
	"github.com/pcmerc/local-athena/internal/server"
)

// open serves dir's logs as the web UI's page.
func open(t *testing.T, dir string) (Page, engine.LoadStats) {
	t.Helper()
	_, page, st := openEngine(t, dir)
	return page, st
}

func openEngine(t *testing.T, dir string, with ...func(*engine.Options)) (*engine.Engine, Page, engine.LoadStats) {
	t.Helper()
	o := engine.Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{7}, 32))}
	for _, f := range with {
		f(&o)
	}
	e, err := engine.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	st, err := e.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s := server.New(e)
	return e, Page{Handler: s.Handler(), Token: s.Token, Origin: "http://127.0.0.1:8642"}, st
}

func samples(t *testing.T, format string, rows int, with ...func(*engine.Options)) (Page, engine.LoadStats) {
	t.Helper()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: rows, FilesPerDay: 2, Seed: 3, Format: format}); err != nil {
		t.Fatal(err)
	}
	_, page, st := openEngine(t, dir, with...)
	return page, st
}

// places is GeoIP data of four countries, which between them have every
// public address.
func places(t *testing.T) func(*engine.Options) {
	t.Helper()
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"0.0.0.0/2":   geoiptest.Country("FR", "<b>France</b>"), // a name is text, whoever wrote the file
		"64.0.0.0/2":  geoiptest.Country("US", "United States"),
		"128.0.0.0/2": geoiptest.Country("BR", "Brazil"),
		"192.0.0.0/3": geoiptest.Country("SG", "Singapore"), // small: a dot too
	})
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return func(o *engine.Options) { o.GeoIP = db }
}

var (
	mapList = regexp.MustCompile(`(?s)\n## (Where the \w+ were)\n(.*?)\n## `)
	badList = regexp.MustCompile(`(?s)\n## (Where the (?:suspicious clients were|[a-z ]+ came from))\n\n(.*?)(?:\n## |$)`)
	placed  = regexp.MustCompile("\n\\| Country \\| (.|\n)*\\| `(United States|Brazil|Singapore|<b>France</b>)` \\| ")
	darkest = regexp.MustCompile(`class="land q q5[^>]*><title>[^<]+: [\d,]+ `)
)

// checkMap checks the map of where the clients were, in a page and in a
// redacted report as Markdown, which has it too: it says no more than the
// country. want: the log has their addresses. It says whether there was one,
// as the samples of some logs have private addresses alone. seen gets the
// titles of the maps of attacks.
func checkMap(t *testing.T, page, md *Report, want bool, seen *sync.Map) bool {
	t.Helper()
	list := mapList.FindStringSubmatch(md.Text + "\n## ")
	if (list != nil) != want {
		t.Errorf("the map's table: %v, want %v", list != nil, want)
	}
	// Where attacks came from, each kind in a map of its own.
	bad := map[string]bool{}
	for at := 0; ; {
		l := badList.FindStringSubmatchIndex(md.Text[at:])
		if l == nil {
			break
		}
		title, body := md.Text[at+l[2]:at+l[3]], md.Text[at+l[4]:at+l[5]]
		if bad[title] || !strings.Contains(body, "| Country | ") || strings.Contains(body, "The map failed") || !strings.Contains(page.Text, "<h3>"+title+"</h3>") {
			t.Errorf("%q is there twice, has no countries or isn't in the page:\n%s", title, body)
		}
		if placed.MatchString("\n" + body) {
			bad[title] = true
			seen.Store(title, true)
		}
		at += l[5]
	}
	has := list != nil && placed.MatchString(list[2])
	maps := len(bad)
	if has {
		maps++
	}
	said := map[int]string{0: "The charts are in the HTML report.", 1: "The charts and the map are in the HTML report."}[maps]
	if maps > 1 {
		said = "The charts and the maps are in the HTML report."
	}
	if n := strings.Count(page.Text, `class="map-box"`); n != maps || !strings.Contains(md.Text, said) {
		t.Errorf("%d maps, want %d, and %q", n, maps, said)
	}
	// The outlines are in it once, and every map uses them.
	if n := strings.Count(page.Text, `<use href="#world-land"`); n != maps || strings.Count(page.Text, `<path id="world-land" d="M`) != min(maps, 1) {
		t.Errorf("%d of %d maps use the outlines, or those aren't there once", n, maps)
	}
	if !has {
		return false
	}
	if !strings.Contains(page.Text, "<h3>"+list[1]+"</h3>") || !darkest.MatchString(page.Text) {
		t.Errorf("no %q, or no country in the darkest shade that says how many", list[1])
	}
	if strings.Contains(page.Text, "<b>France") || strings.Contains(strings.ReplaceAll(list[2], "`<b>France</b>`", ""), "<b>") {
		t.Error("a country's name is markup")
	}
	return true
}

var (
	address = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	style   = regexp.MustCompile(`(?s)<style>.*?</style>`)
)

// checkPage checks what holds for any report's page.
func checkPage(t *testing.T, r *Report) {
	t.Helper()
	// One of AWS's reasons for a request it takes for smuggling, in the SQL.
	low := strings.ToLower(strings.ReplaceAll(r.Text, "UndefinedTransferEncodingSemantics", ""))
	if !strings.HasPrefix(low, "<!doctype html>") || !strings.HasSuffix(strings.TrimSpace(low), "</html>") {
		t.Errorf("not a whole page: %.60q", r.Text)
	}
	for _, bad := range []string{"<script", "javascript:", " onclick=", " onerror=", "<img", "<iframe", "[object ", "undefined", ">nan<"} {
		if strings.Contains(style.ReplaceAllString(low, ""), bad) {
			t.Errorf("the page has %q", bad)
		}
	}
	if !strings.Contains(r.Text, "default-src 'none'") {
		t.Error("the page has no content security policy")
	}
}

// checkRedacted checks that r says nothing of who, where or how.
func checkRedacted(t *testing.T, r *Report) {
	t.Helper()
	body := style.ReplaceAllString(r.Text, "")
	for _, m := range address.FindAllString(body, -1) {
		if m != "127.0.0.1" { // where the dashboard is
			t.Errorf("a redacted report has the address %s", m)
		}
	}
	// The logs' folder is named after the test, however its path is written.
	if name, _, _ := strings.Cut(t.Name(), "/"); strings.Contains(body, name) || strings.Contains(body, "SELECT") {
		t.Error("a redacted report has its source or its SQL")
	}
}

// Every table with a dashboard makes a report, plain and redacted: a page
// change that needs more of a browser than dom.js has fails here.
func TestMakeEveryTable(t *testing.T) {
	page, st := samples(t, "all", 300, places(t))
	n := 0
	var maps atomic.Int32
	var bad sync.Map
	t.Cleanup(func() { // after the parallel ones
		if _, ok := bad.Load("Where the blocked requests came from"); !ok {
			t.Error("no report says where those AWS WAF blocked came from")
		}
		if m := maps.Load(); m < 10 {
			t.Errorf("%d reports with a map", m)
		}
	})
	newest, err := engine.ParseTime(fmt.Sprint(st.MaxTime))
	if err != nil {
		t.Fatal(err)
	}
	around := newest.UTC().Add(-8 * time.Hour).Format(time.RFC3339)
	for _, tbl := range st.Tables {
		if !tbl.Dashboard {
			continue
		}
		n++
		t.Run(tbl.Table, func(t *testing.T) {
			t.Parallel()
			r, err := Make(t.Context(), page, Request{Table: tbl.Table, Last: -1, Around: around, Window: 360})
			if err != nil {
				t.Fatal(err)
			}
			checkPage(t, r)
			if !regexp.MustCompile(`^incident-` + tbl.Table + `-[0-9T-]+\.html$`).MatchString(r.Name) {
				t.Errorf("name: %s", r.Name)
			}
			if !strings.Contains(r.Text, "Incident report: "+tbl.Table+",") || !strings.Contains(r.Text, "<svg") || len(r.Missing) > 0 {
				t.Errorf("no title or charts, or missing %q", r.Missing)
			}
			html := r
			if r, err = Make(t.Context(), page, Request{Table: tbl.Table, Redact: true, Markdown: true, Around: around, Window: 360}); err != nil {
				t.Fatal(err)
			}
			if checkMap(t, html, r, tbl.Map, &bad) {
				maps.Add(1)
			}
			if !strings.HasPrefix(r.Text, "# Incident report: ") || !strings.HasSuffix(r.Name, ".md") {
				t.Errorf("Markdown: %s: %.60q", r.Name, r.Text)
			}
			checkRedacted(t, r)
			if strings.Count(r.Text, "\n## Before and after") < 2 {
				t.Error("no comparison, or none of its lists")
			}
		})
	}
	if n < 15 {
		t.Errorf("%d tables with a dashboard", n)
	}
}

// The lists of who got in and who took what are in the report, and redacted
// their clients, their paths and the user agent a row is about; so are the
// maps of where the attacks came from.
func TestMakeSecurityLists(t *testing.T) {
	dir := t.TempDir()
	for _, format := range []string{"alb", "cloudwatch"} { // whose lines tell of logins
		if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 300, FilesPerDay: 2, Seed: 3, Scanners: true, Format: format}); err != nil {
			t.Fatal(err)
		}
	}
	_, page, _ := openEngine(t, dir, places(t))
	html, err := Make(t.Context(), page, Request{Table: "alb_logs", Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, red := range []bool{false, true} {
		r, err := Make(t.Context(), page, Request{Table: "alb_logs", Last: -1, Markdown: true, Redact: red})
		if err != nil {
			t.Fatal(err)
		}
		for title, want := range map[string]string{"What got through": "/.git/HEAD", "Record walking": "/api/orders/{n}", "Bulk downloads": "/exports/", "Login abuse": "Firefox/115.0"} {
			_, sec, ok := strings.Cut(r.Text, "\n## "+title+"\n")
			if !ok {
				t.Errorf("redacted %v: no %q", red, title)
				continue
			}
			sec, _, _ = strings.Cut(sec, "\n## ")
			if !red && !strings.Contains(sec, want) || red && (strings.Contains(sec, "Mozilla") || !strings.Contains(sec, "client-")) {
				t.Errorf("redacted %v: %s:\n%s", red, title, sec)
			}
		}
		if red {
			checkRedacted(t, r)
		}
		var bad sync.Map
		checkMap(t, html, r, true, &bad)
		for _, title := range []string{"Where the suspicious clients were", "Where the attack attempts came from", "Where the failed logins came from"} {
			if _, ok := bad.Load(title); !ok {
				t.Errorf("redacted %v: no map says %q", red, title)
			}
		}
	}
}

// A filter's country doesn't leave the others out of the map, and is said to
// be it. Without GeoIP data there is no map.
func TestMakeMapOfOne(t *testing.T) {
	page, _ := samples(t, "alb", 300, places(t))
	r, err := Make(t.Context(), page, Request{Table: "alb_logs", Last: -1, Markdown: true, Filter: map[string]string{"country": "BR"}})
	if err != nil {
		t.Fatal(err)
	}
	if l := mapList.FindStringSubmatch(r.Text); l == nil || !strings.Contains(l[2], "All countries, the filter's (Brazil) outlined.") || !strings.Contains(l[2], "| `United States` | ") {
		t.Errorf("with a country picked: %q", l)
	}
	page, _ = samples(t, "alb", 300)
	if r, err = Make(t.Context(), page, Request{Table: "alb_logs", Last: -1}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.Text, `class="map-box"`) || strings.Contains(r.Text, "Where the clients were") {
		t.Error("a map without GeoIP data")
	}
}

// What the logs hold is text in the page, whatever it looks like.
func TestMakeHostile(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i := range 40 {
		fmt.Fprintf(&b, "203.0.113.%d - - [%s] \"GET /a</title><script>alert(%d)</script>?q=\\x22'><img/src=x/onerror=alert(1)> HTTP/1.1\" 500 12 \"-\" \"</style><svg/onload=alert(1)> & co\"\n",
			i%4+1, at.Add(time.Duration(i)*time.Minute).Format("02/Jan/2006:15:04:05 -0700"), i%2)
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	page, _ := open(t, dir)
	filter := map[string]string{"user_agent": "</style><svg/onload=alert(1)> & co"}
	for _, f := range []map[string]string{nil, filter} {
		r, err := Make(t.Context(), page, Request{Last: -1, Filter: f})
		if err != nil {
			t.Fatal(err)
		}
		checkPage(t, r)
		if strings.Count(r.Text, "</style>") != 1 || strings.Contains(r.Text, "<svg/") {
			t.Error("a value from the logs is in the page as markup")
		}
		if !strings.Contains(r.Text, "&lt;/style&gt;&lt;svg/onload=alert(1)&gt; &amp; co") {
			t.Error("the user agent isn't in the page")
		}
	}
}

func TestMakeRequests(t *testing.T) {
	page, st := samples(t, "alb", 3000)
	newest, err := engine.ParseTime(fmt.Sprint(st.MaxTime))
	if err != nil {
		t.Fatal(err)
	}
	last := newest.UTC().Truncate(time.Hour)
	iso := func(back time.Duration) string { return last.Add(-back).Format(time.RFC3339Nano) }
	from, to := iso(12*time.Hour), iso(0)
	make := func(r Request) string {
		t.Helper()
		rep, err := Make(t.Context(), page, r)
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		return rep.Text
	}
	full := make(Request{From: from, To: to})
	if want := last.Add(-12*time.Hour).Format("2006-01-02 15:04") + " – "; !strings.Contains(full, want) {
		t.Errorf("the range isn't %s", want)
	}
	if s := make(Request{From: from, To: to, Compare: "day"}); s == full || !strings.Contains(s, last.Add(-36*time.Hour).Format("2006-01-02 15:04")) {
		t.Error("not compared with the day before")
	}
	if s := make(Request{From: from, To: to, Filter: map[string]string{"status": "5xx", "path": "/orders/{n}"}}); !strings.Contains(s, "/orders/{n}") || strings.Contains(s, ">none<") {
		t.Error("the filters aren't in the report")
	}
	if s := make(Request{From: from, To: to, ExplainFrom: iso(3 * time.Hour), ExplainTo: iso(2 * time.Hour)}); !strings.Contains(s, "Explain ") {
		t.Error("the stretch isn't explained")
	}
	if s := make(Request{From: from, To: to, Around: iso(2 * time.Hour), Window: 45}); !strings.Contains(s, "Before and after "+last.Add(-2*time.Hour).Format("2006-01-02 15:04")+" UTC") || !strings.Contains(s, "45 min either side") || strings.Contains(full, "Before and after") {
		t.Error("no before and after, or one not asked for")
	}
	red, err := Make(t.Context(), page, Request{From: from, To: to, Redact: true, Around: iso(2 * time.Hour), Filter: map[string]string{"status": "5xx"}})
	if err != nil {
		t.Fatal(err)
	}
	checkPage(t, red)
	checkRedacted(t, red)
	// A range with nothing in it is a report too: it says so.
	if s := make(Request{From: "2020-01-01T00:00:00Z", To: "2020-01-02T00:00:00Z"}); !strings.Contains(s, "No requests in this range") {
		t.Error("an empty range's report doesn't say it is empty")
	}

	for _, c := range []struct {
		name, want string
		r          Request
	}{
		{"explain all of it", "inside the report's range", Request{From: from, To: to, ExplainFrom: from, ExplainTo: to}},
		{"explain outside", "inside the report's range", Request{From: from, To: to, ExplainFrom: iso(50 * time.Hour), ExplainTo: iso(49 * time.Hour)}},
		{"before and after outside", "is outside the logs", Request{From: from, To: to, Around: "2020-01-01T00:00:00Z"}},
		{"a filter it can't read", "response-time filter", Request{Filter: map[string]string{"latency": "abc"}}},
	} {
		if r, err := Make(t.Context(), page, c.r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v", c.name, r != nil, err)
		}
	}

	bad := page
	bad.Token = "wrong"
	if _, err := Make(t.Context(), bad, Request{}); err == nil {
		t.Error("a report without the token")
	}
	bad.Handler = http.NotFoundHandler()
	if _, err := Make(t.Context(), bad, Request{}); err == nil || !strings.Contains(err.Error(), "Not Found") {
		t.Errorf("no page: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Make(ctx, page, Request{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// The page asks its own server, and no one else.
func TestFetchStaysHome(t *testing.T) {
	b := &browser{ctx: t.Context(), page: Page{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("asked for %s", r.URL)
	})}}
	for _, path := range []string{"http://example.com/", "//example.com/", "", "x", "file:///etc/passwd"} {
		if r := b.fetch("GET", path, "{}", ""); r["status"] != http.StatusBadRequest {
			t.Errorf("%s: %v", path, r)
		}
	}
}
