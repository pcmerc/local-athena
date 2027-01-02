package engine

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

// sizedLine is an ALB log line for a GET answered with so many bytes; no
// target when the load balancer answered.
func sizedLine(at time.Time, client, agent, target, path string, status int, sent int64) string {
	ts := strconv.Itoa(status)
	if target == "-" {
		ts = "-"
	}
	return fmt.Sprintf(`https %s app/lb-a/1 %s:1000 %s 0.001 0.020 0.000 %d %s 10 %d "GET https://ex.com:443%s HTTP/1.1" "%s" - - arn:tg`,
		at.Format("2006-01-02T15:04:05.000000Z"), client, target, status, ts, sent, path, agent)
}

// uuidOf is a UUID for each n below 1<<19.
func uuidOf(n int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", n*7919, n) }

// takingLogs: an hour of 30 clients that open a patient or three, and the
// ones that take more.
func takingLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	rnd := rand.New(rand.NewSource(1))
	var lines []string
	add := func(when time.Time, client, path string, status int, sent int64) {
		lines = append(lines, sizedLine(when, client, browser, "10.0.0.1:80", path, status, sent))
	}
	for c := 1; c <= 30; c++ {
		ip := fmt.Sprintf("198.51.100.%d", c)
		for i := 0; i < 1+c%3; i++ {
			when := at.Add(time.Duration(c+i*9) * time.Minute)
			add(when, ip, fmt.Sprintf("/patients/%d", 40000+rnd.Intn(50000)), 200, 20_000)
			add(when, ip, "/documents/"+uuidOf(rnd.Intn(1<<19)), 200, 400_000)
			for _, f := range []string{"/", "/app.js", "/logo.png", "/api/items"} {
				add(when, ip, f, 200, 5_000)
			}
		}
	}
	// One patient after another, some of them not there; and again, which
	// makes them no more.
	for i := 0; i < 50; i++ {
		st := 200
		if i%5 == 4 {
			st = 404
		}
		add(at.Add(10*time.Minute+time.Duration(i)*time.Second), "203.0.113.70", fmt.Sprintf("/patients/%d", 1000+i), st, 9_000)
		add(at.Add(20*time.Minute+time.Duration(i)*time.Second), "203.0.113.70", fmt.Sprintf("/patients/%d/", 1000+i), st, 9_000)
	}
	// Many documents in no order, and large.
	for i := 0; i < 120; i++ {
		add(at.Add(15*time.Minute+time.Duration(i)*time.Second), "203.0.113.71", "/documents/"+uuidOf(5000+i*3), 200, 2_000_000)
	}
	// The patient in a parameter, with a session and a page number in others.
	for i := 0; i < 40; i++ {
		add(at.Add(25*time.Minute+time.Duration(i)*time.Second), "203.0.113.72", fmt.Sprintf("/report?sessionId=%d&patientId=%d&page=%d", 77, 300-i, i), 200, 1_000)
	}
	// Not records: a page's files, a list's pages, one record many times, and
	// too few.
	for i := 0; i < 90; i++ {
		when := at.Add(30*time.Minute + time.Duration(i)*time.Second)
		add(when, "203.0.113.73", fmt.Sprintf("/img/%d.png", i), 200, 1_000)
		add(when, "203.0.113.73", fmt.Sprintf("/items/page/%d", i), 200, 1_000)
		add(when, "203.0.113.73", fmt.Sprintf("/find?sessionId=%d", i), 200, 1_000)
		add(when, "203.0.113.74", fmt.Sprintf("/patients/5?tab=%d", i), 200, 1_000)
		if i < 29 {
			add(when, "203.0.113.75", fmt.Sprintf("/patients/%d", 70+i), 200, 1_000)
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	return dir
}

var takingHour = DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}

func panel(t *testing.T, e *Engine, req DashboardRequest, id string) *Result {
	t.Helper()
	d, err := e.Dashboard(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	p := d.Panels[id]
	if p == nil || p.Result == nil {
		t.Fatalf("no panel %s", id)
	}
	return p.Result
}

func TestWalks(t *testing.T) {
	e := load(t, Options{Source: takingLogs(t)})
	cols := []string{"client_ip", "path", "records", "opened", "requests", "in order %", "busy client", "first_seen"}
	want := "203.0.113.71 | /documents/{uuid} | 120 | 120 | 120 | <nil> | 3 | 2026-12-10 10:15:00\n" +
		"203.0.113.70 | /patients/{n} | 50 | 40 | 100 | 100 | 3 | 2026-12-10 10:10:00\n" +
		"203.0.113.72 | /report?patientId={n} | 40 | 40 | 40 | 100 | <nil> | 2026-12-10 10:25:00"
	if got := rowsText(t, panel(t, e, takingHour, "walks"), cols...); got != want {
		t.Errorf("walks:\n%s\nwant\n%s", got, want)
	}
	// They are suspicious clients, and on the blocklist.
	got := rowsText(t, panel(t, e, takingHour, "suspects"), "client_ip", "why")
	for _, w := range []string{
		"203.0.113.70 | asked for 50 different records, such as in /patients/{n}, and opened 40",
		"203.0.113.71 | asked for 120 different records, such as in /documents/{uuid}, and opened 120 · took 240 MB, a busy client 1 MB",
		"203.0.113.72 | asked for 40 different records, such as in /report?patientId={n}, and opened 40",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("suspects lack %q:\n%s", w, got)
		}
	}
	b, err := e.Blocklist(context.Background(), BlocklistRequest{DashboardRequest: takingHour})
	if err != nil || !strings.Contains(strings.Join(b.IPv4, ","), "203.0.113.70/32") {
		t.Errorf("blocklist: %+v %v", b, err)
	}
}

// Hidden, they are counted by their codes: near enough, and without what
// was asked for.
func TestWalksHidden(t *testing.T) {
	dir := takingLogs(t)
	rules := []string{"/patients/*", "/documents/*", "/report?*"}
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, rules...), HideKey: hideKeyFor("k")})
	r := panel(t, e, takingHour, "walks")
	got := map[string][]string{}
	for i := range r.Rows {
		got[col(t, r, i, "client_ip")] = []string{col(t, r, i, "path"), col(t, r, i, "records"), col(t, r, i, "opened"), col(t, r, i, "in order %")}
	}
	for ip, w := range map[string]struct {
		path        string
		records, ok float64
	}{"203.0.113.70": {"/patients/{hidden}", 50, 40}, "203.0.113.71": {"/documents/{hidden}", 120, 120}} {
		g := got[ip]
		if g == nil || g[0] != w.path || g[3] != "<nil>" {
			t.Errorf("%s: %v, want %+v", ip, g, w)
			continue
		}
		n, _ := strconv.ParseFloat(g[1], 64)
		ok, _ := strconv.ParseFloat(g[2], 64)
		if math.Abs(n-w.records) > 0.15*w.records || math.Abs(ok-w.ok) > 0.15*w.ok {
			t.Errorf("%s: %v records, %v opened, want about %v and %v", ip, n, ok, w.records, w.ok)
		}
	}
	// 203.0.113.72 has nobody to be compared with, no order to tell by, and
	// too few to be told of without either.
	if len(got) != 2 {
		t.Errorf("walks: %v", got)
	}
	// Without a key there are no codes, and nothing to count.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, rules...)})
	if r := panel(t, e, takingHour, "walks"); len(r.Rows) != 0 {
		t.Errorf("without a key: %v", r.Rows)
	}
	if _, err := e.Query(context.Background(), "SELECT hidden_record FROM alb_logs", 1, ""); err == nil {
		t.Error("a column for codes without a key")
	}
}

// A kind of record that nobody else opened in the window, in no order: many
// of them tell, unless the client is the only one in the logs (a proxy).
func TestWalksAlone(t *testing.T) {
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for name, others := range map[string]bool{"with others": true, "the only client": false} {
		dir := t.TempDir()
		var lines []string
		for i := 0; i < 70; i++ {
			when := at.Add(time.Duration(i) * time.Second)
			lines = append(lines, sizedLine(when, "203.0.113.80", browser, "10.0.0.1:80", "/charts/"+uuidOf(9000+i*7), 200, 1_000))
			if others && i < 50 {
				lines = append(lines, sizedLine(when, "203.0.113.81", browser, "10.0.0.1:80", "/notes/"+uuidOf(100+i*7), 200, 1_000))
			}
		}
		writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
		for hidden, o := range map[string]Options{"": {Source: dir},
			", hidden": {Source: dir, Hide: hideFile(t, nil, "/charts/*", "/notes/*"), HideKey: hideKeyFor("k")}} {
			want := ""
			if others {
				want = "203.0.113.80"
			}
			if got := rowsText(t, panel(t, load(t, o), takingHour, "walks"), "client_ip"); got != want {
				t.Errorf("%s%s: %q, want %q", name, hidden, got, want)
			}
		}
	}
}

func TestBulk(t *testing.T) {
	dir := takingLogs(t)
	cols := []string{"client_ip", "more", "mb", "busy client mb", "files", "busy client files", "requests", "path"}
	want := "203.0.113.71 | data and files | 240 | 1.3 | 120 | 8 | 120 | /documents/{uuid}"
	e := load(t, Options{Source: dir})
	if got := rowsText(t, panel(t, e, takingHour, "bulk"), cols...); got != want {
		t.Errorf("bulk:\n%s\nwant\n%s", got, want)
	}
	// The files of a page are left out, and so is a client alone.
	one := takingHour
	one.Filter.ClientIP = "203.0.113.71"
	if r := panel(t, e, one, "bulk"); len(r.Rows) != 0 {
		t.Errorf("a client alone: %v", r.Rows)
	}
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*", "/documents/*"), HideKey: hideKeyFor("k")})
	r := panel(t, e, takingHour, "bulk")
	if len(r.Rows) != 1 || col(t, r, 0, "client_ip") != "203.0.113.71" || col(t, r, 0, "more") != "data and files" || col(t, r, 0, "path") != "/documents/{hidden}" {
		t.Fatalf("hidden: %v", r.Rows)
	}
	if n, _ := strconv.Atoi(col(t, r, 0, "files")); n < 102 || n > 138 {
		t.Errorf("hidden: %d files", n)
	}
}

// The alerts, checked and replayed, with paths shown and hidden.
func TestTakingAlerts(t *testing.T) {
	dir := takingLogs(t)
	ctx := context.Background()
	for _, hide := range []bool{false, true} {
		o := Options{Source: dir}
		if hide {
			o.Hide, o.HideKey = hideFile(t, nil, "/patients/*", "/documents/*"), hideKeyFor("k")
		}
		e := load(t, o)
		for _, s := range []string{"walking", "bulk"} {
			r, err := ParseAlertRule(s)
			if err != nil {
				t.Fatal(err)
			}
			e.opts.Alerts = append(e.opts.Alerts, r)
		}
		cs := e.checkAlerts(ctx, time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC))
		if len(cs) != 2 {
			t.Fatalf("hidden %v: %+v", hide, cs)
		}
		want := []string{
			"Alert walking: 3 new clients walking through records: 203.0.113.71 (120 different records in `/documents/{uuid}`, 120 opened), " +
				"203.0.113.70 (50 different records in `/patients/{n}`, 40 opened, 100% in order), " +
				"203.0.113.72 (40 different records in `/report?patientId={n}`, 40 opened, 100% in order), in the newest 1 h of logs in alb_logs",
			"Alert bulk: 1 new client taking far more than the others: 203.0.113.71 (240 MB, a busy client 1 MB; 120 different files or pages, a busy client 8), in the newest 1 h of logs in alb_logs",
		}
		for i, c := range cs {
			if !hide && c.Message != want[i] {
				t.Errorf("message:\n%s\nwant\n%s", c.Message, want[i])
			}
			if hide && (!strings.Contains(c.Message, "203.0.113.71 (") || strings.Contains(c.Message, "{uuid}")) {
				t.Errorf("hidden: %s", c.Message)
			}
		}
		if hide && !strings.Contains(cs[0].Message, "different records in `/documents/{hidden}`") {
			t.Errorf("hidden: %s", cs[0].Message)
		}
		b := backtest(t, e, BacktestOptions{}, "walking", "bulk", "walking/5m")
		for s, n := range map[string]int{"walking": 1, "bulk": 1} {
			if x := b[s]; x.Error != "" || x.Fired != n {
				t.Errorf("hidden %v, %s: %+v", hide, s, x)
			}
		}
	}
}

func TestParseCaughtRule(t *testing.T) {
	for s, want := range map[string]string{"walking": "walking 1h0m0s", " Bulk / 6H ": "bulk/6h 6h0m0s", "exposed": "exposed 15m0s", "attacks/15m": "attacks 15m0s",
		"guessed/30m": "guessed/30m 30m0s", "walking/60m": "walking 1h0m0s", "traps": "traps 15m0s", "steady": "steady 6h0m0s", "steady/3h": "steady/3h 3h0m0s",
		"groups/12h": "groups/12h 12h0m0s", "smuggling": "smuggling 15m0s", " Repeat ": "repeat 1h0m0s", "cameback": "cameback 1h0m0s", "CameBack/6h": "cameback/6h 6h0m0s", "countries": "countries 1h0m0s", "Countries:Logins/15m": "countries:logins/15m 15m0s"} {
		r, err := ParseAlertRule(s)
		if err != nil || r.Text+" "+r.Window.String() != want || !r.tellsNew() || r.threshold() != "none new" {
			t.Errorf("%q: %q %v %v, want %q", s, r.Text, r.Window, err, want)
		}
	}
	for _, s := range []string{"walking/25h", "walking>3", "/patients/{n} walking", "group=app/x exposed", "guessed/0m", "walked", "steady/2h", "countries:US", "traps>1", "/a traps", "vpc groups"} {
		if r, err := ParseAlertRule(s); err == nil {
			t.Errorf("%q: %+v", s, r)
		}
	}
}

// A replay reads only the windows a rule may find something in: none of
// those it does find something in is left out.
func TestCaughtWindows(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, Seed: 3, Format: "alb", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var order string // the record that is watched
	if err := load(t, Options{Source: dir}).db.QueryRowContext(ctx, `SELECT min(regexp_extract(request_url, '/api/orders/\d+')) FROM alb_logs WHERE elb_status_code = 200 AND regexp_matches(request_url, '/api/orders/\d')`).Scan(&order); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"plain":  {Source: dir},
		"hidden": {Source: dir, Hide: hideFile(t, nil, "/api/orders/*", "/api/invoices/*")},
	} {
		o.TrapPaths, o.Countries, o.GeoIP = []string{"/old-admin/*"}, []string{"US"}, testGeoDB(t)
		o.EventsPath = filepath.Join(t.TempDir(), "events.json")
		o = watching(t, o)
		if _, _, err := load(t, o).WatchRecord(order, ""); err != nil { // before the logs are read, as some are hidden
			t.Fatal(err)
		}
		e := load(t, o)
		tb := e.tablesNow()[0]
		var lo, hi time.Time
		if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+tb.name).Scan(&lo, &hi); err != nil {
			t.Fatal(err)
		}
		var scanner string // reported the day before
		if err := e.db.QueryRowContext(ctx, "SELECT any_value(client_ip) FROM "+tb.name+" WHERE contains(request_url, '/.env')").Scan(&scanner); err != nil {
			t.Fatal(err)
		}
		reportOn(t, e, lo.Add(-24*time.Hour), scanner)
		keep(t, e, BlockCheckRequest{List: scanner, Last: -1})
		keepRuleOf(t, e, BlockCheckRequest{List: "DE", Last: -1})
		b := &btRun{e: e, t: tb, first: lo, from: lo, to: hi.Add(time.Microsecond)}
		for rule, c := range caughtRules {
			if c.kinds != nil || rule == "turnedaway" {
				continue // boardcaught_test.go, and countrykept_test.go: it takes an application's log
			}
			w := max(time.Hour, c.least)
			start := lo.UTC().Truncate(w)
			if c.ready != nil {
				if err := c.ready(e, ctx, tb, start, b.to); err != nil {
					t.Fatal(name, rule, err)
				}
				// The sample has one day: the one flagged on it was on two before.
				if err := e.exec(ctx, "INSERT INTO "+recordTable+" SELECT src, day - n, client, risk, kinds, requests FROM (SELECT * FROM "+recordTable+
					" ORDER BY risk DESC, client LIMIT 1), (VALUES (1), (2)) v(n)"); err != nil {
					t.Fatal(err)
				}
			}
			maybe, err := b.caughtWindows(ctx, c, DashboardFilter{}, start, w)
			if err != nil {
				t.Fatal(name, rule, err)
			}
			found, windows := 0, 0
			for k, at := int64(0), start; at.Before(b.to); k, at = k+1, at.Add(w) {
				windows++
				list, err := c.list(e, ctx, tb, at, at.Add(w))
				if err != nil {
					t.Fatal(name, rule, err)
				}
				if len(list) > 0 {
					found++
					if !maybe[k] {
						t.Errorf("%s, %s: the window at %s is left out, and holds %q", name, rule, at.Format("15:04"), list[0].text)
					}
				}
			}
			if found == 0 {
				t.Errorf("%s, %s: found nothing", name, rule)
			}
			// Five clients, and someone from elsewhere, are there most hours of
			// the sample, and a day has few windows of three hours.
			if len(maybe) > windows/2 && rule != "groups" && rule != "countries" && rule != "blockedcountries" && c.least == 0 {
				t.Errorf("%s, %s: %d of %d windows are read in full", name, rule, len(maybe), windows)
			}
		}
	}
}
