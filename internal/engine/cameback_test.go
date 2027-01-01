package engine

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
)

// backAt is a time of 15 December 2026, as wafLogsOf's are.
func backAt(hour, min int) time.Time { return time.Date(2026, 12, 15, hour, min, 0, 0, time.UTC) }

// backLogs are a day of a load balancer's and a WAF's logs. 203.0.113.60 looks
// for a way in at 8:00, still at 9:30 and again at 10:00, when the WAF has it
// too. 203.0.113.61 does so at 8:00 only, 2001:db8:7::9 asks for pages all
// day, and 198.51.100.9 fails to log in twice at 10:30.
func backLogs(t *testing.T, o Options) *Engine {
	t.Helper()
	var reqs []wafReq
	for i := range 3 {
		reqs = append(reqs, wafReq{min: i, ip: "203.0.113.60", ua: "curl/8", path: "/patients/Zelda_Quimby/.env", do: "BLOCK"})
	}
	dir := wafLogsOf(t, reqs)
	var lines []string
	add := func(at time.Time, verb, client, path string, status int) {
		lines = append(lines, verbLine(at, verb, client, "curl/8", path, status))
	}
	for i, p := range []string{"/.env", "/.git/config", "/patients/Zelda_Quimby/.env"} {
		add(backAt(8, i), "GET", "203.0.113.60", p, 404)
		add(backAt(8, i), "GET", "203.0.113.61", p, 404)
		add(backAt(9, 30+i), "GET", "203.0.113.60", p, 404)
		add(backAt(10, i), "GET", "203.0.113.60", p, 404)
	}
	for h := range 11 {
		add(backAt(h, 0), "GET", "2001:db8:7::9", "/", 200)
	}
	for i := range 2 {
		add(backAt(10, 30+i), "POST", "198.51.100.9", "/api/login?user=zelda.quimby@example.com", 401)
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[6:33], b[6:33]) })
	sub := filepath.Join(dir, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/15")
	writeGz(t, filepath.Join(sub, "123456789012_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261215T1100Z_10.0.0.1_a.log.gz"), lines...)
	o.Source = dir
	if o.EventsPath == "" {
		o.EventsPath = filepath.Join(t.TempDir(), "events.json")
	}
	return load(t, o)
}

func reportOn(t *testing.T, e *Engine, at time.Time, reported string) Event {
	t.Helper()
	ev, err := e.AddEvent(EventInput{Time: at, Label: "Abuse report", Reported: reported, ReportedTo: "abuse@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func messages(cs []AlertChange) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Message)
	}
	return strings.Join(out, "\n")
}

func TestCameBackAlert(t *testing.T) {
	ctx := context.Background()
	e := backLogs(t, Options{Alerts: signRules(t, "cameback")})
	if got := messages(e.checkAlerts(ctx, backAt(11, 0))); got != "" {
		t.Errorf("nobody reported: %s", got)
	}
	for _, a := range e.Alerts() {
		if a.Error != "" || a.Detail != "no reported address attacked again in the newest 1 h of logs" {
			t.Errorf("%+v", a)
		}
	}

	// In the newest hour of the load balancer's log: a second report isn't
	// told of what came before it, nor of an hour after it; what the WAF has
	// too is told of once.
	first := reportOn(t, e, backAt(8, 5), "203.0.113.60 203.0.113.61 2001:db8:7::9")
	reportOn(t, e, backAt(8, 30), "198.51.100.9")
	const both = "Alert cameback: 2 new reported addresses that attacked again: 203.0.113.60 (3 probes; reported 15 Dec 2026), 198.51.100.9 (2 failed logins; reported 15 Dec 2026), in the newest 1 h of logs in alb_logs"
	// The newest line is at 10:31, so the window is from 9:31: two of 9:30's
	// are in it too.
	want := strings.Replace(both, "3 probes", "5 probes", 1)
	if got := messages(e.checkAlerts(ctx, backAt(11, 1))); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, a := range e.Alerts() {
		if a.Table == "waf_logs" && (a.Firing || a.Error != "" || a.Detail != "1 reported address that attacked again in the newest 1 h of logs") {
			t.Errorf("the WAF's: %+v", a)
		}
	}
	// Once, and it is over with nobody new.
	if got := messages(e.checkAlerts(ctx, backAt(11, 2))); !strings.HasPrefix(got, "Resolved cameback after 1 min: no new reported addresses that attacked again") || strings.Contains(got, "\n") {
		t.Errorf("the next check: %s", got)
	}

	// Reported again: what it did before that, and in the hour after, is no
	// news; a report that didn't help is.
	again := reportOn(t, e, backAt(9, 45), "203.0.113.60")
	if got := messages(e.checkAlerts(ctx, backAt(11, 3))); got != "" {
		t.Errorf("reported again at 9:45: %s", got)
	}
	if err := e.DeleteEvent(again.ID, ""); err != nil {
		t.Fatal(err)
	}
	again = reportOn(t, e, backAt(8, 40), "203.0.113.60")
	if got := messages(e.checkAlerts(ctx, backAt(11, 4))); !strings.Contains(got, "1 new reported address that attacked again: 203.0.113.60 (3 probes; reported 15 Dec 2026)") {
		t.Errorf("reported again at 8:40: %s", got)
	}

	// Nobody is told of whom the allowlist covers, or with no report.
	for _, ev := range []Event{first, again} {
		if err := e.DeleteEvent(ev.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	list, err := e.cameBack(ctx, e.abuseTables(), backAt(0, 0), backAt(24, 0))
	if err != nil || len(list) != 1 || list[0].text != "198.51.100.9 (2 failed logins; reported 15 Dec 2026)" {
		t.Errorf("%+v, %v", list, err)
	}
	e.opts.Allowlist = allowOpen(t, "198.51.100.0/24")
	if list, err := e.cameBack(ctx, e.abuseTables(), backAt(0, 0), backAt(24, 0)); err != nil || len(list) != 0 {
		t.Errorf("allowed: %+v, %v", list, err)
	}
}

// What it finds in a day is what each hour's replay does, and only windows
// with something of a reported address are read.
func TestCameBackReplay(t *testing.T) {
	e := backLogs(t, Options{})
	reportOn(t, e, backAt(8, 5), "203.0.113.60 203.0.113.61 2001:db8:7::9")
	b := backtest(t, e, BacktestOptions{Table: "alb_logs"}, "cameback")["cameback"]
	if b.Error != "" || b.Fired != 1 || b.Checks != 11 || !strings.HasPrefix(b.Episodes[0].Start, "2026-12-15T10:00:00") || !strings.Contains(b.Episodes[0].Value, "203.0.113.60 (3 probes; ") {
		t.Errorf("%+v", b)
	}
	if b := backtest(t, e, BacktestOptions{Table: "waf_logs"}, "cameback")["cameback"]; b.Error != "" || b.Fired != 1 || !strings.Contains(b.Worst, "blocked") {
		t.Errorf("the WAF's: %+v", b)
	}
	e = backLogs(t, Options{Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if b := backtest(t, e, BacktestOptions{Table: "alb_logs"}, "cameback")["cameback"]; b.Error != errReportedHidden.Error() {
		t.Errorf("hidden: %+v", b)
	}
}

// It looks in every kind of log that a report is made from.
func TestCameBackLogs(t *testing.T) {
	ctx := context.Background()
	o := func() Options { return Options{EventsPath: filepath.Join(t.TempDir(), "events.json")} }
	scans := o()
	scans.Source = scanLogs(t)
	trail := o()
	trail.Source = t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(trail.Source, "AWSLogs/123456789012/CloudTrail/us-east-1/2026/12/10/123456789012_CloudTrail_us-east-1_20261210T1000Z_a.json.gz"), trailDoc(t, map[string]any{
		"eventVersion": "1.08", "eventTime": at.Format(time.RFC3339), "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.60",
		"userAgent": "curl/8", "eventID": "1", "eventType": "AwsConsoleSignIn", "recipientAccountId": "123456789012", "userIdentity": map[string]any{"type": "IAMUser", "userName": "quimby", "accountId": "123456789012"},
		"errorMessage": "Failed authentication", "responseElements": map[string]any{"ConsoleLogin": "Failure"}}))
	for _, c := range []struct {
		name, client, want string
		e                  *Engine
	}{
		{"flows", "203.0.113.10", "refused connection", load(t, scans)},
		{"cloudtrail", "203.0.113.60", "1 failed AWS sign-in", load(t, trail)},
		{"findings", "203.0.113.9", "AWS finding", guardFixture(t, o())},
	} {
		if c.name == "findings" {
			c.client = "10.1.1.1"
		}
		reportOn(t, c.e, time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), c.client)
		n := 0
		for _, ts := range c.e.abuseTables() {
			var lo, hi time.Time
			if err := c.e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+ts.name).Scan(&lo, &hi); err != nil {
				t.Fatal(err)
			}
			if !mustRule(t, "cameback").watches(ts) {
				t.Errorf("%s isn't watched", ts.name)
			}
			list, err := c.e.cameBack(ctx, []*tableSet{ts}, lo, hi.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range list {
				n++
				if !strings.HasPrefix(it.text, c.client+" (") || !strings.Contains(it.text, c.want) || strings.Contains(it.text, "quimby") {
					t.Errorf("%s: %s", ts.name, it.text)
				}
			}
			b := backtest(t, c.e, BacktestOptions{Table: ts.name}, "cameback/24h")["cameback/24h"]
			if b.Error != "" || (b.Fired > 0) != (len(list) > 0) {
				t.Errorf("%s: replayed %+v, found %v", ts.name, b, list)
			}
		}
		if n == 0 {
			t.Errorf("%s: %s isn't found", c.name, c.client)
		}
	}
}

func TestCameBackDigest(t *testing.T) {
	ctx := context.Background()
	e := backLogs(t, Options{Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	day := func(only ...string) (*Digest, string) {
		t.Helper()
		d, err := e.Digest(ctx, backAt(0, 0), backAt(24, 0), only...)
		if err != nil {
			t.Fatal(err)
		}
		return d, strings.Join(d.Lines(), "\n")
	}
	if d, text := day(); d.CameBack != nil || strings.Contains(text, "reported") {
		t.Errorf("nobody reported: %+v\n%s", d.CameBack, text)
	}
	reportOn(t, e, backAt(8, 5), "203.0.113.60 203.0.113.61 198.51.100.9")
	const line = "\n2 reported addresses that attacked again: 203.0.113.60 (6 probes, 3 blocked requests; reported 15 Dec 2026); 198.51.100.9 (2 failed logins; reported 15 Dec 2026)\n"
	d, text := day()
	if !strings.Contains(text, line) || strings.Count(text, "attacked again") != 1 || strings.Contains(text, "Quimby") {
		t.Errorf("no %q in\n%s", line, text)
	}
	if b, err := json.Marshal(d); err != nil || !strings.Contains(string(b), `"came_back":{"rule":"cameback","count":2,"top":["203.0.113.60 (`) {
		t.Errorf("%s, %v", b, err)
	}
	// Of one table alone, only what is in it.
	if _, text := day("waf_logs"); !strings.Contains(text, "\n1 reported address that attacked again: 203.0.113.60 (3 probes, 3 blocked requests; ") {
		t.Errorf("the WAF's alone:\n%s", text)
	}
	page, err := e.DigestPage(ctx, DigestRequest{Day: "2026-12-15"}, backAt(26, 0))
	if err != nil {
		t.Fatal(err)
	}
	if last := page.Sections[len(page.Sections)-1]; last.Title != "Reported addresses" || len(last.Lines) != 1 || "\n"+last.Lines[0]+"\n" != line {
		t.Errorf("on the page: %+v", last)
	}

	red, err := e.RedactedDigest(ctx, backAt(0, 0), backAt(24, 0))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	if got := strings.Join(red.Lines(), "\n") + string(b); red.CameBack == nil || anyAddress.MatchString(got) || !strings.Contains(got, "2 reported addresses that attacked again: client-") {
		t.Errorf("redacted:\n%s", got)
	}

	// Notes that can't be read: it says so.
	if err := os.WriteFile(e.opts.EventsPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.loadUIEvents()
	if _, text := day(); !strings.Contains(text, "Couldn't look for reported addresses that attacked again: ") || strings.Contains(text, e.opts.EventsPath) {
		t.Errorf("unreadable notes:\n%s", text)
	}
	if _, _, err := e.AbuseSentList(ctx); !errors.Is(err, errNotesUnread) {
		t.Errorf("the reports sent: %v", err)
	}
}

func TestCameBackRule(t *testing.T) {
	for s, want := range map[string]string{
		"/checkout cameback":         "cameback looks through all the logs; leave the route out",
		"group=app/web/1 cameback":   "cameback looks through all the logs; leave group=app/web/1 out",
		"group=app/web/1 unhidden":   "unhidden looks through all the logs",
		"/checkout unhidden":         "unhidden looks through all the logs",
		"cameback>2":                 "cameback",
		"cameback/25h":               "from 1m to 24h",
		"waf cameback":               "waf rules take|after waf",
		"cloudtrail user=x cameback": "",
	} {
		_, err := ParseAlertRule(s)
		if err == nil || !slices.ContainsFunc(strings.Split(want, "|"), func(w string) bool { return strings.Contains(err.Error(), w) }) {
			t.Errorf("%q: %v", s, err)
		}
	}
	path := filepath.Join(t.TempDir(), "events.json")
	for _, c := range []struct {
		o    Options
		want error
	}{
		{Options{}, errNoNotes},
		{Options{EventsPath: path, EventsSealed: true}, errNotesSealed},
		{Options{EventsPath: path, Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")}, errReportedHidden},
	} {
		c.o.Source, c.o.Alerts = t.TempDir(), signRules(t, "cameback")
		if _, err := Open(c.o); !errors.Is(err, c.want) {
			t.Errorf("%v, want %v", err, c.want)
		}
		c.o.Alerts = signRules(t, "security")
		var hide *hidepaths.Rules
		if c.o.Hide != nil {
			hide = c.o.Hide.Rules()
		}
		_, left, err := expandSecurity(c.o.Alerts, &c.o, hide)
		if err != nil || !slices.ContainsFunc(left, func(l LeftOut) bool { return l.Rule.Text == "cameback" && errors.Is(l.Why, c.want) }) {
			t.Errorf("security leaves out %+v, %v", left, err)
		}
	}
}

// A command reads the notes, and leaves none.
func TestEventsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	e := backLogs(t, Options{EventsPath: path})
	reportOn(t, e, backAt(8, 5), "203.0.113.60")
	was, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e = backLogs(t, Options{EventsPath: path, EventsRead: true, Alerts: signRules(t, "cameback")})
	firing := 0
	for _, a := range e.Alerts() {
		firing += b2i(a.Firing)
	}
	if firing != 1 {
		t.Errorf("%+v", e.Alerts())
	}
	if _, err := e.AddEvent(EventInput{Time: backAt(9, 0), Label: "x"}); err == nil {
		t.Error("a note was added")
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(was, now) {
		t.Errorf("the notes are %s, %v; they were %s", now, err, was)
	}
}

func TestReportedBlocklist(t *testing.T) {
	ctx := context.Background()
	e := backLogs(t, Options{})
	b, err := e.ReportedBlocklist(ctx, "", "")
	if err != nil || b.Suspects != 0 || len(b.IPv4)+len(b.IPv6)+len(b.Skipped) != 0 || len(b.Files) != 1 {
		t.Fatalf("nobody reported: %+v, %v", b, err)
	}
	reportOn(t, e, backAt(8, 5), "203.0.113.60 203.0.113.61 2001:db8:7::9 198.51.100.9")
	reportOn(t, e, backAt(9, 45), "203.0.113.60")
	if b, err = e.ReportedBlocklist(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(b.IPv4, b.IPv6, b.Skipped, b.Suspects) != "[203.0.113.60/32 198.51.100.9/32] [] [] 2" || b.Table != "" || b.To != "2026-12-15T10:31:00Z" {
		t.Errorf("%+v", b)
	}
	files := map[string]string{}
	for _, f := range b.Files {
		files[f.Name] = f.Text
	}
	recs, err := csv.NewReader(strings.NewReader(files["local-athena-reported.csv"])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, r := range recs {
		rows = append(rows, strings.Join(r, "|"))
	}
	if got, want := strings.Join(rows, "\n"), `address|blocklist|reported_at|reported_to|since_then|requests_since|last_seen
203.0.113.60/32|yes|2026-12-15T09:45:00Z|abuse@example.net|3 probes, 3 blocked requests|3|2026-12-15T10:02:00Z
203.0.113.60/32|yes (listed above)|2026-12-15T08:05:00Z|abuse@example.net|6 probes, 3 blocked requests|6|2026-12-15T10:02:00Z
198.51.100.9/32|yes|2026-12-15T08:05:00Z|abuse@example.net|2 failed logins|2|2026-12-15T10:31:00Z`; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if set := files["local-athena-blocklist-ipv4.json"]; !strings.Contains(set, `"Description": "Reported addresses that attacked again, up to 2026-12-15 10:31Z, from local-athena"`) || !strings.Contains(set, "203.0.113.60/32") {
		t.Errorf("IP set: %s", set)
	}
	script := files["local-athena-blocklist.sh"]
	if !strings.HasPrefix(script, "#!/bin/sh\n# Adds addresses that attacked again after an abuse report on them to\n# an AWS WAF IP set, keeping") || !strings.Contains(script, "from logs up to 2026-12-15 10:31Z.\n#\n# Look at the evidence (local-athena-reported.csv) first") ||
		!strings.Contains(script, "\n#\n# Usage: sh local-athena-blocklist.sh") || !strings.Contains(script, "ipv4='203.0.113.60/32\n198.51.100.9/32'") {
		t.Errorf("script:\n%.900s", script)
	}

	if len(b.Scanners) != 0 || len(b.Files) != 4 {
		t.Errorf("nobody scanned: %v, %d files", b.Scanners, len(b.Files))
	}

	// Known-good ones stay off it.
	e.opts.Allowlist = allowOpen(t, "203.0.113.0/24")
	if b, err = e.ReportedBlocklist(ctx, "", ""); err != nil || fmt.Sprint(b.IPv4, b.Skipped) != "[198.51.100.9/32] [{203.0.113.60 on the allowlist (line 1)}]" || b.Suspects != 2 {
		t.Errorf("allowed: %+v, %v", b, err)
	}
}
