package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseNewPathsRule(t *testing.T) {
	for in, want := range map[string]AlertRule{
		"newpaths":      {Text: "newpaths", Metric: "newpaths", Above: true, Window: 15 * time.Minute},
		" NewPaths ":    {Text: "newpaths", Metric: "newpaths", Above: true, Window: 15 * time.Minute},
		"newpaths/15m":  {Text: "newpaths", Metric: "newpaths", Above: true, Window: 15 * time.Minute},
		"newpaths / 1H": {Text: "newpaths/1h", Metric: "newpaths", Above: true, Window: time.Hour},
		"newpaths/30m":  {Text: "newpaths/30m", Metric: "newpaths", Above: true, Window: 30 * time.Minute},
	} {
		got, err := ParseAlertRule(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"newpaths/0m", "newpaths/25h", "newpaths>1", "newpaths/5s", "/api newpaths", "newpaths;x"} {
		if r, err := ParseAlertRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, r)
		}
	}
}

// redirectLine is a request the load balancer answered itself, with a
// redirect (HTTP to HTTPS): no target, no target status.
func redirectLine(at time.Time, client, path string) string {
	return fmt.Sprintf(`http %s app/lb-a/1 %s:1000 - -1 -1 -1 301 - 10 100 "GET http://ex.com:80%s HTTP/1.1" "%s" - - -`,
		at.Format("2006-01-02T15:04:05.000000Z"), client, path, browser)
}

// newPathsLogs: a day before (09 Dec) and the day on show (10 Dec, from
// 10:00). Most paths were asked for the day before; the new ones are a
// route from a deploy, an exposed /.env, probes refused, a probe the load
// balancer redirected, and one first asked for at 10:10, before a range
// that starts at 10:30.
func newPathsLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	day1 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	tgt := "10.0.0.1:80"
	var old, cur []string
	for i := 0; i < 30; i++ {
		at := day1.Add(time.Duration(i) * time.Minute)
		old = append(old, changeLine(at, "198.51.100.1", browser, tgt, fmt.Sprintf("/api/items/%d", 100+i), 200, 0.01))
		old = append(old, changeLine(at, "198.51.100.2", browser, tgt, "/old", 404, 0.01))
	}
	day2 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	add := func(min int, client, path string, status int) {
		cur = append(cur, changeLine(day2.Add(time.Duration(min)*time.Minute), client, browser, tgt, path, status, 0.01))
	}
	for i := 0; i < 50; i++ {
		add(i, "198.51.100.1", fmt.Sprintf("/api/items/%d", 500+i), 200) // seen: /api/items/{n}
	}
	add(10, "198.51.100.3", "/early", 200) // new, but before 10:30
	add(40, "198.51.100.1", "/api/v2/orders", 200)
	add(41, "198.51.100.4", "/api/v2/orders", 201)
	add(42, "198.51.100.4", "/api/v2/orders", 200)
	add(45, "203.0.113.9", "/.env", 200)
	add(46, "203.0.113.9", "/wp-login.php", 404)
	add(47, "203.0.113.9", "/old", 404) // seen
	cur = append(cur, redirectLine(day2.Add(48*time.Minute), "203.0.113.9", "/phpmyadmin/"))
	writeGz(t, filepath.Join(dir, "2026/12/09/a.log.gz"), old...)
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), cur...)
	return dir
}

func TestNewPathsPanel(t *testing.T) {
	summed, plain := rollupPair(t, newPathsLogs(t))
	if !summed.hasHourly("alb_logs") || plain.hasHourly("alb_logs") {
		t.Fatalf("hourly summaries: %v %v", summed.hasHourly("alb_logs"), plain.hasHourly("alb_logs"))
	}
	ctx := context.Background()
	want := strings.Join([]string{
		"answered /api/v2/orders 3 3 200, 201 2 2",
		"answered /.env 1 1 200 1 2",
		"not answered /phpmyadmin/ 1 0 301 1 2",
		"not answered /wp-login.php 1 0 404 1 2",
	}, "\n")
	for name, e := range map[string]*Engine{"summed": summed, "plain": plain} {
		for _, from := range []string{"2026-12-10T10:30:00Z", "2026-12-10T10:30:30Z"} {
			d, err := e.Dashboard(ctx, DashboardRequest{From: from, To: "2026-12-10T11:00:00Z"})
			if err != nil {
				t.Fatal(err)
			}
			p := d.Panels["new_paths"]
			if p == nil {
				t.Fatalf("%s: no new_paths panel", name)
			}
			if strings.Contains(p.SQL, "_local_athena_hourly_") != (name == "summed") {
				t.Errorf("%s: the summaries are read %v:\n%s", name, name != "summed", p.SQL)
			}
			r := p.Result
			var got []string
			for i := range r.Rows {
				got = append(got, strings.Join([]string{col(t, r, i, "answer"), col(t, r, i, "path"), col(t, r, i, "requests"),
					col(t, r, i, "answered"), col(t, r, i, "statuses"), col(t, r, i, "clients"), col(t, r, i, "of_these")}, " "))
			}
			if g := strings.Join(got, "\n"); g != want {
				t.Errorf("%s from %s:\n%s\nwant\n%s", name, from, g, want)
			}
		}
	}

	// From 10:00, /early is new too; from the first log line on there is
	// nothing earlier, so no panel.
	d, err := plain.Dashboard(ctx, DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if r := d.Panels["new_paths"].Result; len(r.Rows) != 5 || col(t, r, 2, "path") != "/early" || col(t, r, 2, "first_seen") != "2026-12-10 10:10:00" {
		t.Errorf("from 10:00: %v", r.Rows)
	}
	d, err = plain.Dashboard(ctx, DashboardRequest{From: "2026-12-09T10:00:00Z", To: "2026-12-10T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := d.Panels["new_paths"]; ok {
		t.Errorf("no earlier logs, yet a panel: %v", p.Result.Rows)
	}

	// With a filter the summaries don't keep, the earlier rows are read
	// with it: the 404s alone.
	d, err = summed.Dashboard(ctx, DashboardRequest{From: "2026-12-10T10:30:00Z", To: "2026-12-10T11:00:00Z", Filter: DashboardFilter{Status: "4xx"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := d.Panels["new_paths"]; strings.Contains(p.SQL, "_local_athena_hourly_") || len(p.Result.Rows) != 1 || col(t, p.Result, 0, "path") != "/wp-login.php" {
		t.Errorf("4xx: %v\n%s", p.Result.Rows, p.SQL)
	}
}

func TestNewPathsAlert(t *testing.T) {
	dir := newPathsLogs(t)
	e := open(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json"), AlertQuiet: 10 * time.Minute})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := ParseAlertRule("newpaths")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	cs := e.checkAlerts(ctx, now)
	want := "Alert newpaths: 2 new answered paths: `/api/v2/orders` (200, 201; 3 requests from 2 clients), `/.env` (200; 1 request from 1 client), in the newest 15 min of logs in alb_logs"
	if len(cs) != 1 || cs[0].Message != want || !cs[0].Firing {
		t.Fatalf("first check: %+v\nwant %s", cs, want)
	}
	if cs[0].Detail != "2 paths answered in the newest 15 min of logs that no earlier log line went to" {
		t.Errorf("detail: %q", cs[0].Detail)
	}
	// Nothing new the next time.
	if cs := e.checkAlerts(ctx, now.Add(time.Minute)); len(cs) != 0 {
		t.Fatalf("second check: %+v", cs)
	}
	// A path with text meant for a chat app or a terminal: one line, in a
	// code span of its own.
	writeGz(t, filepath.Join(dir, "2026/12/10/b.log.gz"),
		changeLine(time.Date(2026, 12, 10, 10, 50, 0, 0, time.UTC), "203.0.113.7", browser, "10.0.0.1:80", "/x%60%0A%1B[2J<!channel>", 200, 0.01))
	e.opts.Alerts = nil
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	cs = e.checkAlerts(ctx, now.Add(2*time.Minute))
	if len(cs) != 1 || strings.Count(cs[0].Message, "`") != 2 || strings.ContainsAny(cs[0].Message, "\n\x1b") {
		t.Fatalf("third check: %+v", cs)
	}

	// Replayed: each new answered path is told of in the window its first
	// log line falls in.
	res, err := e.Backtest(ctx, []AlertRule{r}, BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The first window (09 Dec 10:00) has nothing earlier; on 10 Dec,
	// /early at 10:10 starts it, the quiet time holds it through 10:30,
	// and the new routes at 10:40 and 10:45 on come while it fires.
	b := res[0]
	if b.Error != "" || b.Fired != 1 || b.Again != 2 || b.Unknown != 1 || b.EverySeconds != 900 ||
		!strings.HasPrefix(b.Worst, "2 new answered paths: `/.env`") || b.WorstAt != "2026-12-10T11:00:00Z" {
		t.Errorf("backtest: %+v", b)
	}
	if len(b.Episodes) != 1 || b.Episodes[0].Start != "2026-12-10T10:15:00Z" || !strings.Contains(b.Episodes[0].Value, "/early") {
		t.Errorf("episodes: %+v", b.Episodes)
	}

	// With nothing before the newest window, there is nothing to go on.
	dir = t.TempDir()
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"),
		changeLine(time.Date(2026, 12, 10, 10, 50, 0, 0, time.UTC), "203.0.113.7", browser, "10.0.0.1:80", "/.env", 200, 0.01))
	e = open(t, Options{Source: dir})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	if cs := e.checkAlerts(ctx, now); len(cs) != 0 {
		t.Fatalf("a first window: %+v", cs)
	}
	if a := e.Alerts(); len(a) != 1 || a[0].Firing || a[0].Value != "" || a[0].Detail != "no logs before the newest 15 min to compare with" {
		t.Errorf("a first window: %+v", a)
	}
}
