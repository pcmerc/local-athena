package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"

// suspectsFixture: an hour of ordinary clients, and five that behave
// oddly, one way each, plus ones that only look odd at a glance.
func suspectsFixture(t *testing.T, withWAF bool, mods ...func(*Options)) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tgt := "10.0.0.1:80"
	var alb, waf []string
	add := func(when time.Time, client, agent, path string, status int) {
		alb = append(alb, changeLine(when, client, agent, tgt, path, status, 0.05))
	}
	for c := 1; c <= 30; c++ { // ordinary: 10 requests each over the hour
		for i := 0; i < 10; i++ {
			add(at.Add(time.Duration(c+i*6)*time.Minute), fmt.Sprintf("198.51.100.%d", c), browser, "/api/items", 200)
		}
	}
	for i := 0; i < 300; i++ { // busy but steady: 5 a minute
		add(at.Add(time.Duration(i*12)*time.Second), "198.51.100.99", "app/2", "/api/feed", 200)
	}
	for i, p := range []string{"/missing", "/environment", "/api/items/9", "/wp-admin-guide"} { // a few 404s, nothing probed
		add(at.Add(time.Duration(i)*time.Minute), "198.51.100.98", browser, p, 404)
	}
	// Hostile text: an SQL injection attempt, flagged as one, and inert in
	// every query.
	add(at.Add(7*time.Minute), "198.51.100.97", `x'); DROP TABLE alb_logs; --`, "/api/items/'%20OR%201=1", 200)

	// A scanning tool, probing.
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/index.php", "/cgi-bin/luci"} {
		add(at.Add(20*time.Minute+time.Duration(i)*time.Second), "203.0.113.50", "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", p, 404)
	}
	// Probing with a browser's user agent.
	for i, p := range []string{"/.env", "/wp-admin/setup-config.php", "/xmlrpc.php", "/.aws/credentials"} {
		add(at.Add(25*time.Minute+time.Duration(i)*time.Second), "203.0.113.51", browser, p, 404)
	}
	for i := 0; i < 30; i++ { // guessing passwords: every answer a 401
		add(at.Add(time.Duration(i)*time.Minute), "203.0.113.52", browser, "/api/login", 401)
	}
	for i := 0; i < 200; i++ { // a burst: 200 requests in one minute
		add(at.Add(30*time.Minute+time.Duration(i)*250*time.Millisecond), "203.0.113.53", "python-requests/2.32.3", "/api/search", 200)
	}
	// Blocked by the WAF five times; two requests got through.
	add(at.Add(40*time.Minute), "203.0.113.54", browser, "/api/items", 200)
	add(at.Add(41*time.Minute), "203.0.113.54", browser, "/api/items", 200)
	for i := 0; i < 5; i++ {
		waf = append(waf, traceWAF(at.Add(42*time.Minute+time.Duration(i)*time.Second), "203.0.113.54", fmt.Sprintf("blk-%d", i), "BLOCK"))
	}
	waf = append(waf, traceWAF(at.Add(43*time.Minute), "198.51.100.1", "ok-1", "ALLOW"))
	waf = append(waf, traceWAF(at.Add(-2*time.Hour), "198.51.100.2", "old-1", "BLOCK")) // outside the range

	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), alb...)
	if withWAF {
		writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/10/00/1_waflogs_us-east-1_acl_20261210T1000Z_j.log.gz"), waf...)
	}
	o := Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")}
	for _, m := range mods {
		m(&o)
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSuspects(t *testing.T) {
	ctx := context.Background()
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}

	e := suspectsFixture(t, true)
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	res := d.Panels["suspects"].Result
	var got []string
	for i := range res.Rows {
		got = append(got, col(t, res, i, "client_ip")+" | "+col(t, res, i, "why")+" | "+col(t, res, i, "waf_blocks"))
	}
	want := []string{
		"203.0.113.50 | nuclei user agent · 5 probes, such as /.env, /.git/config, /cgi-bin/luci | 0",
		"198.51.100.97 | 1 attack attempt (SQL injection), 1 answered 2xx | 0",
		"203.0.113.51 | 4 probes, such as /.aws/credentials, /.env, /wp-admin/setup-config.php | 0",
		"203.0.113.53 | 200 requests in a minute | 0",
		"203.0.113.52 | 100% answered 4xx | 0",
		"203.0.113.54 | 5 blocked by the WAF | 5",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if col(t, res, 3, "peak/min") != "200" || col(t, res, 4, "4xx %") != "100" {
		t.Errorf("figures: %v", res.Rows)
	}

	// A filter narrows it like every panel.
	f := hour
	f.Filter.ClientIP = "203.0.113.52"
	if d, err = e.Dashboard(ctx, f); err != nil {
		t.Fatal(err)
	}
	if r := d.Panels["suspects"].Result; len(r.Rows) != 1 || col(t, r, 0, "client_ip") != "203.0.113.52" {
		t.Errorf("filtered: %v", r.Rows)
	}
	if one(t, e, "SELECT count(*) FROM alb_logs")[0] != int64(300+300+4+1+5+4+30+200+2) {
		t.Error("alb_logs changed")
	}

	// Without WAF logs: no blocks column, and the blocked client is ordinary.
	e = suspectsFixture(t, false)
	if d, err = e.Dashboard(ctx, hour); err != nil {
		t.Fatal(err)
	}
	res = d.Panels["suspects"].Result
	for _, c := range res.Columns {
		if c == "waf_blocks" {
			t.Error("waf_blocks without WAF logs")
		}
	}
	if len(res.Rows) != 5 || col(t, res, 4, "client_ip") != "203.0.113.52" {
		t.Errorf("without WAF: %v", res.Rows)
	}
}
