package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
)

func verbLine(at time.Time, verb, client, agent, path string, status int) string {
	return fmt.Sprintf(`https %s app/lb-a/1 %s:1000 10.0.0.1:80 0.001 0.010 0.000 %d %d 10 100 "%s https://ex.com:443%s HTTP/1.1" "%s" - - arn:tg`,
		at.Format("2006-01-02T15:04:05.000000Z"), client, status, status, verb, path, agent)
}

// loginsFixture: an hour of logins. Ordinary users, a few mistyping; one
// client guessing until it gets in; 15 clients sharing a user agent,
// stuffing credentials; a monitor the allowlist may know; a client failing
// at a login path only --login-paths names; and 401s to a GET, which is
// no login.
func loginsFixture(t *testing.T, mods ...func(*Options)) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	var lines []string
	n := 0
	add := func(verb, client, agent, path string, status int) {
		n++
		lines = append(lines, verbLine(at.Add(time.Duration(n)*time.Second), verb, client, agent, path, status))
	}
	for c := 1; c <= 20; c++ {
		ip := fmt.Sprintf("198.51.100.%d", c)
		add("GET", ip, browser, "/login", 200)
		if c%4 == 0 {
			add("POST", ip, browser, "/login", 401)
		}
		add("POST", ip, browser, "/login", 302)
		add("POST", ip, browser, "/api/v1/sign-in?next=/home", 200)
	}
	for i := 0; i < 30; i++ {
		add("POST", "203.0.113.60", "python-requests/2.32.3", "/api/login", 401)
	}
	add("POST", "203.0.113.60", "python-requests/2.32.3", "/api/login", 200)
	for c := 0; c < 15; c++ {
		ip := fmt.Sprintf("203.0.113.%d", 100+c)
		for i := 0; i < 3; i++ {
			st := 401
			if c == 0 && i == 2 {
				st = 200
			}
			add("POST", ip, "stuffer/1.0", "/users/sign_in", st)
		}
	}
	for i := 0; i < 15; i++ {
		add("POST", "192.0.2.90", "monitor/1", "/oauth/token", 401)
	}
	for i := 0; i < 12; i++ {
		add("POST", "203.0.113.61", "curl/8.4.0", "/api/v2/creds", 429)
	}
	for i := 0; i < 20; i++ {
		add("GET", "203.0.113.62", "curl/8.4.0", "/login", 401)
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lines...)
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

func TestLoginsPanel(t *testing.T) {
	ctx := context.Background()
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	cols := []string{"filter_key", "value", "kind", "clients", "attempts", "failed", "failed %", "2xx"}

	e := loginsFixture(t)
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	// The ones that got a 2xx first. The mistyping users, the GETs and
	// the path only --login-paths names are not there.
	want := "user_agent | stuffer/1.0 | many clients, one user agent | 15 | 45 | 44 | 98 | 1\n" +
		"client_ip | 203.0.113.60 | one client | 1 | 31 | 30 | 97 | 1\n" +
		"client_ip | 192.0.2.90 | one client | 1 | 15 | 15 | 100 | 0"
	if got := rowsText(t, d.Panels["logins"].Result, cols...); got != want {
		t.Errorf("logins:\n%s\nwant\n%s", got, want)
	}

	// --login-paths adds a path; the allowlist leaves the monitor out.
	p := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(p, []byte("192.0.2.90\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := allowlist.Open(p, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ParseLoginPaths(" /api/v2/creds , /it's/{t}/* ")
	if err != nil || len(paths) != 2 {
		t.Fatalf("%v %v", paths, err)
	}
	e = loginsFixture(t, func(o *Options) { o.LoginPaths, o.Allowlist = paths, f })
	if d, err = e.Dashboard(ctx, hour); err != nil {
		t.Fatal(err)
	}
	want = "user_agent | stuffer/1.0 | many clients, one user agent | 15 | 45 | 44 | 98 | 1\n" +
		"client_ip | 203.0.113.60 | one client | 1 | 31 | 30 | 97 | 1\n" +
		"client_ip | 203.0.113.61 | one client | 1 | 12 | 12 | 100 | 0"
	if got := rowsText(t, d.Panels["logins"].Result, cols...); got != want {
		t.Errorf("with --login-paths and the allowlist:\n%s\nwant\n%s", got, want)
	}
	show := hour
	show.ShowKnown = true
	if d, err = e.Dashboard(ctx, show); err != nil {
		t.Fatal(err)
	}
	if got := rowsText(t, d.Panels["logins"].Result, "value"); !strings.Contains(got, "192.0.2.90") {
		t.Errorf("shown: %s", got)
	}

	// The alert's figures: every client's, the allowlisted too.
	w, err := e.windowStats(ctx, e.tablesNow()[0], 2*time.Hour, DashboardFilter{})
	if err != nil {
		t.Fatal(err)
	}
	// 20 + 5 + 20 ordinary, 31, 45, 15 and 12.
	if w.logins != 45+31+45+15+12 || w.loginFails != 5+30+44+15+12 {
		t.Errorf("window: %d logins, %d failed", w.logins, w.loginFails)
	}
	r, err := ParseAlertRule("logins>100/1h")
	if err != nil {
		t.Fatal(err)
	}
	if v, text, detail, ok := r.measure(w, time.Time{}); v != 106 || text != "106 failed logins" || !ok ||
		detail != "106 of 148 login attempts in the newest 1 h of logs" {
		t.Errorf("measure: %v %q %q %v", v, text, detail, ok)
	}
	// And replayed, a minute at a time (the logins come a second apart).
	b := backtest(t, e, BacktestOptions{}, "logins>100/1m", "logins>20/1m")
	if x := b["logins>100/1m"]; x.Error != "" || x.Fired != 0 || x.Checks == 0 {
		t.Errorf("logins>100/1m: %+v", x)
	}
	if x := b["logins>20/1m"]; x.Error != "" || x.Fired == 0 || !strings.HasSuffix(x.Worst, "failed logins") {
		t.Errorf("logins>20/1m: %+v", x)
	}
}

func TestParseLoginPaths(t *testing.T) {
	if p, err := ParseLoginPaths(""); err != nil || p != nil {
		t.Errorf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"login", "/a*b", "/a?x=1", "/a b", "/a\x00", "/" + strings.Repeat("a", 300),
		strings.Repeat("/a,", MaxLoginPaths+1)} {
		if p, err := ParseLoginPaths(bad); err == nil {
			t.Errorf("%q: %v", bad, p)
		}
	}
	for in, want := range map[string]string{
		"/login":            "/login",
		"/acct/*, /x/y":     "/acct/*|/x/y",
		"/it's'or'1'='1,,,": "/it's'or'1'='1",
	} {
		if p, err := ParseLoginPaths(in); err != nil || strings.Join(p, "|") != want {
			t.Errorf("%q: %v %v", in, p, err)
		}
	}
	if _, err := ParseAlertRule("logins<5"); err == nil {
		t.Error("logins<5 read")
	}
	if _, err := ParseAlertRule("logins>5%"); err == nil {
		t.Error("logins>5% read")
	}
}
