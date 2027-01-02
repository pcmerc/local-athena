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

func allowOpen(t *testing.T, lines ...string) *allowlist.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := allowlist.Open(p, allowlist.Options{ASN: true, Lists: func(string) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// gotInLogs: an hour with probes, attacks and logins, most of which got
// nothing.
func gotInLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const tgt = "10.0.0.1:80"
	var lines []string
	n := 0
	get := func(client, target, path string, status int, sent int64) {
		n++
		lines = append(lines, sizedLine(at.Add(time.Duration(n)*time.Second), client, browser, target, path, status, sent))
	}
	post := func(client, agent, path string, status int) {
		n++
		lines = append(lines, verbLine(at.Add(time.Duration(n)*time.Second), "POST", client, agent, path, status))
	}
	for c := 1; c <= 20; c++ {
		get(fmt.Sprintf("198.51.100.%d", c), tgt, "/", 200, 5120)
		get(fmt.Sprintf("198.51.100.%d", c), tgt, "/api/items", 200, 900)
	}
	// A file with secrets, twice, and once more to someone else.
	get("203.0.113.50", tgt, "/.env", 200, 312)
	get("203.0.113.50", tgt, "/.env", 200, 312)
	get("203.0.113.51", tgt, "/.env", 200, 312)
	get("203.0.113.50", tgt, "/.env", 404, 100)
	get("203.0.113.50", tgt, "/backup.zip", 404, 100)
	// The home page for any path, a load balancer's own answer, and one page
	// for three more.
	get("203.0.113.50", tgt, "/wp-admin", 200, 5150)
	get("203.0.113.50", "-", "/.git/config", 200, 40)
	for _, p := range []string{"/phpmyadmin", "/adminer", "/phpinfo"} {
		get("203.0.113.50", tgt, p, 200, 777)
	}
	// An attack answered, one that was sent the home page, and one refused.
	get("203.0.113.60", tgt, "/search?q=1'%20OR%20'1'='1", 200, 4096)
	get("203.0.113.60", tgt, "/search?q=1'%20OR%20'1'='1", 500, 100)
	get("203.0.113.61", tgt, "/x?q=1'%20OR%20'1'='1", 200, 5121)
	get("203.0.113.62", tgt, "/search?q=1'%20OR%20'1'='1", 403, 100)
	// Guessed: by a 200, and by being sent on for the first time.
	for i := 0; i < 12; i++ {
		post("203.0.113.70", browser, "/api/login", 401)
		post("203.0.113.71", browser, "/login", 401)
	}
	post("203.0.113.70", browser, "/api/login", 200)
	post("203.0.113.71", browser, "/login", 302)
	// Not: a user who mistyped, a form that always sends on, and one that
	// logs in often and fails now and then.
	post("198.51.100.1", browser, "/login", 401)
	post("198.51.100.1", browser, "/login", 401)
	post("198.51.100.1", browser, "/login", 200)
	for i := 0; i < 12; i++ {
		post("203.0.113.72", browser, "/login", 302)
		post("203.0.113.72", browser, "/login", 429)
		post("203.0.113.73", browser, "/login", 200)
		post("203.0.113.73", browser, "/login", 200)
		post("203.0.113.73", browser, "/login", 401)
	}
	// Many clients, one user agent, and one of them in.
	for c := 0; c < 15; c++ {
		for i := 0; i < 3; i++ {
			st := 401
			if c == 4 && i == 2 {
				st = 200
			}
			post(fmt.Sprintf("203.0.113.%d", 100+c), "stuffer/1.0 <!channel>", "/users/sign_in", st)
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	return dir
}

func TestGotIn(t *testing.T) {
	dir := gotInLogs(t)
	ctx := context.Background()
	e := load(t, Options{Source: dir})
	cols := []string{"filter_key", "value", "what", "answered", "tried", "clients", "client_ip", "path", "note"}
	want := []string{
		"client_ip | 203.0.113.70 | login after many failed | 1 | 13 | 1 | 203.0.113.70 | /api/login | 12 failed first",
		"client_ip | 203.0.113.71 | login after many failed | 1 | 13 | 1 | 203.0.113.71 | /login | 12 failed first",
		"user_agent | stuffer/1.0 <!channel> | login after many failed | 1 | 45 | 15 | 203.0.113.104 | /users/sign_in | 44 others failed",
		"path | /.env | secret file or admin page | 3 | 4 | 2 | 203.0.113.50 | /.env | 312 bytes",
		"client_ip | 203.0.113.60 | attack | 1 | 2 | 1 | 203.0.113.60 | /search | SQL injection",
		"path | /adminer | secret file or admin page | 1 | 1 | 1 | 203.0.113.50 | /adminer | looks like the page for any path",
		"path | /phpinfo | secret file or admin page | 1 | 1 | 1 | 203.0.113.50 | /phpinfo | looks like the page for any path",
		"path | /phpmyadmin | secret file or admin page | 1 | 1 | 1 | 203.0.113.50 | /phpmyadmin | looks like the page for any path",
		"path | /wp-admin | secret file or admin page | 1 | 1 | 1 | 203.0.113.50 | /wp-admin | looks like the page for any path",
	}
	if got := rowsText(t, panel(t, e, takingHour, "got_in"), cols...); got != strings.Join(want, "\n") {
		t.Errorf("got in:\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
	sus := rowsText(t, panel(t, e, takingHour, "suspects"), "client_ip", "why")
	for _, w := range []string{"203.0.113.70 | logged in after 12 failed logins", "203.0.113.50 | 9 probes, such as /.env, /.git/config, /adminer, 7 answered 2xx"} {
		if !strings.Contains(sus, w) {
			t.Errorf("suspects lack %q:\n%s", w, sus)
		}
	}

	for _, s := range []string{"exposed/1h", "attacks/1h", "guessed"} {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = append(e.opts.Alerts, r)
	}
	var got []string
	for _, c := range e.checkAlerts(ctx, time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)) {
		got = append(got, c.Message)
	}
	want = []string{
		"Alert exposed/1h: 1 new secret file or admin page answered: `/.env` (3 times to 2 clients), in the newest 1 h of logs in alb_logs",
		"Alert attacks/1h: 1 new client whose attack was answered: 203.0.113.60 (SQL injection; 1 of 2 answered 2xx), in the newest 1 h of logs in alb_logs",
		"Alert guessed: 3 new logins that worked after many failed: 15 clients that share a user agent (44 failed logins, 1 worked, most from 203.0.113.104), " +
			"203.0.113.70 (12 failed logins, then 1 worked), 203.0.113.71 (12 failed logins, then 1 worked), in the newest 1 h of logs in alb_logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	b := backtest(t, e, BacktestOptions{}, "exposed/1h", "attacks/1h", "guessed")
	for s, x := range b {
		if x.Error != "" || x.Fired != 1 {
			t.Errorf("%s: %+v", s, x)
		}
	}

	// An allowlisted pen tester's probes and guesses count for nothing.
	e = load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.50", "203.0.113.70", "ua:stuffer 203.0.113.0/24")})
	if got := rowsText(t, panel(t, e, takingHour, "got_in"), "value"); got != "203.0.113.71\n/.env\n203.0.113.60" {
		t.Errorf("with an allowlist:\n%s", got)
	}
	// A hidden path isn't shown, and what was sent to it isn't told of by
	// name anywhere.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/search", "/.env"), HideKey: hideKeyFor("k")})
	if got := rowsText(t, panel(t, e, takingHour, "got_in"), cols...); strings.Contains(got, "search") || strings.Contains(got, ".env") {
		t.Errorf("hidden:\n%s", got)
	}
}

// Of several paths as frequent, the same one is named each time, however the
// threads take turns.
func TestGotInTies(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for i, p := range []string{"/products?id=1%27%20OR%20%271%27%3D%271", "/find?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "/hello?name=%27%20OR%20%271%27%3D%271"} {
		var lines []string
		for k := 0; k < 3000; k++ {
			lines = append(lines, sizedLine(at.Add(time.Duration(k)*time.Second), "198.51.100.9", browser, "10.0.0.1:80", "/items", 200, 5000))
		}
		lines = append(lines, sizedLine(at.Add(time.Duration(i)*time.Minute), "203.0.113.9", browser, "10.0.0.1:80", p, 200, 900))
		writeGz(t, filepath.Join(dir, "2026/12/10", string(rune('a'+i))+".log.gz"), lines...)
	}
	e := load(t, Options{Source: dir})
	for i := 0; i < 15; i++ {
		if got := rowsText(t, panel(t, e, takingHour, "got_in"), "what", "client_ip", "path"); got != "attack | 203.0.113.9 | /find" {
			t.Fatalf("look %d: %s", i, got)
		}
	}
}
