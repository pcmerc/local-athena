package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSuspectsRule(t *testing.T) {
	for in, want := range map[string]AlertRule{
		"suspects":       {Text: "suspects", Metric: "suspects", Above: true, Window: 15 * time.Minute},
		" Suspects ":     {Text: "suspects", Metric: "suspects", Above: true, Window: 15 * time.Minute},
		"suspects/15m":   {Text: "suspects", Metric: "suspects", Above: true, Window: 15 * time.Minute},
		"SUSPECTS / 1H":  {Text: "suspects/1h", Metric: "suspects", Above: true, Window: time.Hour},
		"suspects/30m":   {Text: "suspects/30m", Metric: "suspects", Above: true, Window: 30 * time.Minute},
		"suspects/1440m": {Text: "suspects/1440m", Metric: "suspects", Above: true, Window: 24 * time.Hour},
	} {
		got, err := ParseAlertRule(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"suspects/0m", "suspects/25h", "suspects/5s", "suspects>1", "suspects/99999999999999999999m", "suspects;x"} {
		if r, err := ParseAlertRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, r)
		}
	}
}

func TestClientText(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":           "203.0.113.9",
		"::ffff:203.0.113.9":    "203.0.113.9",
		"203.0.113.9:4431":      "203.0.113.9",
		"[2001:db8::1]:443":     "2001:db8::1",
		"2001:DB8::1":           "2001:db8::1",
		"<!channel> *hi*":       "??channel???hi?",
		"":                      "(no address)",
		strings.Repeat("a", 99): strings.Repeat("a", 64) + "…",
	} {
		if got := clientText(in); got != want {
			t.Errorf("clientText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSuspectsAlert(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tgt := "10.0.0.1:80"
	var lines []string
	add := func(at time.Time, client, agent, path string, status int) {
		lines = append(lines, changeLine(at, client, agent, tgt, path, status, 0.02))
	}
	for i := 0; i < 60; i++ { // an hour of ordinary clients
		add(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("198.51.100.%d", i%20+1), browser, "/api/items", 200)
	}
	// A scanner at 10:10, long before the newest 15 minutes: not told of.
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		add(base.Add(10*time.Minute+time.Duration(i)*time.Second), "203.0.113.40", "sqlmap/1.8", p, 404)
	}
	// In the newest 15 minutes: a scanning tool, and a prober whose paths
	// carry text meant for Slack.
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/"} {
		add(base.Add(50*time.Minute+time.Duration(i)*time.Second), "203.0.113.50", "Mozilla/5.0 (compatible; Nuclei)", p, 404)
	}
	for i, p := range []string{"/.env?<!channel>", "/xmlrpc.php?*x*", "/.aws/credentials"} {
		add(base.Add(55*time.Minute+time.Duration(i)*time.Second), "203.0.113.51", browser, p, 404)
	}
	// Busy and failing, but neither a scanner nor a prober: the panel lists
	// it, the rule doesn't.
	for i := 0; i < 30; i++ {
		add(base.Add(48*time.Minute+time.Duration(i)*10*time.Second), "203.0.113.52", browser, "/api/login", 401)
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json"), AlertQuiet: 10 * time.Minute})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := ParseAlertRule("suspects")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	now := base.Add(time.Hour)
	messages := func(cs []AlertChange) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Message)
		}
		return strings.Join(out, "\n")
	}

	// First check: both are new.
	cs := e.checkAlerts(ctx, now)
	want := "Alert suspects: 2 new suspicious clients: 203.0.113.50 (nuclei user agent, 4 probes), 203.0.113.51 (3 probes), in the newest 15 min of logs in alb_logs"
	if got := messages(cs); got != want {
		t.Fatalf("first check:\n%s\nwant\n%s", got, want)
	}
	if !cs[0].Firing || cs[0].Detail != "2 flagged in the newest 15 min of logs" {
		t.Errorf("first change: %+v", cs[0])
	}
	for _, bad := range []string{"<!channel>", "*x*", ".env", "203.0.113.52", "203.0.113.40"} {
		if strings.Contains(cs[0].Message, bad) || strings.Contains(cs[0].Value, bad) {
			t.Errorf("the alert shows %q: %s", bad, cs[0].Message)
		}
	}
	if a := e.Alerts(); len(a) != 1 || !a[0].Firing {
		t.Fatalf("alerts: %+v", a)
	}
	if evs := e.Events(base, now.Add(time.Hour), 0); len(evs) != 1 || !strings.HasPrefix(evs[0].Label, "Alert suspects: 2 new") {
		t.Errorf("events: %+v", evs)
	}

	// The same clients again: nothing new, and it keeps firing for the
	// quiet time.
	if cs := e.checkAlerts(ctx, now.Add(time.Minute)); len(cs) != 0 {
		t.Fatalf("second check: %s", messages(cs))
	}
	if a := e.Alerts(); !a[0].Firing || !a[0].Clearing || a[0].Value != "no new suspicious clients" {
		t.Errorf("clearing: %+v", e.Alerts())
	}

	// A new one while it fires: told of too.
	writeGz(t, filepath.Join(dir, "2026/12/10/b.log.gz"),
		changeLine(base.Add(61*time.Minute), "2001:db8::7", "Nikto/2.5", tgt, "/", 404, 0.01))
	// (A load checks the rules too, by the wall clock: not here.)
	e.opts.Alerts = nil
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	cs = e.checkAlerts(ctx, now.Add(2*time.Minute))
	want = "Alert suspects: 1 new suspicious client: 2001:db8::7 (nikto user agent), in the newest 15 min of logs in alb_logs"
	if got := messages(cs); got != want {
		t.Fatalf("third check:\n%s\nwant\n%s", got, want)
	}
	if a := e.Alerts(); !a[0].Firing || a[0].Clearing {
		t.Errorf("after a new one: %+v", a)
	}

	// Clear for the quiet time: resolved.
	if cs := e.checkAlerts(ctx, now.Add(5*time.Minute)); len(cs) != 0 {
		t.Fatalf("fourth check: %s", messages(cs))
	}
	cs = e.checkAlerts(ctx, now.Add(16*time.Minute))
	if len(cs) != 1 || cs[0].Firing || !strings.HasPrefix(cs[0].Message, "Resolved suspects after 16 min: no new suspicious clients") {
		t.Fatalf("resolve: %s", messages(cs))
	}
	if cs[0].Peak == "" || !strings.HasPrefix(cs[0].Peak, "2 new suspicious clients") {
		t.Errorf("peak: %q", cs[0].Peak)
	}
	h := e.AlertHistory()
	if len(h) != 1 || h[0].Rule != "suspects" || h[0].End == "" {
		t.Errorf("history: %+v", h)
	}

	// A day later the same clients count as new again.
	cs = e.checkAlerts(ctx, now.Add(26*time.Hour))
	if len(cs) != 1 || !strings.HasPrefix(cs[0].Message, "Alert suspects: 3 new suspicious clients:") {
		t.Fatalf("a day later: %s", messages(cs))
	}
}

func TestForgetOldest(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	seen := map[string]time.Time{"a": at, "b": at.Add(time.Minute), "c": at.Add(2 * time.Minute), "d": at}
	forgetOldest(seen, 2)
	if len(seen) != 2 || seen["b"].IsZero() || seen["c"].IsZero() {
		t.Errorf("left %v", seen)
	}
}
