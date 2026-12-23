package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseAlertRule(t *testing.T) {
	for in, want := range map[string]AlertRule{
		"5xx>2%":           {Text: "5xx>2%", Metric: "5xx", Above: true, Threshold: 2, Window: 5 * time.Minute},
		" 4xx > 10 / 15m ": {Text: "4xx>10/15m", Metric: "4xx", Above: true, Threshold: 10, Window: 15 * time.Minute},
		"P95>800ms/10m":    {Text: "p95>800ms/10m", Metric: "p95", Above: true, Threshold: 0.8, Window: 10 * time.Minute},
		"p99>1.5s":         {Text: "p99>1.5s", Metric: "p99", Above: true, Threshold: 1.5, Window: 5 * time.Minute},
		"requests<100/1h":  {Text: "requests<100/1h", Metric: "requests", Threshold: 100, Window: time.Hour},
		"stale>20m":        {Text: "stale>20m", Metric: "stale", Above: true, Threshold: float64(20 * time.Minute)},
	} {
		got, err := ParseAlertRule(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "5xx", "5xx>", "5xx>2ms", "5xx>101%", "p95>2%", "requests>5s", "stale<20m", "stale>20", "stale>30s",
		"stale>20m/5m", "cpu>50%", "5xx>2%/0m", "5xx>2%/25h", "5xx>2%/5s", "5xx>2%; DROP TABLE x", "5xx>1e999"} {
		if r, err := ParseAlertRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, r)
		}
	}
}

func TestAlerts(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 60; i++ { // 10:00-10:59:30, two OK requests a minute
		lines = append(lines, albLine(base.Add(time.Duration(i)*time.Minute), 200, "10.0.0.1:80", "/", 0.010),
			albLine(base.Add(time.Duration(i)*time.Minute+30*time.Second), 200, "10.0.0.1:80", "/", 0.020))
	}
	for i := 0; i < 20; i++ { // 10:56-10:59: a burst of 502s
		lines = append(lines, albLine(base.Add(56*time.Minute+time.Duration(i)*9*time.Second), 502, "", "/checkout", 0))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var told []string
	e.opts.OnAlert = func(c AlertChange) { mu.Lock(); told = append(told, c.Message); mu.Unlock() }
	for _, s := range []string{"5xx>10%", "p95>800ms", "requests<100/10m", "stale>20m", "4xx>1%"} {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = append(e.opts.Alerts, r)
	}
	newest := base.Add(59*time.Minute + 30*time.Second) // the last OK request

	// The newest 5 minutes: 10 OK and 20 502s (67%); 10 minutes: 40 requests.
	changes := e.checkAlerts(ctx, newest.Add(2*time.Minute))
	got := []string{}
	for _, c := range changes {
		got = append(got, c.Message)
	}
	want := []string{
		"Alert 5xx>10%: 5xx 66.7%, over 10% (20 of 30 requests in the newest 5 min of logs) in alb_logs",
		"Alert requests<100/10m: 40 requests, under 100 (in the newest 10 min of logs) in alb_logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(told) != 2 {
		t.Fatalf("OnAlert told %d", len(told))
	}
	// What each is about: what its rule looked at, by the logs' own times.
	if c := changes[0]; !c.From.Equal(newest.Add(-5*time.Minute)) || !c.To.Equal(newest.Add(time.Microsecond)) || c.Nth != 1 || c.Metric != "5xx" || c.Window != 5*time.Minute || c.About != (DashboardFilter{}) {
		t.Errorf("5xx is about %+v", c)
	}
	if c := changes[1]; !c.From.Equal(newest.Add(-10*time.Minute)) || c.Nth != 3 || c.Window != 10*time.Minute {
		t.Errorf("requests is about %+v", c)
	}
	// Marked on the charts, at the newest log entry.
	evs := e.Events(time.Time{}, time.Time{}, 0)
	if len(evs) != 2 || evs[0].Time != "2026-12-10T10:59:30Z" || !strings.HasPrefix(evs[0].Label, "Alert ") {
		t.Fatalf("events: %+v", evs)
	}
	// Still firing: nothing new, no duplicate events.
	if c := e.checkAlerts(ctx, newest.Add(3*time.Minute)); len(c) != 0 || len(e.Events(time.Time{}, time.Time{}, 0)) != 2 {
		t.Fatalf("second check: %+v", c)
	}
	byRule := map[string]Alert{}
	for _, a := range e.Status().Alerts {
		byRule[a.Rule] = a
	}
	if a := byRule["5xx>10%"]; !a.Firing || a.Since == "" || a.Value != "5xx 66.7%" || a.Table != "alb_logs" {
		t.Fatalf("5xx alert: %+v", a)
	}
	// Only the 10 OK requests have a target time: too few to judge.
	if a := byRule["p95>800ms"]; a.Firing || a.Value != "" || a.Detail != "10 timed requests in the newest 5 min of logs" {
		t.Fatalf("p95 alert: %+v", a)
	}
	if a := byRule["4xx>1%"]; a.Firing || a.Value != "4xx 0.0%" {
		t.Fatalf("4xx alert: %+v", a)
	}
	// /metrics has the same, as numbers.
	byMetric := map[string]AlertMetrics{}
	for _, a := range e.Metrics().Alerts {
		byMetric[a.Rule] = a
	}
	if a := byMetric["5xx>10%"]; !a.Firing || !a.HasValue || fmt.Sprintf("%.1f", a.Value) != "66.7" || a.Fired != 1 || a.Metric != "5xx" {
		t.Errorf("5xx metrics: %+v", a)
	}
	if a := byMetric["p95>800ms"]; a.HasValue || a.Fired != 0 {
		t.Errorf("p95 metrics: %+v", a)
	}
	if a := byMetric["stale>20m"]; !a.HasValue || a.Value != 180 { // seconds since 10:59:30, at the second check
		t.Errorf("stale metrics: %+v", a)
	}

	// No new logs for 21 minutes: stale fires, marked at that time.
	later := newest.Add(21 * time.Minute)
	if c := e.checkAlerts(ctx, later); len(c) != 1 || c[0].Rule != "stale>20m" || c[0].Message != "Alert stale>20m: no new logs for 21 min, over 20 min (newest log entry at 2026-12-10 10:59:30 UTC) in alb_logs" {
		t.Fatalf("stale: %+v", c)
	}

	// Recovery: plenty of OK requests come in.
	alerts := e.opts.Alerts
	e.opts.Alerts = nil
	var ok []string
	for i := 0; i < 200; i++ { // 11:00-11:03:19
		ok = append(ok, albLine(base.Add(time.Hour+time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/", 0.010))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/b.log.gz"), ok...)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = alerts
	c := e.checkAlerts(ctx, later.Add(time.Minute))
	got = got[:0]
	for _, x := range c {
		got = append(got, x.Message)
	}
	want = []string{
		"Resolved 5xx>10% after 20 min: 5xx 1.9% (4 of 207 requests in the newest 5 min of logs) in alb_logs",
		"Resolved requests<100/10m after 20 min: 233 requests (in the newest 10 min of logs) in alb_logs",
		"Resolved stale>20m after 1 min: no new logs for 18 min (newest log entry at 2026-12-10 11:03:19 UTC) in alb_logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("recovery:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The end of one is about all of it.
	if x := c[0]; !x.From.Equal(newest.Add(-5*time.Minute)) || !x.To.Equal(base.Add(63*time.Minute+19*time.Second+time.Microsecond)) {
		t.Errorf("the resolved 5xx is about %v to %v", x.From, x.To)
	}
	if n := len(e.Events(time.Time{}, time.Time{}, 0)); n != 6 {
		t.Fatalf("%d events after recovery, want 6", n)
	}
}

// With too few requests in the window, a rate rule stays as it was.
func TestAlertsQuiet(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "a.log.gz"), albLine(at, 502, "", "/", 0), albLine(at.Add(time.Second), 502, "", "/", 0))
	r, _ := ParseAlertRule("5xx>2%")
	e := open(t, Options{Source: dir, Alerts: []AlertRule{r}})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := e.Alerts()
	if len(a) != 1 || a[0].Firing || a[0].Value != "" || !strings.Contains(a[0].Detail, "2 of 2 requests") {
		t.Fatalf("alerts: %+v", a)
	}
}

// An alert resolves only after the quiet time clear; back sooner, it is the
// same alert. The history keeps each one.
func TestAlertQuietTime(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	r, _ := ParseAlertRule("stale>20m")
	var told []string
	e := open(t, Options{Source: dir, Alerts: []AlertRule{r}, AlertQuiet: 5 * time.Minute,
		OnAlert: func(c AlertChange) { told = append(told, c.Message) }})
	logAt := func(name string, when time.Time) {
		alerts := e.opts.Alerts
		e.opts.Alerts = nil // Load checks them against the wall clock
		writeGz(t, filepath.Join(dir, name), albLine(when, 200, "10.0.0.1:80", "/", 0.01))
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = alerts
	}
	check := func(now time.Time, want int, firing, clearing bool) {
		t.Helper()
		if c := e.checkAlerts(ctx, now); len(c) != want {
			t.Fatalf("at %s: %d changes, want %d: %+v", now.Format("15:04"), len(c), want, c)
		}
		a := e.Alerts()
		if len(a) != 1 || a[0].Firing != firing || a[0].Clearing != clearing {
			t.Fatalf("at %s: %+v", now.Format("15:04"), a)
		}
	}
	m := func(min int) time.Time { return at.Add(time.Duration(min) * time.Minute) }
	logAt("a.log.gz", at)
	check(m(21), 1, true, false)  // 10:21 fires
	logAt("b.log.gz", m(30))      // logs again
	check(m(31), 0, true, true)   // clear, but not for 5 minutes yet
	check(m(35), 0, true, true)   //
	check(m(37), 1, false, false) // clear for 6 minutes: resolved
	check(m(51), 1, true, false)  // 10:51, 21 minutes without logs: a second alert
	logAt("c.log.gz", m(55))      //
	check(m(56), 0, true, true)   // clearing
	check(m(76), 0, true, false)  // stale again before a check saw it clear for 5 min: the same alert
	if len(told) != 3 || !strings.HasPrefix(told[1], "Resolved stale>20m after 16 min:") {
		t.Errorf("told %q", told)
	}
	h := e.AlertHistory()
	if len(h) != 2 || h[0].End != "" || h[0].Flaps != 1 || h[0].Start != "2026-12-10T10:51:00Z" ||
		h[1].End != "2026-12-10T10:37:00Z" || h[1].Seconds != 16*60 || h[1].Peak != "no new logs for 21 min" {
		t.Errorf("history %+v", h)
	}
	if st := e.Status(); len(st.AlertHistory) != 2 {
		t.Errorf("status history %+v", st.AlertHistory)
	}
}
