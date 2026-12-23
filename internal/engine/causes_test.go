package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCauses(t *testing.T) {
	e := appErrorsFixture(t, false)
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tables := map[string]*tableSet{}
	for _, ts := range e.tablesNow() {
		tables[ts.name] = ts
	}
	for _, c := range []struct {
		table, route, class string
		min                 int // of the range's end
		want                []string
	}{
		{"apigw_logs", "", "5xx", 60, []string{
			"2 of the 6 requests with a 5xx: `Task timed out after # seconds`, logged by `orders`, after the warning `no answer from inventory after # ms`",
			"1 of the 6 requests with a 5xx: `[ERROR] KeyError: 'sku' Traceback (most recent call last): File \"/var/task/app.p…`, logged by `orders`",
			"1 of the 6 requests with a 5xx: `card service said #`, logged by `orders`"}},
		{"apigw_logs", "/orders/{n}", "5xx", 60, []string{
			"1 of the 1 requests with a 5xx: `[ERROR] KeyError: 'sku' Traceback (most recent call last): File \"/var/task/app.p…`, logged by `orders`"}},
		{"apigw_logs", "", "4xx", 60, []string{"1 of the 1 requests with a 4xx: `card declined`, logged by `orders`"}},
		{"apigw_logs", "", "slow", 60, nil},
		{"apigw_logs", "", "5xx", 1, nil}, // before any
		{"apigw_logs", "/x' OR 'a'='a", "5xx", 60, nil},
		{"alb_logs", "", "5xx", 60, []string{
			"2 of the 4 requests with a 5xx: `stock # is locked`, logged by `/ecs/shop`",
			"1 of the 4 requests with a 5xx: `template missing`, logged by `/ecs/shop`"}},
	} {
		got, err := e.causes(context.Background(), tables[c.table], DashboardFilter{Path: c.route}, c.class, at, at.Add(time.Duration(c.min)*time.Minute), time.UTC)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if g, w := strings.Join(got, "\n"), strings.Join(c.want, "\n"); g != w {
			t.Errorf("%s %s %s:\n%s\nwant\n%s", c.table, c.route, c.class, g, w)
		}
	}
}

// The lines on targets, by what the health checks say.
func TestCausesHealth(t *testing.T) {
	to := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	out := func(target, from, until, state string, requests, bad int64) ExplainOutage {
		return ExplainOutage{HealthOutage: HealthOutage{Time: from, Until: until, Target: target, Group: "api", Reason: "TimedOut", State: state}, Requests: requests, Bad: bad}
	}
	h := &ExplainHealth{Checked: 6, Failing: 5, Bad: 31, Requests: 100, Outages: []ExplainOutage{
		out("10.0.0.1:80", "2026-12-02T08:40:00Z", "2026-12-02T08:59:00Z", "still failing", 39, 30),
		out("10.0.0.2:80", "2026-12-01T23:50:00Z", "2026-12-02T00:10:00Z", "passing again", 10, 1),
		out("10.0.0.2:80", "2026-12-02T03:00:00Z", "2026-12-02T03:10:00Z", "passing again", 10, 1),
		out("10.0.0.`3", "2026-12-02T07:00:00Z", "2026-12-02T07:10:00Z", "no longer checked", 0, 0),
		out("10.0.0.4:80", "2026-12-02T07:00:00Z", "2026-12-02T07:10:00Z", "passing again", 0, 0),
		out("10.0.0.5:80", "2026-12-02T07:00:00Z", "2026-12-02T07:10:00Z", "passing again", 0, 0),
	}}
	want := "`10.0.0.1:80` in `api` has been failing its health checks since 08:40 UTC (`TimedOut`); requests sent to it had 30 of the 31 5xx\n" +
		"`10.0.0.2:80` in `api` failed its health checks from 1 Dec 23:50 to 00:10 UTC and 1 more time (`TimedOut`); requests sent to it had 1 of the 31 5xx\n" +
		"`10.0.0.'3` in `api` failed its health checks from 07:00 to 07:10 UTC (`TimedOut`); no 5xx was for a request sent to it\n" +
		"In all, 5 of the 6 targets checked then failed their health checks"
	if got := strings.Join(h.lines("5xx", to, time.UTC), "\n"); got != want {
		t.Errorf("5xx:\n%s\nwant\n%s", got, want)
	}
	h.Outages = h.Outages[:1]
	if got, want := h.lines("slow", to, time.FixedZone("CET", 3600))[0], "`10.0.0.1:80` in `api` has been failing its health checks since 09:40 CET (`TimedOut`); it had 39 of the 100 requests"; got != want {
		t.Errorf("slow: %s\nwant %s", got, want)
	}
}

func TestCauseClass(t *testing.T) {
	for rule, want := range map[string]string{
		"5xx>2%": "5xx", "/checkout 4xx>5%": "4xx", "p95>1s": "slow", "p95<1s": "", "requests<10": "", "stale>20m": "", "suspects": "",
		"cost>2/h": "", "cloudwatch errors>5%": "", "logins>5": "",
	} {
		r, err := ParseAlertRule(rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.causeClass("5xx 3.4%"); got != want {
			t.Errorf("%s: %q, want %q", rule, got, want)
		}
	}
	anomaly, _ := ParseAlertRule("anomaly")
	for text, want := range map[string]string{
		"5xx 9.0% (normal up to 1.0%), p95 up to 2.00 s (normal up to 100 ms)": "5xx",
		"p95 up to 2.00 s (normal up to 100 ms)":                               "slow",
		"12 requests (normal 100-200)":                                         "",
	} {
		if got := anomaly.causeClass(text); got != want {
			t.Errorf("anomaly, %s: %q, want %q", text, got, want)
		}
	}
	for spec, want := range map[string]string{"availability=99.9%": "5xx", "latency=p95<500ms": "slow"} {
		s, err := ParseSLO(spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := BurnRules([]SLO{s})[0].causeClass(""); got != want {
			t.Errorf("%s: %q, want %q", spec, got, want)
		}
	}
}

// An alert says what is behind it when it starts; when the logs that say so
// come later, the page has it from then on, and the message for its end.
func TestAlertCauses(t *testing.T) {
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	root := func(n int) string { return fmt.Sprintf("1-67890000-%024d", n) }
	alb := func(dir, name string, from time.Time, n int, failing bool) {
		var lines []string
		for i := range n {
			l := traceALB(from.Add(time.Duration(i)*time.Second), "lb-a", "198.51.100.9:4000", "/cart", "Root="+root(i))
			if failing && i%2 == 0 {
				l = strings.Replace(l, "0.000 200 200", "0.000 502 502", 1)
			}
			lines = append(lines, l)
		}
		writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_"+name+"_10.0.0.1_a.log.gz"), lines...)
	}
	logs := func(dir string) {
		var lines []string
		for i := range 40 {
			lines = append(lines, cwEvent(t, at.Add(time.Duration(i)*time.Second), "/ecs/shop", "web/1", `{"level":"error","msg":"no stock for password=hunter2secret","trace":"Root=`+root(i)+`"}`))
		}
		writeGz(t, filepath.Join(dir, "cw/20261210T10_p1_000001.cw-cloudwatch.gz"), lines...)
	}
	const why = "20 of the 20 requests with a 5xx: `no stock for password={secret}`, logged by `/ecs/shop`"
	run := func(t *testing.T, early, off bool) (sent []AlertChange, e *Engine) {
		dir := t.TempDir()
		alb(dir, "20261210T1000Z", at, 40, true)
		if early {
			logs(dir)
		}
		rule, err := ParseAlertRule("5xx>10%")
		if err != nil {
			t.Fatal(err)
		}
		e = open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Alerts: []AlertRule{rule}, NoAlertCauses: off,
			OnAlert: func(c AlertChange) { sent = append(sent, c) }})
		load := func() {
			t.Helper()
			if _, err := e.Load(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		load()
		if !early {
			logs(dir)
			load()
		}
		if a := e.Alerts(); len(a) != 1 || !a[0].Firing || (strings.Join(a[0].Causes, "\n") != why) != off {
			t.Errorf("on the page: %+v", a)
		}
		alb(dir, "20261210T1100Z", at.Add(time.Hour), 40, false)
		load()
		if a := e.Alerts(); len(a) != 1 || a[0].Firing || a[0].Causes != nil {
			t.Errorf("resolved, on the page: %+v", a)
		}
		if len(sent) != 2 || !sent[0].Firing || sent[1].Firing {
			t.Fatalf("sent: %+v", sent)
		}
		return sent, e
	}
	is := func(what string, got []string, want string) {
		t.Helper()
		if g := strings.Join(got, "\n"); g != want {
			t.Errorf("%s: %q, want %q", what, g, want)
		}
	}
	sent, e := run(t, true, false)
	is("sent at the start", sent[0].Causes, why)
	is("at its end, again", sent[1].Causes, "")
	is("in the history", e.AlertHistory()[0].Causes, why)
	if strings.Contains(sent[0].Message, "stock") {
		t.Errorf("the one-line message: %s", sent[0].Message)
	}
	sent, _ = run(t, false, false)
	is("sent at the start, without the logs", sent[0].Causes, "")
	is("at its end, found late", sent[1].Causes, why)
	sent, e = run(t, true, true)
	is("turned off", append(sent[0].Causes, sent[1].Causes...), "")

	// The digest has them too, unless they are turned off.
	for _, off := range []bool{false, true} {
		e.opts.NoAlertCauses = off
		d, err := e.Digest(context.Background(), at.Add(-time.Hour), at.Add(23*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(d.Lines(), "\n"), "\n  "+why+"\n"); got == off {
			t.Errorf("digest, off %v:\n%s", off, strings.Join(d.Lines(), "\n"))
		}
	}
}
