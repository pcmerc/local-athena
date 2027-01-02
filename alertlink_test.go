package main

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestAlertLinkAddress(t *testing.T) {
	hook := listFlag{"https://example.com/h"}
	for _, c := range []struct {
		name      string
		c         cli
		container bool
		want      string
	}{
		{"no team, no link", cli{notify: hook}, false, ""},
		{"the team address", cli{notify: hook, teamAddr: "192.168.1.20:8643"}, false, "https://192.168.1.20:8643"},
		{"by name", cli{notify: hook, teamAddr: "Logs.example.com:8643"}, false, "https://logs.example.com:8643"},
		{"IPv6", cli{notify: hook, teamAddr: "[fd00::1]:8643"}, false, "https://[fd00::1]:8643"},
		{"any free port: not known yet", cli{notify: hook, teamAddr: "192.168.1.20:0"}, false, ""},
		{"where they sign in", cli{notify: hook, teamAddr: ":8643", ssoURL: "https://athena.example.com/"}, true, "https://athena.example.com"},
		{"where they reach it", cli{notify: hook, teamAddr: ":8643", teamURL: "https://Athena.example.com:8643/"}, true, "https://athena.example.com:8643"},
		{"before where they sign in", cli{notify: hook, teamAddr: ":8643", teamURL: "https://athena.example.com", ssoURL: "https://sso.example.com/"}, false, "https://athena.example.com"},
		{"a container's own address", cli{notify: hook, teamAddr: ":8643"}, true, ""},
		{"off", cli{notify: hook, teamAddr: "192.168.1.20:8643", alertLink: "off"}, false, ""},
		{"given", cli{notify: hook, teamAddr: ":8643", alertLink: "https://athena.example.com:8643/"}, true, "https://athena.example.com:8643"},
		{"this computer", cli{notify: hook, alertLink: "http://localhost:8642"}, false, "http://localhost:8642"},
		{"for the reports", cli{alertReport: "full", alertLink: "https://athena.example.com"}, false, "https://athena.example.com"},
	} {
		got, err := newAlertLinks(c.c, c.container)
		if err != nil || got.base != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got.base, err, c.want)
		}
	}
	for _, v := range []string{"on", "athena.example.com", "http://athena.example.com:8642/", "ftp://athena.example.com/", "https://", "https://me:pw@athena.example.com/",
		"https://athena.example.com/#token=abc", "https://athena.example.com/?x=1", "https://athena.example.com/logs", "https://a|b.example.com/", "https://a>b/", "javascript:alert(1)"} {
		if got, err := newAlertLinks(cli{notify: hook, alertLink: v}, false); err == nil {
			t.Errorf("--alert-link %s: %q, no error", v, got.base)
		} else if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "abc") {
			t.Errorf("--alert-link %s: the error repeats it: %v", v, err)
		}
	}
	if _, err := newAlertLinks(cli{alertLink: "https://athena.example.com/"}, false); err == nil {
		t.Error("nothing to send: no error")
	}
}

func TestAlertLink(t *testing.T) {
	l := alertLinks{"https://athena.example.com:8643"}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a := engine.AlertChange{Metric: "5xx", Window: 5 * time.Minute, From: at("2026-12-15T14:05:20Z"), To: at("2026-12-15T14:10:20Z")}
	a.Table, a.About = "alb_logs", engine.DashboardFilter{Path: "/api/orders/{id}"}
	want := "https://athena.example.com:8643/#dashboard&table=alb_logs&from=2026-12-15T13:10:00Z&to=2026-12-15T14:11:00Z" +
		"&path=/api/orders/%7Bid%7D&xfrom=2026-12-15T14:05:00Z&xto=2026-12-15T14:11:00Z"
	if got := l.alert(a); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// Its logs stopped: the range, and nothing to explain.
	a.Metric, a.About = "stale", engine.DashboardFilter{}
	if got := l.alert(a); strings.Contains(got, "xfrom") || !strings.Contains(got, "from=") {
		t.Errorf("stale: %s", got)
	}
	if got := (alertLinks{}).alert(a); got != "" {
		t.Errorf("no address: %s", got)
	}
	// Countries are on the map, over what the rule looked at.
	c := a
	c.Metric, c.Window, c.From, c.About = "newcountries", time.Hour, at("2026-12-15T13:10:20Z"), engine.DashboardFilter{Group: "app/web/1"}
	if got := l.alert(c); got != "https://athena.example.com:8643/#map&table=alb_logs&from=2026-12-15T13:10:00Z&to=2026-12-15T14:11:00Z&group=app/web/1" {
		t.Errorf("countries: %s", got)
	}
	if want, c.Metric = l.alert(c), "blockedcountries"; l.alert(c) != want {
		t.Errorf("blocked countries: %s, want %s", l.alert(c), want)
	}
	// Nothing in a table or route ends the link, or adds to it.
	safe := regexp.MustCompile(`^[A-Za-z0-9._~:/#&=%-]+$`)
	a.Table, a.About.Path = "logs|<x>&last=5", "/a b+c)>|*\"'\\`[x](https://evil.example/)&table=x#token=y\n%zz<!channel>"
	got := l.alert(a)
	if !safe.MatchString(got) {
		t.Errorf("not escaped: %s", got)
	}
	_, hash, _ := strings.Cut(got, "#")
	q, err := url.ParseQuery(hash)
	if err != nil || q.Get("table") != a.Table || q.Get("path") != a.About.Path || q.Has("token") || q.Has("last") || len(q["table"]) != 1 {
		t.Errorf("read back: %v, %v", q, err)
	}

	// One Lambda function's objective opens on that function.
	a.Table, a.About = "cloudwatch_logs", engine.DashboardFilter{Function: "check out", Group: "/aws/lambda/x"}
	if got := l.alert(a); !strings.Contains(got, "table=cloudwatch_logs&") || !strings.Contains(got, "&function=check%20out&group=/aws/lambda/x") {
		t.Errorf("one function: %s", got)
	}

	// A table that has no dashboard: the page would only say so.
	a.Table, a.About, a.Metric, a.NoDashboard = "vpc_lattice_resource_logs", engine.DashboardFilter{}, "unhidden", true
	if got := l.alert(a); strings.Contains(got, "table=") || !strings.Contains(got, "/#dashboard&from=") {
		t.Errorf("no dashboard: %s", got)
	}

	d := &engine.Digest{From: at("2026-12-14T09:00:00Z"), To: at("2026-12-15T09:00:00Z"),
		Tables: []engine.DigestTable{{Table: "alb_logs", Requests: 5}, {Table: "cloudfront_logs"}}}
	if got := l.digest(d); got != "https://athena.example.com:8643/#dashboard&table=alb_logs&from=2026-12-14T09:00:00Z&to=2026-12-15T09:00:00Z" {
		t.Errorf("digest: %s", got)
	}
	d.Tables[1].Requests = 3
	if got := l.digest(d); strings.Contains(got, "table=") || !strings.Contains(got, "to=2026-12-15T09:00:00Z") {
		t.Errorf("digest of two tables: %s", got)
	}
}

func TestReportLink(t *testing.T) {
	l := alertLinks{"https://athena.example.com:8643"}
	const name = "incident-alb_logs-2026-12-15T13-10-2026-12-15T14-11-5xx-over-2.html"
	if got, want := l.report(name), "https://athena.example.com:8643/#report="+name; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got := (alertLinks{}).report(name); got != "" {
		t.Errorf("no address: %s", got)
	}
	if got := l.report("notes.html"); got != "" {
		t.Errorf("a file the page doesn't open: %s", got)
	}
}
