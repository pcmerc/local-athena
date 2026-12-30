package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// desyncLine is an ALB log line for a request the load balancer had
// something to say about; one it didn't pass on has no target.
func desyncLine(at time.Time, client, path, class, reason string, status int, passed bool) string {
	target := "10.0.0.1:80"
	if !passed {
		target = "-"
	}
	return sizedLine(at, client, browser, target, path, status, 200) +
		` "Root=1-0-0" "ex.com" "-" 0 ` + at.Format("2006-01-02T15:04:05.000000Z") + ` "forward" "-" "-" "-" "-" "` + class + `" "` + reason + `" TID_1`
}

func smugglingLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 50, 0, 0, time.UTC)
	var lines []string
	add := func(client, path, class, reason string, status int, passed bool) {
		lines = append(lines, desyncLine(at.Add(time.Duration(len(lines))*time.Second), client, path, class, reason, status, passed))
	}
	for range 20 {
		add("198.51.100.1", "/", "-", "-", 200, true)
	}
	add("203.0.113.90", "/", "Ambiguous", "BothTeClPresent", 200, true)
	add("203.0.113.90", "/", "Ambiguous", "BothTeClPresent", 404, true)
	add("203.0.113.90", "/x", "Severe", "SuspiciousTeClPresent", 400, false)
	add("203.0.113.91", "/", "Severe", "BadContentLength", 400, false)
	// What is only odd: clumsy software, and a scanner's garbage.
	add("198.51.100.2", "/", "Ambiguous", "EmptyHeader", 200, true)
	add("198.51.100.3", "/", "Acceptable", "GetHeadZeroContentLength", 200, true)
	add("198.51.100.4", "/", "Severe", "BadUri", 400, false)
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	return dir
}

func TestSmuggling(t *testing.T) {
	e := load(t, Options{Source: smugglingLogs(t)})
	cols := []string{"client_ip", "what", "requests", "severe", "ambiguous", "passed on", "answered", "reasons", "path"}
	want := "203.0.113.90 | smuggling | 3 | 1 | 2 | 2 | 1 | BothTeClPresent, SuspiciousTeClPresent | /\n" +
		"203.0.113.91 | smuggling | 1 | 1 | 0 | 0 | 0 | BadContentLength | /\n" +
		"198.51.100.4 | malformed | 1 | 1 | 0 | 0 | 0 | BadUri | /"
	if got := rowsText(t, panel(t, e, takingHour, "smuggling"), cols...); got != want {
		t.Errorf("smuggling:\n%s\nwant\n%s", got, want)
	}
	// A serious reason to be suspicious; one that got something isn't
	// scored higher for it: any request is answered.
	want = "203.0.113.90 | 30 | 3 requests that could smuggle another\n203.0.113.91 | 30 | 1 request that could smuggle another"
	if got := rowsText(t, panel(t, e, takingHour, "suspects"), "client_ip", "risk", "why"); got != want {
		t.Errorf("suspects:\n%s\nwant\n%s", got, want)
	}

	// The alert, checked and replayed.
	e.opts.Alerts = signRules(t, "smuggling")
	cs := e.checkAlerts(context.Background(), time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC))
	msg := "Alert smuggling: 2 new clients sending requests that could smuggle another: 203.0.113.90 (3 requests, 2 passed on to a target; BothTeClPresent; SuspiciousTeClPresent), " +
		"203.0.113.91 (1 request, 0 passed on to a target; BadContentLength), in the newest 15 min of logs in alb_logs"
	if len(cs) != 1 || cs[0].Message != msg {
		t.Errorf("alert: %+v\nwant %s", cs, msg)
	}
	if b := backtest(t, e, BacktestOptions{}, "smuggling")["smuggling"]; b.Error != "" || b.Fired != 1 {
		t.Errorf("replayed: %+v", b)
	}
}

// Left out where the log doesn't say, and with the allowlist.
func TestSmugglingElsewhere(t *testing.T) {
	dir := smugglingLogs(t)
	e := load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.90")})
	if got := rowsText(t, panel(t, e, takingHour, "smuggling"), "client_ip"); got != "203.0.113.91\n198.51.100.4" {
		t.Errorf("with an allowlist: %s", got)
	}
	cf := t.TempDir()
	writeGz(t, filepath.Join(cf, "E1.2026-12-10-10.a.gz"), "#Version: 1.0",
		"#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken",
		strings.Join([]string{"2026-12-10", "10:05:00", "FRA1", "100", "198.51.100.1", "GET", "d.cloudfront.net", "/", "200", "-", "curl", "-", "-", "Hit", "r1", "ex.com", "https", "10", "0.001"}, "\t"))
	e = load(t, Options{Source: cf})
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: e.tablesNow()[0].name})
	if err != nil {
		t.Fatal(err)
	}
	if d.Panels["smuggling"] != nil || d.Panels["suspects"] == nil {
		t.Errorf("CloudFront's panels: %v", d.Panels)
	}
	rs, err := e.ParseBacktestRule("smuggling")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Backtest(context.Background(), rs, BacktestOptions{}); err == nil || !strings.Contains(err.Error(), "ALB access logs") {
		t.Errorf("replayed on CloudFront: %v", err)
	}
}

func TestReasonsText(t *testing.T) {
	for in, want := range map[string]string{"": "", "BothTeClPresent, BothTeClPresent, BadHeader": "BadHeader; BothTeClPresent", "Bad Header, <x>, -": "", "ann@example.com, BadUri": "BadUri"} {
		if got := reasonsText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
