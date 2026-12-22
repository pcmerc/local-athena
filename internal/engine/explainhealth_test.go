package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explain on an ALB dashboard says which targets were failing their health
// checks in the stretch, and how many of its 5xx they had.
func TestExplainHealth(t *testing.T) {
	e := healthFixture(t, func(dir string, t0 time.Time) {
		var lines []string
		add := func(m int, lb, target string, status int, times int) {
			at := t0.Add(time.Duration(m) * time.Minute)
			for i := range times {
				l := traceALB(at.Add(time.Duration(i)*time.Second), "x", "203.0.113.7:4000", "/", "-")
				l = strings.Replace(l, " app/x/50dc ", " app/"+lb+" ", 1)
				l = strings.ReplaceAll(l, "10.0.0.1:80", target)
				lines = append(lines, strings.Replace(l, "0.000 200 200", fmt.Sprintf("0.000 %d %d", status, status), 1))
			}
		}
		for m := range 120 {
			add(m, "front/aaa1", "10.0.1.1:8080", 200, 3)
		}
		// 10:30 to 10:50 is 10.0.1.2's outage.
		add(31, "front/aaa1", "10.0.1.1:8080", 502, 2)
		add(32, "front/aaa1", "10.0.1.2:8080", 502, 5)
		add(33, "front/aaa1", "10.0.1.2:8080", 200, 4)
		add(34, "partners/bbb2", "10.0.9.9:80", 500, 1)
		writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.front.aaa1_20261201T1000Z_10.0.0.1_d.log.gz"), lines...)
	})
	explain := func(table string, f DashboardFilter, from, to string) *ExplainHealth {
		t.Helper()
		x, err := e.Explain(context.Background(), ExplainRequest{DashboardRequest: DashboardRequest{Table: table, Last: -1, Filter: f},
			SelFrom: "2026-12-01T" + from + ":00Z", SelTo: "2026-12-01T" + to + ":00Z"})
		if err != nil {
			t.Fatalf("%s %s: %v", from, to, err)
		}
		return x.Health
	}
	text := func(h *ExplainHealth) string {
		if h == nil {
			return "none"
		}
		out := fmt.Sprintf("%d of %d failing, %d of %d 5xx, %s", h.Failing, h.Checked, h.FailingBad, h.Bad, h.Table)
		for _, o := range h.Outages {
			out += fmt.Sprintf("\n%s-%s %s %s %d %s: %d of %d", o.Time[11:16], o.Until[11:16], o.Target, o.Reason, o.Failed, o.State, o.Bad, o.Requests)
		}
		return out
	}
	const (
		table = "alb_health_check_logs"
		two   = "\n10:30-10:50 10.0.1.2:8080 TimedOut 40 passing again: 5 of 9"
		fn    = "\n10:00-10:19 " + healthFn + " ResponseCodeMismatch 20 no longer checked: 0 of 0"
	)
	for _, c := range []struct {
		what     string
		f        DashboardFilter
		from, to string
		want     string
	}{
		// The one with the 5xx: the outage is whole, though it began before
		// the stretch and ended after it.
		{"a spike", DashboardFilter{}, "10:31", "10:40", "1 of 3 failing, 5 of 8 5xx, " + table + two},
		{"both outages, the one with 5xx first", DashboardFilter{}, "10:10", "10:40", "2 of 4 failing, 5 of 8 5xx, " + table + two + fn},
		// Targets checked, and none that failed: it says so. One check lost
		// is no outage.
		{"nothing failing", DashboardFilter{}, "10:20", "10:29", "0 of 3 failing, 0 of 0 5xx, " + table},
		// One that failed only while it was starting isn't one either.
		{"a new target", DashboardFilter{}, "11:00", "11:10", "0 of 4 failing, 0 of 0 5xx, " + table},
		{"another load balancer", DashboardFilter{Group: "app/partners/bbb2"}, "10:10", "10:40", "1 of 1 failing, 0 of 1 5xx, " + table + fn},
		{"no checks of it then", DashboardFilter{Group: "app/partners/bbb2"}, "10:31", "10:40", "none"},
		{"a target", DashboardFilter{Target: "10.0.1.1:8080"}, "10:31", "10:40", "0 of 1 failing, 0 of 0 5xx, " + table},
		// The other filters narrow the requests, not the checks.
		{"a status", DashboardFilter{Status: "200"}, "10:31", "10:40", "1 of 3 failing, 0 of 0 5xx, " + table + strings.Replace(two, "5 of 9", "0 of 4", 1)},
		{"a quote", DashboardFilter{Group: "x' OR 'a'='a"}, "10:31", "10:40", "none"},
	} {
		if got := text(explain("alb_logs", c.f, c.from, c.to)); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.what, got, c.want)
		}
	}
	// The health check board's own explanation is of the checks.
	if h := explain(table, DashboardFilter{}, "10:31", "10:40"); h != nil {
		t.Errorf("on the board: %s", text(h))
	}
}

// Without health check logs an explanation has no word of them.
func TestExplainNoHealth(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "alb/1_elasticloadbalancing_us-east-1_app.a.b_20261201T1000Z_10.0.0.1_d.log.gz"),
		traceALB(at, "a", "203.0.113.7:4000", "/", "-"), traceALB(at.Add(time.Hour), "a", "203.0.113.7:4000", "/", "-"))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	x, err := e.Explain(context.Background(), ExplainRequest{DashboardRequest: DashboardRequest{Last: -1},
		SelFrom: at.Format(time.RFC3339), SelTo: at.Add(time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(x); x.Health != nil || strings.Contains(string(b), `"health"`) {
		t.Errorf("health: %s", b)
	}
}
