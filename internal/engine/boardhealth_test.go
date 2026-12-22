package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

func healthLogName(dir, lb, node string, at time.Time) string {
	return filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1", at.Format("2006/01/02"),
		"health_check_log_1_elasticloadbalancing_us-east-1_app."+lb+"_"+at.Format("20060102T1504Z")+"_"+node+"_3abc.log.gz")
}

const (
	healthNode1 = "10.0.0.1"
	healthNode2 = "10.0.0.2"
	healthFn    = "arn:aws:lambda:us-east-1:123456789012:function:status"
)

// healthFixture is two hours of checks, one a minute from each node of
// each target: of front, whose targets' troubles are told apart by their
// addresses, and of partners, whose lines are the first logs' and lack the
// load balancer and its node.
func healthFixture(t *testing.T, more func(dir string, t0 time.Time)) *Engine {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	const pass, elb = "PASS 200 -", "app/front/aaa1"
	for n, node := range []string{healthNode1, healthNode2} {
		var lines []string
		for m := range 120 {
			at := t0.Add(time.Duration(m)*time.Minute + time.Duration(n)*time.Second)
			add := func(target, how string) {
				secs := "0.002000000"
				if strings.Contains(how, "TimedOut") {
					secs = "5.001000000"
				}
				lines = append(lines, fmt.Sprintf("http %s %s %s:8080 api %s %s %s", at.Format("2006-01-02T15:04:05.000000Z"), secs, target, how, elb, node))
			}
			// One check lost, by one node.
			if m == 5 && n == 0 {
				add("10.0.1.1", "FAIL 502 TargetError")
			} else {
				add("10.0.1.1", pass)
			}
			// Down from 30 to 50, passing a check at 40.
			if m >= 30 && m <= 50 && m != 40 {
				add("10.0.1.2", "FAIL - TimedOut")
			} else {
				add("10.0.1.2", pass)
			}
			// Down for one node alone, from 100 on.
			if m >= 100 && n == 1 {
				add("10.0.1.3", "FAIL - ConnectionReset")
			} else {
				add("10.0.1.3", pass)
			}
			// Added at 60, and three minutes starting.
			if m >= 60 && m < 63 {
				add("10.0.1.4", "FAIL 503 TargetError")
			} else if m >= 63 {
				add("10.0.1.4", pass)
			}
		}
		writeGz(t, healthLogName(dir, "front.aaa1", node, t0), lines...)
	}
	// A Lambda function that answers wrong, taken out after 20 minutes.
	var fn []string
	for m := range 20 {
		fn = append(fn, fmt.Sprintf("lambda %s 0.120000000 %s fn FAIL 404 ResponseCodeMismatch", t0.Add(time.Duration(m)*time.Minute).Format("2006-01-02T15:04:05.000000Z"), healthFn))
	}
	writeGz(t, healthLogName(dir, "partners.bbb2", healthNode1, t0), fn...)
	if more != nil {
		more(dir, t0)
	}
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestHealthBoard(t *testing.T) {
	e := healthFixture(t, nil)
	ctx := context.Background()
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_health_check_logs", Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	rows := func(d *Dashboard, panel string, cols ...string) string {
		t.Helper()
		p := d.Panels[panel]
		if p == nil {
			t.Fatalf("no %s panel", panel)
		}
		var out []string
		for i := range p.Result.Rows {
			var r []string
			for _, c := range cols {
				r = append(r, col(t, p.Result, i, c))
			}
			out = append(out, strings.Join(r, "|"))
		}
		return strings.Join(out, "\n")
	}
	want := func(what, got string, lines ...string) {
		t.Helper()
		if w := strings.Join(lines, "\n"); got != w {
			t.Errorf("%s:\n%s\nwant\n%s", what, got, w)
		}
	}
	d := board(DashboardFilter{})
	if d.Kind != "alb-health" || d.Labels.Group != "Load balancer" || fmt.Sprint(d.Groups) != "[app/front/aaa1 app/partners/bbb2]" || d.Health != nil {
		t.Fatalf("kind %q, labels %+v, groups %v, health %v", d.Kind, d.Labels, d.Groups, d.Health)
	}
	// 840 checks of front (three targets by two nodes for 120 minutes, and
	// one for 60) and 20 of partners.
	want("totals", rows(d, "totals", "checks", "failed", "targets", "failed_targets", "target_groups", "nodes", "failing_now", "p50_ms", "p95_ms"),
		"860|87|5|5|2|2|1|2|2")
	want("outages", rows(d, "outages", "target", "target_group", "error", "rcode", "began", "minutes", "failed", "checks", "failed %", "nodes", "note"),
		"10.0.1.3:8080|api|ConnectionReset|no answer|Dec 01 11:40|19|20|39|51.3|1|still failing",
		"10.0.1.2:8080|api|TimedOut|no answer|Dec 01 10:30|20|40|42|95.2|2|passing again",
		healthFn+"|fn|ResponseCodeMismatch|404|Dec 01 10:00|19|20|20|100|1|no longer checked",
		"10.0.1.4:8080|api|TargetError|503|Dec 01 11:00|2|6|6|100|2|passing again (new target)",
		"10.0.1.1:8080|api|TargetError|502|Dec 01 10:05|0|1|1|100|1|passing again")
	want("failures", rows(d, "failures", "error", "checks", "targets", "nodes", "target_group", "target", "rcode", "first_seen", "last_seen"),
		"TimedOut|40|1|2|api|10.0.1.2:8080|no answer|Dec 01 10:30|Dec 01 10:50",
		"ConnectionReset|20|1|1|api|10.0.1.3:8080|no answer|Dec 01 11:40|Dec 01 11:59",
		"ResponseCodeMismatch|20|1|1|fn|"+healthFn+"|404|Dec 01 10:00|Dec 01 10:19",
		"TargetError|7|2|2|api|10.0.1.4:8080|503|Dec 01 10:05|Dec 01 11:02")
	want("targets", rows(d, "targets", "target", "checks", "failed", "failed %", "error", "now", "p95_ms", "last_failed"),
		"10.0.1.2:8080|240|40|16.7|TimedOut|passing|2|Dec 01 10:50",
		"10.0.1.3:8080|240|20|8.3|ConnectionReset|failing|2|Dec 01 11:59",
		healthFn+"|20|20|100|ResponseCodeMismatch|no longer checked|<nil>|Dec 01 10:19",
		"10.0.1.4:8080|120|6|5|TargetError|passing|2|Dec 01 11:02",
		"10.0.1.1:8080|240|1|0.4|TargetError|passing|2|Dec 01 10:05")
	want("target groups", rows(d, "target_groups", "target_group", "checks", "failed", "targets", "failed_targets", "down_at_once"),
		"api|840|67|4|4|1 of 3", "fn|20|20|1|1|1 of 1")
	want("nodes", rows(d, "nodes", "node", "checks", "failed", "failed_targets"),
		"10.0.0.1|440|44|4", "10.0.0.2|420|43|3")
	want("codes", rows(d, "codes", "rcode", "checks", "failed", "targets"),
		"200|773|0|4", "no answer|60|60|2", "404|20|20|1", "503|6|6|1", "502|1|1|1")
	latest := strings.Split(rows(d, "requests", "outcome", "error", "rcode", "target", "target_group", "node", "ms", "protocol"), "\n")
	if len(latest) != 50 || latest[0] != "failed|ConnectionReset|no answer|10.0.1.3:8080|api|10.0.0.2|2|http" {
		t.Errorf("latest: %d, %s", len(latest), latest[0])
	}
	var most [5]int64
	for i := range d.Panels["series"].Result.Rows {
		for k, c := range []string{"checks", "passed", "failed", "targets", "failed_targets"} {
			var n int64
			fmt.Sscan(col(t, d.Panels["series"].Result, i, c), &n)
			if k < 3 {
				most[k] += n
			} else {
				most[k] = max(most[k], n)
			}
		}
	}
	if fmt.Sprint(most) != "[860 773 87 4 2]" {
		t.Errorf("series: %v", most)
	}

	// The filters, alone and together; a value is compared as the panels
	// show it. What became of a target is known whatever is filtered.
	for _, c := range []struct {
		f    DashboardFilter
		want string // checks|failed
	}{
		{DashboardFilter{Action: "failed"}, "87|87"},
		{DashboardFilter{Error: "TimedOut"}, "40|40"},
		{DashboardFilter{Target: "10.0.1.3:8080"}, "240|20"},
		{DashboardFilter{Target: healthFn}, "20|20"},
		{DashboardFilter{TargetGroup: "fn"}, "20|20"},
		{DashboardFilter{Node: healthNode2}, "420|43"},
		{DashboardFilter{Rcode: "No Answer"}, "60|60"},
		{DashboardFilter{Rcode: "503"}, "6|6"},
		{DashboardFilter{Group: "app/partners/bbb2"}, "20|20"},
		{DashboardFilter{TargetGroup: "api", Node: healthNode1, Action: "passed"}, "396|0"},
		{DashboardFilter{Target: "x' OR 'a'='a"}, "0|0"},
		{DashboardFilter{TargetGroup: "x' OR 'a'='a"}, "0|0"},
		{DashboardFilter{Node: "x' OR 'a'='a"}, "0|0"},
	} {
		if got := rows(board(c.f), "totals", "checks", "failed"); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	want("failed checks' outages", rows(board(DashboardFilter{Action: "failed", TargetGroup: "api"}), "outages", "target", "note"),
		"10.0.1.3:8080|still failing", "10.0.1.2:8080|passing again", "10.0.1.4:8080|passing again (new target)", "10.0.1.1:8080|passing again")
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{ClientIP: "10.0.0.1"}, "no client address"},
		{DashboardFilter{Path: "/"}, "no path"},
		{DashboardFilter{Status: "5xx"}, "for HTTP logs"},
		{DashboardFilter{Port: "8080"}, "not for alb_health_check_logs"},
		{DashboardFilter{Node: "a\x00b"}, "control character"},
	} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_health_check_logs", Last: -1, Filter: c.f}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.f, err, c.want)
		}
	}

	// Explain: what is behind the failures from 10:30 to 10:51.
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Table: "alb_health_check_logs", Last: -1},
		SelFrom: "2026-12-01T10:30:00Z", SelTo: "2026-12-01T10:51:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Unit != "checks" || x.BadName != "failed" || x.Selected.Bad == nil || *x.Selected.Bad < 30 {
		t.Errorf("explain: %+v", x)
	}
	found := map[string]bool{}
	for i := range x.Result.Rows {
		found[col(t, x.Result, i, "filter_key")+"="+col(t, x.Result, i, "value")] = true
	}
	for _, k := range []string{"target=10.0.1.2:8080", "error=TimedOut"} {
		if !found[k] {
			t.Errorf("explain doesn't name %s: %v", k, found)
		}
	}
}

// The ALB dashboard marks when its targets failed their checks.
func TestHealthMarks(t *testing.T) {
	const alb = `http 2026-12-01T%s:00.186641Z app/%s 192.168.131.39:2817 %s:8080 0.000 0.001 0.000 200 200 34 366 "GET http://www.example.com:80/ HTTP/1.1" "curl/7.46.0" - - arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/73e2d6bc24d8a067 "Root=1-58337262-36d228ad5d99923122bbe354" "-" "-" 0 2026-12-01T10:02:00.186000Z "forward" "-" "-" "%s:8080" "200" "-" "-" TID_1`
	more := func(dir string, t0 time.Time) {
		var lines []string
		for _, l := range [][3]string{{"10:00", "front/aaa1", "10.0.1.1"}, {"10:35", "front/aaa1", "10.0.1.2"}, {"11:59", "front/aaa1", "10.0.1.3"}, {"11:59", "partners/bbb2", "10.0.9.9"}} {
			lines = append(lines, fmt.Sprintf(alb, l[0], l[1], l[2], l[2]))
		}
		writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.front.aaa1_20261201T1000Z_10.0.0.1_d.log.gz"), lines...)
	}
	e := healthFixture(t, more)
	marks := func(req DashboardRequest) string {
		t.Helper()
		req.Table, req.Last = "alb_logs", -1
		d, err := e.Dashboard(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if d.Health == nil {
			t.Fatal("no marks")
		}
		var out []string
		for _, h := range d.Health {
			out = append(out, fmt.Sprint(h.Time[11:16], "-", h.Until[11:16], " ", h.Target, " ", h.Group, " ", h.Reason, " ", h.Failed, " ", h.Nodes, " ", h.State, " ", h.Table))
		}
		return strings.Join(out, "\n")
	}
	const (
		fn    = "10:00-10:19 " + healthFn + " fn ResponseCodeMismatch 20 1 no longer checked alb_health_check_logs"
		two   = "10:30-10:50 10.0.1.2:8080 api TimedOut 40 2 passing again alb_health_check_logs"
		three = "11:40-11:58 10.0.1.3:8080 api ConnectionReset 19 1 still failing alb_health_check_logs"
	)
	// Not the one lost check, nor the target that was starting.
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{}, fn + "\n" + two + "\n" + three},
		{DashboardFilter{Group: "app/front/aaa1"}, two + "\n" + three},
		{DashboardFilter{Group: "app/front/aaa1", Target: "10.0.1.2:8080"}, two},
		{DashboardFilter{Group: "x' OR 'a'='a"}, ""},
		{DashboardFilter{Target: "x' OR 'a'='a"}, ""},
	} {
		if got := marks(DashboardRequest{Filter: c.f}); got != c.want {
			t.Errorf("%+v:\n%s\nwant\n%s", c.f, got, c.want)
		}
	}
	// Without health check logs, null: the UI shows no switch for them.
	dir := t.TempDir()
	more(dir, time.Time{})
	plain := open(t, Options{Source: dir})
	if _, err := plain.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, err := plain.Dashboard(context.Background(), DashboardRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(d); d.Health != nil || !strings.Contains(string(b), `"health":null`) {
		t.Errorf("health: %v", d.Health)
	}
}

// How far apart failed checks may be in one outage goes by how often the
// target is checked: a target that failed while it was starting, passed and
// then failed again had two; one checked every 5 minutes that fails every
// other check has one.
func TestHealthOutageGap(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	line := func(at time.Time, target string, fail bool) string {
		how := "PASS 200 -"
		if fail {
			how = "FAIL 503 TargetError"
		}
		return fmt.Sprintf("http %s 0.002 %s:8080 api %s app/front/aaa1 %s", at.Format("2006-01-02T15:04:05.000000Z"), target, how, healthNode1)
	}
	var lines []string
	for i := range 4 * 120 { // every 30 seconds, from the first hour's end
		m := i / 2
		if m >= 60 {
			lines = append(lines, line(t0.Add(time.Duration(i)*30*time.Second), "10.0.1.1", m < 62 || m >= 70 && m < 80))
		}
	}
	for i := range 48 { // every 5 minutes
		lines = append(lines, line(t0.Add(time.Duration(i)*5*time.Minute), "10.0.1.2", i >= 20 && i <= 30 && i%2 == 0))
	}
	writeGz(t, healthLogName(dir, "front.aaa1", healthNode1, t0), lines...)
	writeGz(t, filepath.Join(dir, "alb/1_elasticloadbalancing_us-east-1_app.front.aaa1_20261201T1000Z_10.0.0.1_d.log.gz"),
		strings.ReplaceAll(lineFull, "2022-05-01T00:00", "2026-12-01T10:00"))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	from, to := t0, t0.Add(4*time.Hour)
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "alb_health_check_logs", From: from.Format(time.RFC3339), To: to.Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rowsText(t, d.Panels["outages"].Result, "target", "began", "minutes", "failed", "checks", "note"),
		"10.0.1.2:8080 | Dec 01 11:40 | 50 | 6 | 11 | passing again\n"+
			"10.0.1.1:8080 | Dec 01 11:10 | 9.5 | 20 | 20 | passing again\n"+
			"10.0.1.1:8080 | Dec 01 11:00 | 1.5 | 4 | 4 | passing again (new target)"; got != want {
		t.Errorf("outages:\n%s\nwant\n%s", got, want)
	}
	hs, err := e.healthOutages(context.Background(), logformat.ALB, "", "", from, to)
	if err != nil || len(hs) != 2 || hs[0].Time != "2026-12-01T11:10:00Z" || hs[1].Target != "10.0.1.2:8080" {
		t.Errorf("marks: %+v, %v", hs, err)
	}
}
