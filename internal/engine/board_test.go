package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestBoards(t *testing.T) {
	dir := t.TempDir()
	writeEveryFormat(t, dir)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	board := func(table string, f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: table, Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%s %+v: %v", table, f, err)
		}
		return d
	}
	totals := func(d *Dashboard, cols ...string) string {
		var out []string
		for _, c := range cols {
			out = append(out, col(t, d.Panels["totals"].Result, 0, c))
		}
		return strings.Join(out, "|")
	}
	rows := func(d *Dashboard, panel string, cols ...string) string {
		res := d.Panels[panel].Result
		var out []string
		for i := range res.Rows {
			var r []string
			for _, c := range cols {
				r = append(r, col(t, res, i, c))
			}
			out = append(out, strings.Join(r, " "))
		}
		return strings.Join(out, ", ")
	}

	// WAF: one request blocked, one let through. The blocked one also
	// matched a COUNT rule, so that rule would have stopped nothing more.
	d := board("waf_logs", DashboardFilter{})
	if d.Kind != "waf" || d.Labels.Group != "Web ACL" || fmt.Sprint(d.Groups) != "[STMTest]" || d.TraceIDColumn != "requestid" {
		t.Errorf("waf board: kind %s, labels %+v, groups %v, id %s", d.Kind, d.Labels, d.Groups, d.TraceIDColumn)
	}
	if got := totals(d, "requests", "blocked", "challenged", "counted", "clients", "blocked_clients"); got != "2|1|0|0|2|1" {
		t.Errorf("waf totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"rules", "rule action requests clients top_path", "STMTest_SQLi_XSS BLOCK 1 1 /myUri"},
		{"count_rules", "rule requests let_through", "count-rule 1 0"},
		{"labels", "label requests blocked", "awswaf:managed:aws:sql-database:SQLi_Header 1 1"},
		{"countries", "country requests blocked", "AU 1 1, US 1 0"},
		{"clients", "client_ip blocked top_rule", "1.1.1.1 1 STMTest_SQLi_XSS, 2.2.2.2 0 <nil>"},
		{"requests", "action rule client_ip requestid", "BLOCK STMTest_SQLi_XSS 1.1.1.1 rid"},
	} {
		if got := rows(d, c.panel, strings.Fields(c.cols)...); got != c.want {
			t.Errorf("waf %s: %s, want %s", c.panel, got, c.want)
		}
	}
	if s := d.Panels["series"].Result; col(t, s, 0, "blocked") == "" {
		t.Errorf("waf series %v", s.Columns)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Action: "allow"}, "1|0"},
		{DashboardFilter{Rule: "count-rule"}, "1|1"},
		{DashboardFilter{Rule: "Default_Action"}, "1|0"},
		{DashboardFilter{Label: "awswaf:managed:aws:sql-database:SQLi_Header"}, "1|1"},
		{DashboardFilter{Country: "US"}, "1|0"},
		{DashboardFilter{ClientIP: "1.1.1.1", Path: "/myUri"}, "1|1"},
		{DashboardFilter{Host: "localhost:1989"}, "1|1"},
		{DashboardFilter{Group: "nope"}, "0|0"},
		{DashboardFilter{Rule: "x' OR 1=1 --"}, "0|0"},
	} {
		if got := totals(board("waf_logs", c.f), "requests", "blocked"); got != c.want {
			t.Errorf("waf %+v: %s, want %s", c.f, got, c.want)
		}
	}
	// With an action picked, the latest panel shows that action.
	if got := rows(board("waf_logs", DashboardFilter{Action: "ALLOW"}), "requests", "client_ip"); got != "2.2.2.2" {
		t.Errorf("latest allowed: %s", got)
	}

	// VPC: five flows (NODATA records are none), two rejected.
	d = board("vpc_flow_logs", DashboardFilter{})
	if d.Kind != "vpc" || fmt.Sprint(d.Groups) != "[fl-1 fl-2]" {
		t.Errorf("vpc board: kind %s, groups %v", d.Kind, d.Groups)
	}
	if got := totals(d, "flows", "rejected", "bytes", "sources", "rejected_sources", "rejected_ports"); got != "5|2|17564|3|1|1" {
		t.Errorf("vpc totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"rejected", "client_ip flows ports top_ports hosts looks_like", "172.31.9.69 2 1 3389 1 "},
		{"ports", "port protocol flows rejected sources", "22 TCP 2 0 1, 3389 TCP 2 2 1, 5001 TCP 1 0 1"},
		{"talkers", "client_ip dest flows ports", "172.31.16.139 172.31.16.21 2 22, 52.213.180.42 10.0.0.62 1 5001"},
		{"interfaces", "interface flows rejected", "eni-1235b8ca123456789 5 2"},
		{"requests", "action client_ip port protocol", "REJECT 172.31.9.69 3389 TCP, REJECT 172.31.9.69 3389 TCP"},
	} {
		if got := rows(d, c.panel, strings.Fields(c.cols)...); got != c.want {
			t.Errorf("vpc %s: %s, want %s", c.panel, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Port: "22"}, "2|0"},
		{DashboardFilter{Action: "reject"}, "2|2"},
		{DashboardFilter{Protocol: "tcp", Dest: "10.0.0.62"}, "1|0"},
		{DashboardFilter{Interface: "eni-1235b8ca123456789", Group: "fl-2"}, "1|0"},
		{DashboardFilter{ClientIP: "172.31.9.69"}, "2|2"},
	} {
		if got := totals(board("vpc_flow_logs", c.f), "flows", "rejected"); got != c.want {
			t.Errorf("vpc %+v: %s, want %s", c.f, got, c.want)
		}
	}

	// Each kind's filters belong to it.
	for _, c := range []struct {
		table string
		f     DashboardFilter
		want  string
	}{
		{"vpc_flow_logs", DashboardFilter{Port: "abc"}, "port filter"},
		{"vpc_flow_logs", DashboardFilter{Port: "70000"}, "port filter"},
		{"vpc_flow_logs", DashboardFilter{Status: "5xx"}, "for HTTP logs"},
		{"vpc_flow_logs", DashboardFilter{Rule: "x"}, "not for vpc_flow_logs"},
		{"vpc_flow_logs", DashboardFilter{Path: "/"}, "no path"},
		{"waf_logs", DashboardFilter{Port: "22"}, "not for waf_logs"},
		{"waf_logs", DashboardFilter{Latency: "1-"}, "for HTTP logs"},
		{"waf_logs", DashboardFilter{Action: "BL\x00CK"}, "control character"},
		{"alb_logs", DashboardFilter{Action: "BLOCK"}, "for the boards of " + boardLogs},
	} {
		_, err := e.Dashboard(ctx, DashboardRequest{Table: c.table, Last: -1, Filter: c.f})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %v, want %q", c.table, c.f, err, c.want)
		}
	}
	// Pinned panels run on a board's table and filters too; the blocklist
	// is for HTTP logs.
	if _, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: "waf_logs", Last: -1}}); err == nil {
		t.Error("a blocklist from a board")
	}
}

// TestBoardTies: a client with two browsers, each as often as the other, has
// the same one on the board every time, not the one that was read first.
func TestBoardTies(t *testing.T) {
	a := wafReq{ip: "192.0.2.7", ua: uaSafari, path: "/a", do: "BLOCK"}
	b := wafReq{ip: "192.0.2.7", ua: uaEdge, path: "/b", do: "BLOCK"}
	for _, reqs := range [][]wafReq{{a, a, a, b, b, b}, {b, b, b, a, a, a}} {
		e := open(t, Options{Source: wafLogsOf(t, reqs)})
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "waf_logs", Last: -1})
		if err != nil {
			t.Fatal(err)
		}
		c, r := d.Panels["clients"].Result, d.Panels["rules"].Result
		if ua, path, top := col(t, c, 0, "user_agent"), col(t, c, 0, "top_path"), col(t, r, 0, "top_path"); ua != uaSafari || path != "/a" || top != "/a" {
			t.Errorf("%s first: %s, %s, and %s for the rule", reqs[0].path, ua, path, top)
		}
	}
}
