package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nlbBoardLine is an NLB TLS listener's access log line.
func nlbBoardLine(at time.Time, elb, listener, client, target string, connMS, hsMS, recv, sent int64, alert, cipher, version, domain string) string {
	return fmt.Sprintf(`tls 2.0 %s %s %s %s:5000 %s %d %d %d %d %s arn:aws:acm:us-east-1:111111111111:certificate/x - %s %s x25519 %s - - - %s`,
		at.Format("2006-01-02T15:04:05"), elb, listener, client, target, connMS, hsMS, recv, sent, alert, cipher, version, domain,
		at.Add(-time.Minute).Format("2006-01-02T15:04:05"))
}

func nlbBoardFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	const a, b = "net/front/aaa", "net/back/bbb"
	var lines []string
	for i := range 6 {
		lines = append(lines, nlbBoardLine(at(i), a, "listener/1", "198.51.100.1", "10.0.0.1:443", 60000, int64(5+i), 1000, 2000, "-", "TLS_AES_128_GCM_SHA256", "tlsv13", "api.example.com"))
	}
	lines = append(lines,
		// An old client, on TLS 1.0.
		nlbBoardLine(at(10), a, "listener/1", "203.0.113.9", "10.0.0.2:443", 1000, 40, 100, 100, "-", "ECDHE-RSA-AES128-SHA", "tlsv1", "old.example.com"),
		nlbBoardLine(at(10), a, "listener/1", "203.0.113.9", "10.0.0.2:443", 1000, 40, 100, 100, "-", "ECDHE-RSA-AES128-SHA", "tlsv1", "old.example.com"),
		// A client that doesn't trust the certificate (unknown_ca, in hex),
		// and one whose connection never came up.
		nlbBoardLine(at(30), a, "listener/1", "192.0.2.7", "10.0.0.1:443", 5, -1, 0, 0, "0x30", "-", "-", "api.example.com"),
		nlbBoardLine(at(31), a, "listener/1", "192.0.2.7", "10.0.0.1:443", 5, -1, 0, 0, "0x30", "-", "-", "api.example.com"),
		nlbBoardLine(at(30), a, "listener/1", "192.0.2.8", "10.0.0.1:443", -1, -1, 0, 0, "-", "-", "-", "-"),
		// An alert after the handshake, and a plain close (close_notify),
		// which is no alert.
		nlbBoardLine(at(20), a, "listener/1", "198.51.100.1", "10.0.0.1:443", 3000, 8, 500, 500, "10", "ECDHE-RSA-AES128-GCM-SHA256", "tlsv12", "api.example.com"),
		nlbBoardLine(at(20), a, "listener/1", "198.51.100.2", "10.0.0.1:443", 3000, 6, 500, 500, "0", "ECDHE-RSA-AES128-GCM-SHA256", "tlsv12", "api.example.com"),
		nlbBoardLine(at(40), b, "listener/2", "198.51.100.3", "10.0.1.1:8443", 3000, 7, 500, 500, "-", "TLS_AES_128_GCM_SHA256", "tlsv13", "db.example.com"),
	)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_net.front.aaa_20261201T1000Z_a.log.gz"), lines...)
	// A Classic ELB beside it: the dashboard opens on HTTP logs first.
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_my-classic_20261201T1000Z_10.0.0.1_a.log.gz"),
		fmt.Sprintf(`%s my-classic 192.0.2.1:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 10 20 "GET http://ex.com:80/ HTTP/1.1" "curl/8" - -`,
			at(5).Format("2006-01-02T15:04:05.000000Z")))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNLBBoard(t *testing.T) {
	e := nlbBoardFixture(t)
	ctx := context.Background()
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "nlb_logs", Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	totals := func(d *Dashboard, cols ...string) string {
		t.Helper()
		var out []string
		for _, c := range cols {
			out = append(out, col(t, d.Panels["totals"].Result, 0, c))
		}
		return strings.Join(out, "|")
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
			out = append(out, strings.Join(r, " "))
		}
		return strings.Join(out, ", ")
	}

	// 14 connections: 3 failed (two the client's certificate check turned
	// down, one with no TCP connection), 1 alert after the handshake; the
	// close_notify is a plain close.
	d := board(DashboardFilter{})
	if d.Kind != "nlb" || d.Labels.Group != "Load balancer" || fmt.Sprint(d.Groups) != "[net/front/aaa net/back/bbb]" {
		t.Errorf("nlb board: kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	if got := totals(d, "connections", "failed", "alerts", "clients", "failed_clients", "names", "old_tls", "bytes_in", "bytes_out"); got != "14|3|1|6|2|3|2|7700|13700" {
		t.Errorf("nlb totals %s", got)
	}
	if got := totals(d, "p50_handshake_ms", "p95_handshake_ms"); got != "8|40" {
		t.Errorf("nlb handshake times %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"names", "host connections failed", "api.example.com 10 2, old.example.com 2 0, - 1 1, db.example.com 1 0"},
		{"targets", "dest port connections failed listener", "10.0.0.1 443 11 3 listener/1, 10.0.0.2 443 2 0 listener/1, 10.0.1.1 8443 1 0 listener/2"},
		{"listeners", "listener connections failed alerts names targets", "listener/1 13 3 1 2 2, listener/2 1 0 0 1 1"},
		{"alerts", "alert outcome host connections top_client", "unknown_ca failed api.example.com 2 192.0.2.7, none: no TCP connection failed - 1 192.0.2.8, unexpected_message alert api.example.com 1 198.51.100.1"},
		{"tls", "tls_version cipher connections note", "TLSv1.3 TLS_AES_128_GCM_SHA256 7 ok, TLSv1 ECDHE-RSA-AES128-SHA 2 old protocol, TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 2 ok"},
		{"tls_policy", "policy would_fail clients", "TLS 1.2 or newer 2 1, TLS 1.2+ with forward secrecy and GCM/ChaCha20 only 2 1, TLS 1.3 only 4 3"},
		{"clients", "client_ip failed alerts connections", "192.0.2.7 2 0 2, 192.0.2.8 1 0 1, 198.51.100.1 0 1 7, 203.0.113.9 0 0 2, 198.51.100.2 0 0 1, 198.51.100.3 0 0 1"},
		// The latest panel shows what went wrong.
		{"requests", "outcome client_ip alert", "failed 192.0.2.7 unknown_ca, failed 192.0.2.7 unknown_ca, failed 192.0.2.8 <nil>, alert 198.51.100.1 unexpected_message"},
	} {
		if got := rows(d, c.panel, strings.Fields(c.cols)...); got != c.want {
			t.Errorf("nlb %s: %s, want %s", c.panel, got, c.want)
		}
	}
	var series int64
	for i := range d.Panels["series"].Result.Rows {
		var n int64
		fmt.Sscan(col(t, d.Panels["series"].Result, i, "connections"), &n)
		series += n
	}
	if series != 14 {
		t.Errorf("series: %d connections", series)
	}

	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Action: "failed"}, "3|3"},
		{DashboardFilter{Action: "ALERT"}, "1|0"},
		{DashboardFilter{Action: "completed"}, "10|0"},
		{DashboardFilter{Host: "old.example.com"}, "2|0"},
		{DashboardFilter{Host: "-"}, "1|1"},
		{DashboardFilter{TLS: "TLSv1"}, "2|0"},
		{DashboardFilter{TLS: "TLSv1.3"}, "7|0"},
		{DashboardFilter{TLS: "none"}, "3|3"},
		{DashboardFilter{Listener: "listener/2"}, "1|0"},
		{DashboardFilter{Dest: "10.0.0.2"}, "2|0"},
		{DashboardFilter{Port: "8443"}, "1|0"},
		{DashboardFilter{Group: "net/back/bbb"}, "1|0"},
		{DashboardFilter{ClientIP: "192.0.2.7"}, "2|2"},
		{DashboardFilter{Host: "x' OR 1=1 --"}, "0|0"},
		{DashboardFilter{Listener: "x' OR '1'='1"}, "0|0"},
	} {
		if got := totals(board(c.f), "connections", "failed"); got != c.want {
			t.Errorf("nlb %+v: %s, want %s", c.f, got, c.want)
		}
	}
	// With an outcome picked, the latest panel shows it.
	if got := rows(board(DashboardFilter{Action: "completed", Host: "db.example.com"}), "requests", "outcome", "host"); got != "completed db.example.com" {
		t.Errorf("latest completed: %s", got)
	}

	for _, c := range []struct {
		table string
		f     DashboardFilter
		want  string
	}{
		{"nlb_logs", DashboardFilter{Rcode: "NXDOMAIN"}, "not for nlb_logs"},
		{"nlb_logs", DashboardFilter{Target: "10.0.0.1:443"}, "for HTTP logs"},
		{"nlb_logs", DashboardFilter{Status: "5xx"}, "for HTTP logs"},
		{"nlb_logs", DashboardFilter{TLS: "TLSv9"}, "TLS filter"},
		{"nlb_logs", DashboardFilter{Path: "/"}, "no path"},
		{"elb_logs", DashboardFilter{Listener: "listener/1"}, "for the boards of"},
		{"nlb_logs", DashboardFilter{Listener: "a\x00b"}, "control character"},
	} {
		_, err := e.Dashboard(ctx, DashboardRequest{Table: c.table, Last: -1, Filter: c.f})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %v, want %q", c.table, c.f, err, c.want)
		}
	}

	// With no table named, the dashboard opens on the HTTP logs, and lists
	// the NLB's board.
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != "http" || d.Table != "elb_logs" || !strings.Contains(fmt.Sprint(d.Tables), "nlb_logs") {
		t.Errorf("default: kind %s, table %s, tables %v", d.Kind, d.Table, d.Tables)
	}

	// The cost estimate keeps to the load balancer picked, whatever else
	// the board is filtered by.
	c, err := e.Cost(ctx, DashboardRequest{Table: "nlb_logs", Last: -1, Filter: DashboardFilter{Group: "net/back/bbb", Action: "failed"}})
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Kind != "nlb" || len(c.Items) != 1 || c.Items[0].Name != "net/back/bbb" || fmt.Sprint(c.Ignored) != "[action]" {
		t.Errorf("cost: %+v", c)
	}
}

func TestExplainNLBBoard(t *testing.T) {
	e := nlbBoardFixture(t)
	// The failures came at 10:30 and 10:31: all of the stretch failed.
	x, err := e.Explain(context.Background(), ExplainRequest{DashboardRequest: DashboardRequest{Table: "nlb_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:29:00Z", SelTo: "2026-12-01T10:32:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "nlb" || x.Unit != "connections" || x.Selected.Requests != 3 || x.Selected.Bad == nil || *x.Selected.Bad != 100 || x.Result == nil {
		t.Fatalf("explain: %+v", x)
	}
	// Too few to name a client or a version (it takes 5): the query ran,
	// and found nothing to say.
	if len(x.Result.Rows) != 0 || !strings.Contains(x.SQL, "d_listener") {
		t.Errorf("explain rows %v", x.Result.Rows)
	}
}
