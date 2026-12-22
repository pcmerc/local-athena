package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type connRow struct {
	at               time.Time
	client           string
	port             int
	proto, cipher    string
	handshake        string
	subject, expires string
	status           string
}

func (c connRow) line() string {
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	subject, validity, serial := "-", "-", "-"
	if c.subject != "" {
		subject, validity, serial = `"`+c.subject+`"`, "NotBefore=2025-12-01T00:00:00Z;NotAfter="+c.expires, "0A1B"
	}
	status := or(c.status, "Success")
	if c.proto == "" && c.status == "" {
		status = "-"
	}
	return fmt.Sprintf("%s %s 40000 %d %s %s %s %s %s %s %s TID_%d", c.at.Format("2006-01-02T15:04:05.000000Z"), c.client, c.port,
		or(c.proto, "-"), or(c.cipher, "-"), or(c.handshake, "-"), subject, validity, serial, status, c.at.UnixNano())
}

func connLogName(dir, lb string, day time.Time) string {
	return filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1", day.Format("2006/01/02"),
		"conn_log_1_elasticloadbalancing_us-east-1_app."+lb+"_"+day.Format("20060102T1504Z")+"_10.0.0.1_d.log.gz")
}

const (
	gcm12  = "ECDHE-RSA-AES128-GCM-SHA256"
	aes13  = "TLS_AES_128_GCM_SHA256"
	oldCBC = "ECDHE-RSA-AES128-SHA"
)

func connBoardFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	const partner, retired, renewed = "CN=partner.example", "CN=retired.example", "CN=renewed.example"
	var a, b []string
	add := func(l *[]string, c connRow) { *l = append(*l, c.line()) }
	for i := range 6 {
		add(&a, connRow{at: at(i), client: "198.51.100.1", port: 443, proto: "TLSv1.3", cipher: aes13, handshake: fmt.Sprintf("0.00%d", 4+i%3)})
	}
	// On port 80, no TLS; an old client; one on TLS 1.2.
	add(&a, connRow{at: at(6), client: "198.51.100.2", port: 80})
	add(&a, connRow{at: at(7), client: "198.51.100.2", port: 80})
	add(&a, connRow{at: at(8), client: "203.0.113.9", port: 443, proto: "TLSv1", cipher: oldCBC, handshake: "0.040"})
	add(&a, connRow{at: at(9), client: "198.51.100.3", port: 443, proto: "TLSv1.2", cipher: gcm12, handshake: "0.009"})
	// Mutual TLS: a certificate that ran out at 10:30, one that has 20
	// days, and one renewed between two connections.
	add(&b, connRow{at: at(10), client: "192.0.2.80", port: 8443, proto: "TLSv1.3", cipher: aes13, handshake: "0.012", subject: partner, expires: "2026-12-01T10:30:00Z"})
	for i := range 3 {
		add(&b, connRow{at: at(31 + i), client: "192.0.2.80", port: 8443, proto: "TLSv1.3", cipher: aes13, subject: partner, expires: "2026-12-01T10:30:00Z", status: "Failed:ClientCertExpired"})
	}
	add(&b, connRow{at: at(12), client: "192.0.2.81", port: 8443, proto: "TLSv1.3", cipher: aes13, handshake: "0.010", subject: retired, expires: "2026-12-21T12:00:00Z"})
	add(&b, connRow{at: at(13), client: "192.0.2.82", port: 8443, proto: "TLSv1.3", cipher: aes13, handshake: "0.010", subject: renewed, expires: "2026-12-05T00:00:00Z"})
	add(&b, connRow{at: at(14), client: "192.0.2.82", port: 8443, proto: "TLSv1.3", cipher: aes13, handshake: "0.010", subject: renewed, expires: "2027-12-05T00:00:00Z"})
	// A scanner with a certificate of its own, long gone.
	for i := range 2 {
		add(&b, connRow{at: at(40 + i), client: "203.0.113.66", port: 8443, proto: "TLSv1.2", cipher: gcm12, subject: "CN=localhost", expires: "2020-01-01T00:00:00Z", status: "Failed:ClientCertUntrusted"})
	}
	writeGz(t, connLogName(dir, "front.aaa1", t0), a...)
	writeGz(t, connLogName(dir, "partners.bbb2", t0), b...)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestConnBoard(t *testing.T) {
	e := connBoardFixture(t)
	ctx := context.Background()
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_connection_logs", Last: -1, Filter: f})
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

	d := board(DashboardFilter{})
	if d.Kind != "alb-conn" || d.Labels.Group != "Load balancer" || fmt.Sprint(d.Groups) != "[app/front/aaa1 app/partners/bbb2]" {
		t.Errorf("kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	// Of the three certificates that got in, one has run out and one is
	// about to; the renewed one and the scanner's are no trouble.
	if got := totals(d, "connections", "failed", "plain", "clients", "failed_clients", "old_tls", "old_tls_clients", "certs", "expired_certs", "expiring_certs"); got != "19|5|2|8|2|1|1|3|1|1" {
		t.Errorf("totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"failures", "error connections clients top_client top_certificate port", "ClientCertExpired 3 1 192.0.2.80 CN=partner.example 8443, ClientCertUntrusted 2 1 203.0.113.66 CN=localhost 8443"},
		{"certs", "certificate note connections failed error", "CN=partner.example expired 4 3 ClientCertExpired, CN=retired.example expires in 20 days 1 0 <nil>, " +
			"CN=renewed.example ok 2 0 <nil>, CN=localhost expired 2 2 ClientCertUntrusted"},
		{"listeners", "port connections failed plain old_tls certificates", "8443 9 5 0 0 4, 443 8 0 0 1 0, 80 2 0 2 0 0"},
		{"tls", "tls_version cipher connections note", "TLSv1.3 " + aes13 + " 10 ok, none - 2 not encrypted (plain HTTP), TLSv1 " + oldCBC + " 1 old protocol, TLSv1.2 " + gcm12 + " 1 ok"},
		{"tls_policy", "policy would_fail clients", "TLS 1.2 or newer 1 1, TLS 1.2+ with forward secrecy and GCM/ChaCha20 only 1 1, TLS 1.3 only 2 2"},
		{"requests", "outcome client_ip error", "failed 203.0.113.66 ClientCertUntrusted, failed 203.0.113.66 ClientCertUntrusted, " +
			"failed 192.0.2.80 ClientCertExpired, failed 192.0.2.80 ClientCertExpired, failed 192.0.2.80 ClientCertExpired"},
	} {
		if got := rows(d, c.panel, strings.Fields(c.cols)...); got != c.want {
			t.Errorf("%s: %s, want %s", c.panel, got, c.want)
		}
	}
	if got := rows(d, "clients", "client_ip", "failed", "old_tls", "connections"); !strings.HasPrefix(got, "192.0.2.80 3 0 4, 203.0.113.66 2 0 2, 203.0.113.9 0 1 1, 198.51.100.1 0 0 6") {
		t.Errorf("clients: %s", got)
	}
	var series int64
	for i := range d.Panels["series"].Result.Rows {
		for _, c := range []string{"completed", "plain", "failed"} {
			var n int64
			fmt.Sscan(col(t, d.Panels["series"].Result, i, c), &n)
			series += n
		}
	}
	if series != 19 {
		t.Errorf("the series add up to %d", series)
	}

	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Action: "failed"}, "5"},
		{DashboardFilter{Action: "plain"}, "2"},
		{DashboardFilter{Error: "ClientCertExpired"}, "3"},
		{DashboardFilter{Port: "8443"}, "9"},
		{DashboardFilter{Actor: "CN=partner.example"}, "4"},
		{DashboardFilter{Actor: "CN=x' OR 1=1 --"}, "0"},
		{DashboardFilter{TLS: "TLSv1"}, "1"},
		{DashboardFilter{TLS: "none"}, "2"},
		{DashboardFilter{ClientIP: "192.0.2.80"}, "4"},
		{DashboardFilter{Group: "app/front/aaa1"}, "10"},
	} {
		if got := totals(board(c.f), "connections"); got != c.want {
			t.Errorf("%+v: %s connections, want %s", c.f, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Path: "/x"}, "no path to filter by"},
		{DashboardFilter{Status: "5xx"}, "status filter is for HTTP logs"},
		{DashboardFilter{Host: "x"}, "host filter is not for alb_connection_logs"},
		{DashboardFilter{Port: "x"}, "give a port number"},
	} {
		if _, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_connection_logs", Last: -1, Filter: c.f}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.f, err, c.want)
		}
	}
}

// connAnomalyLogs writes earlier days of 10:00-11:00 and a last one, a
// connection every 5 seconds, 1 in 30 failed (10:00 to 10:47 on the last
// day, whose 10:30 to 10:45 are odd's).
func connAnomalyLogs(t *testing.T, earlier int, odd func(connRow, int) []connRow) *Engine {
	t.Helper()
	dir := t.TempDir()
	last := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for d := earlier; d >= 0; d-- {
		day := last.AddDate(0, 0, -d)
		var lines []string
		for i := range 720 {
			at := day.Add(time.Duration(i) * 5 * time.Second)
			c := connRow{at: at, client: "198.51.100.1", port: 443, proto: "TLSv1.3", cipher: aes13, handshake: "0.010"}
			if i%30 == 7 {
				c = failed(c, "ClientCertUntrusted")
			}
			rows := []connRow{c}
			if d == 0 {
				if at.After(day.Add(47 * time.Minute)) {
					break
				}
				if !at.Before(day.Add(30*time.Minute)) && at.Before(day.Add(45*time.Minute)) {
					rows = odd(c, i)
				}
			}
			for _, c := range rows {
				lines = append(lines, c.line())
			}
		}
		writeGz(t, connLogName(dir, "front.aaa1", day), lines...)
	}
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func failed(c connRow, why string) connRow {
	c.status, c.handshake = "Failed:"+why, ""
	return c
}

func TestBoardAnomaly(t *testing.T) {
	ctx := context.Background()
	same := func(c connRow, _ int) []connRow { return []connRow{c} }
	const same7 = " (the newest 15 min of logs, to 10:45 UTC, against the same time on the previous 7 days"
	rules := []string{"alb-conn anomaly", "alb-conn anomaly:failed", "alb-conn anomaly:oldtls", "alb-conn anomaly:p95", "alb-conn anomaly:connections", "alb-conn anomaly:failed/5m"}
	for _, c := range []struct {
		name    string
		earlier int
		odd     func(connRow, int) []connRow
		fire    string // the rules that fire, less their kind
		msg     string // the first one's message
	}{
		{"calm", 7, same, "", ""},
		// A handful more fail.
		{"failures", 7, func(c connRow, i int) []connRow {
			if i%10 == 0 {
				return []connRow{failed(c, "ClientCertExpired")}
			}
			return []connRow{c}
		}, "anomaly anomaly:failed anomaly:failed/5m",
			"Alert alb-conn anomaly: 24 failed TLS handshakes (normal up to 6), outside the normal range for 15 min" + same7 + ", most often `ClientCertExpired`) in alb_connection_logs"},
		// Three times the traffic, and the failures with it.
		{"busy", 7, func(c connRow, _ int) []connRow { return []connRow{c, c, c} }, "anomaly:connections",
			"Alert alb-conn anomaly:connections: 540 connections (normal 180-180), outside the normal range for 15 min" + same7 + ") in alb_connection_logs"},
		{"quiet", 7, func(c connRow, i int) []connRow {
			if i%6 == 0 {
				return []connRow{c}
			}
			return nil
		}, "anomaly:connections",
			"Alert alb-conn anomaly:connections: 30 connections (normal 180-180), outside the normal range for 15 min" + same7 + ") in alb_connection_logs"},
		{"slow", 7, func(c connRow, _ int) []connRow {
			if c.handshake != "" {
				c.handshake = "0.200"
			}
			return []connRow{c}
		}, "anomaly anomaly:p95",
			"Alert alb-conn anomaly: p95 up to 200 ms (normal up to 10 ms), outside the normal range for 15 min" + same7 + ") in alb_connection_logs"},
		{"old TLS", 7, func(c connRow, i int) []connRow {
			if i%20 == 0 {
				c.proto, c.client = "TLSv1", "203.0.113.9"
			}
			return []connRow{c}
		}, "anomaly anomaly:oldtls",
			"Alert alb-conn anomaly: 9 old TLS connections (normal up to 0), outside the normal range for 15 min" + same7 + ", most from `203.0.113.9`) in alb_connection_logs"},
		{"2 days", 2, func(c connRow, _ int) []connRow { return []connRow{failed(c, "ClientCertExpired")} }, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := connAnomalyLogs(t, c.earlier, c.odd)
			for _, s := range rules {
				e.opts.Alerts = append(e.opts.Alerts, mustRule(t, s))
			}
			changes := e.checkAlerts(ctx, time.Date(2026, 12, 8, 10, 48, 0, 0, time.UTC))
			live := map[string]Alert{}
			var fire []string
			for _, a := range e.Alerts() {
				live[a.Rule] = a
				if a.Error != "" {
					t.Errorf("%s: %s", a.Rule, a.Error)
				}
				if a.Firing {
					fire = append(fire, strings.TrimPrefix(a.Rule, "alb-conn "))
				}
				if c.earlier < 3 && !strings.Contains(a.Detail, "no normal range") {
					t.Errorf("%s with two earlier days: %+v", a.Rule, a)
				}
			}
			if got := strings.Join(fire, " "); got != c.fire {
				t.Errorf("fired %q, want %q: %+v", got, c.fire, live)
			}
			if c.msg != "" && (len(changes) == 0 || changes[0].Message != c.msg) {
				t.Errorf("message %+v\nwant %s", changes, c.msg)
			}
			if c.name == "calm" {
				if a := live["alb-conn anomaly:failed"]; a.Value != "6 failed TLS handshakes, within the normal range" {
					t.Errorf("calm: %+v", a)
				}
			}
			// Replayed, the last check is the live one.
			res, err := e.Backtest(ctx, e.opts.Alerts, BacktestOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res {
				firing := false
				for _, ep := range r.Episodes {
					firing = firing || ep.End == ""
				}
				if r.Error != "" || r.Checks == 0 || firing != live[r.Rule].Firing {
					t.Errorf("replayed %s: %+v, live %+v", r.Rule, r, live[r.Rule])
				}
			}
		})
	}
}

func TestParseBoardAnomaly(t *testing.T) {
	for in, want := range map[string]string{
		"CloudTrail  Anomaly : Denied / 30M": "cloudtrail anomaly:denied/30m|denied|30m0s",
		"waf anomaly/15m":                    "waf anomaly||15m0s",
		"cloudwatch anomaly:p95/1h":          "cloudwatch anomaly:p95/1h|p95|1h0m0s",
		"vpc anomaly:flows":                  "vpc anomaly:flows|flows|15m0s",
	} {
		r, err := ParseAlertRule(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := r.Text + "|" + r.anomaly + "|" + r.Window.String(); got != want || r.Metric != "anomaly" || r.threshold() != "the normal range" {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"cloudtrail anomaly:5xx": "cloudtrail anomaly takes denied, failed, changes, root, signins, calls",
		"cloudtrail anomaly:p95": "cloudtrail anomaly takes",
		"waf anomaly>5":          "write it as waf anomaly or waf anomaly:blocked, with /30m",
		"waf anomaly/7m":         "5-minute steps",
		"waf anomaly/25h":        "5-minute steps",
		"anomaly:denied":         "write the kind of log first, cloudtrail anomaly:denied",
	} {
		if r, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", in, r, err, want)
		}
	}
}
