package engine

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dnsLine is a Resolver query log line.
func dnsLine(at time.Time, name, kind, rcode, src, extra string) string {
	return fmt.Sprintf(`{"version":"1.100000","account_id":"1","region":"us-east-1","vpc_id":"vpc-1","query_timestamp":"%s","query_name":"%s.","query_type":"%s","query_class":"IN","rcode":"%s","answers":[],"srcaddr":"%s","srcport":"5353","transport":"UDP","srcids":{"instance":"i-1"}%s}`,
		at.UTC().Format("2006-01-02T15:04:05.000Z"), name, kind, rcode, src, extra)
}

func netBoardsFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := rand.New(rand.NewSource(1))
	var dns []string
	for i := range 40 {
		dns = append(dns, dnsLine(t0.Add(time.Duration(i)*time.Second), "www.Example.com", "A", "NOERROR", "10.0.1.5", ""))
	}
	dns = append(dns,
		dnsLine(t0, "old.example.com", "A", "NXDOMAIN", "10.0.1.5", ""),
		dnsLine(t0, "old.example.com", "AAAA", "NXDOMAIN", "10.0.1.5", ""),
		dnsLine(t0, "flaky.example.org", "A", "SERVFAIL", "10.0.1.7", ""),
		dnsLine(t0, "c2.exfil.example.net", "A", "NOERROR", "10.0.3.99",
			`,"firewall_rule_group_id":"rslvr-frg-1","firewall_rule_action":"BLOCK","firewall_domain_list_id":"rslvr-fdl-1"`),
		// Reverse lookups have many long names too, and are no tunnel.
		dnsLine(t0, "5.1.0.10.in-addr.arpa", "PTR", "NOERROR", "10.0.1.5", ""),
	)
	// 30 long random names under one zone, from one instance, at 10:30.
	for i := range 30 {
		dns = append(dns, dnsLine(t0.Add(30*time.Minute+time.Duration(i)*time.Second),
			fmt.Sprintf("%016x%016x.exfil.example.net", r.Uint64(), r.Uint64()), "TXT", "NXDOMAIN", "10.0.3.99", ""))
	}
	// And 12 short ones under a CDN's: not random enough to flag.
	for i := range 12 {
		dns = append(dns, dnsLine(t0, fmt.Sprintf("img-%02d.static.cdn.example", i), "A", "NOERROR", "10.0.1.7", ""))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcdnsquerylogs/vpc-1/2026/12/01/1_vpcdnsquerylogs_vpc-1_20261201T1000Z_a.log.gz"), dns...)

	fw := func(at time.Time, body string) string {
		return fmt.Sprintf(`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":"%d","event":{"timestamp":"%s",%s}}`,
			at.Unix(), at.UTC().Format("2006-01-02T15:04:05.000000+0000"), body)
	}
	alert := func(at time.Time, src, action string, sid int, sig, sni string) string {
		return fw(at, fmt.Sprintf(`"flow_id":1,"event_type":"alert","src_ip":"%s","src_port":5555,"dest_ip":"198.51.100.9","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"action":"%s","signature_id":%d,"rev":1,"signature":"%s","category":"","severity":1},"tls":{"sni":"%s"}`,
			src, action, sid, sig, sni))
	}
	flow := func(at time.Time, src string, port, bytes int) string {
		return fw(at, fmt.Sprintf(`"flow_id":2,"event_type":"netflow","src_ip":"%s","src_port":40000,"dest_ip":"192.0.2.80","dest_port":%d,"proto":"TCP","app_proto":"failed","netflow":{"pkts":12,"bytes":%d,"start":"x","end":"y","age":60,"min_ttl":64,"max_ttl":64}`,
			src, port, bytes))
	}
	var nf []string
	for i := range 3 {
		nf = append(nf, alert(t0.Add(time.Duration(i)*time.Minute), "10.0.3.99", "blocked", 100, "block known command and control", "c2.exfil.example.net"))
	}
	nf = append(nf,
		alert(t0, "10.0.2.16", "allowed", 1, "allow updates", "updates.example.org"),
		flow(t0, "10.0.2.16", 5432, 3400),
		flow(t0.Add(time.Minute), "10.0.2.20", 443, 1000000),
	)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/network-firewall/alert/2026/12/01/10/1_network-firewall_alert_202612011000_a.log.gz"), nf...)
	writeGz(t, filepath.Join(dir, "rt/2026/12/01/10/cf-realtime-1-2026-12-01-10-00-00-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d.gz"), cfRealtimeLines...)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNetBoards(t *testing.T) {
	e := netBoardsFixture(t)
	ctx := context.Background()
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

	// Resolver: 87 queries, 32 NXDOMAIN (old.example.com twice and the 30
	// random names), 1 SERVFAIL, 1 blocked by DNS Firewall.
	d := board("resolver_query_logs", DashboardFilter{})
	if d.Kind != "resolver" || d.Labels.Group != "VPC" || fmt.Sprint(d.Groups) != "[vpc-1]" {
		t.Errorf("resolver board: kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	if got := totals(d, "queries", "nxdomain", "servfail", "blocked", "clients", "nxdomain_clients"); got != "87|32|1|1|3|2" {
		t.Errorf("resolver totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"domains", "domain queries clients usual_type", "www.example.com 40 1 A"},
		{"failing", "domain failed nxdomain servfail names top_name client_ip",
			"example.net 30 30 0 30 " + "@" + " 10.0.3.99, example.com 2 2 0 1 old.example.com 10.0.1.5, example.org 1 0 1 1 flaky.example.org 10.0.1.7"},
		// The zone a tunnel's names are under; a CDN's short names aren't
		// random enough to be one.
		{"tunneling", "domain names avg_length looks_like", "example.net 31 36 data in DNS?, cdn.example 12 12 "},
		{"firewall", "domain action queries client_ip rule_group", "c2.exfil.example.net BLOCK 1 10.0.3.99 rslvr-frg-1"},
		{"rcodes", "rcode queries", "NOERROR 54, NXDOMAIN 32, SERVFAIL 1"},
		{"types", "type queries failed", "A 55 2, TXT 30 30, AAAA 1 1, PTR 1 0"},
		{"clients", "client_ip nxdomain blocked", "10.0.3.99 30 1, 10.0.1.5 2 0, 10.0.1.7 0 0"},
	} {
		got := rows(d, c.panel, strings.Fields(c.cols)...)
		switch c.panel {
		case "domains":
			got, _, _ = strings.Cut(got, ",")
		case "failing":
			// Which of the random names is the mode is up to chance.
			if f := strings.Fields(got); len(f) > 5 && strings.HasSuffix(f[5], ".example.net") {
				f[5] = "@"
				got = strings.Join(f, " ")
			}
		}
		if got != c.want {
			t.Errorf("resolver %s: %s, want %s", c.panel, got, c.want)
		}
	}
	if b := col(t, d.Panels["tunneling"].Result, 0, "bits"); b < "3.5" {
		t.Errorf("tunnel bits %s", b)
	}
	// The latest panel shows the failed lookups and DNS Firewall's.
	if n := len(d.Panels["requests"].Result.Rows); n != 34 {
		t.Errorf("latest: %d rows", n)
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Domain: "Example.NET."}, "31|30|0|1"}, // the zone and the names under it
		{DashboardFilter{Domain: "example.com"}, "42|2|0|0"},
		{DashboardFilter{Domain: "ample.com"}, "0|0|0|0"},
		{DashboardFilter{Rcode: "servfail"}, "1|0|1|0"},
		{DashboardFilter{QType: "txt"}, "30|30|0|0"},
		{DashboardFilter{Action: "block"}, "1|0|0|1"},
		{DashboardFilter{ClientIP: "10.0.3.99", Group: "vpc-1"}, "31|30|0|1"},
		{DashboardFilter{Domain: "x' OR 1=1 --"}, "0|0|0|0"},
	} {
		if got := totals(board("resolver_query_logs", c.f), "queries", "nxdomain", "servfail", "blocked"); got != c.want {
			t.Errorf("resolver %+v: %s, want %s", c.f, got, c.want)
		}
	}
	// With a response code picked, the latest panel shows it.
	if got := rows(board("resolver_query_logs", DashboardFilter{Rcode: "NOERROR", Domain: "www.example.com"}), "requests", "rcode"); !strings.HasPrefix(got, "NOERROR, NOERROR") {
		t.Errorf("latest NOERROR: %s", got)
	}

	// Network Firewall: 4 alerts (3 blocked), 2 flows.
	d = board("network_firewall_logs", DashboardFilter{})
	if d.Kind != "netfw" || d.Labels.Group != "Firewall" || fmt.Sprint(d.Groups) != "[edge-fw]" {
		t.Errorf("netfw board: kind %s, labels %+v, groups %v", d.Kind, d.Labels, d.Groups)
	}
	if got := totals(d, "events", "alerts", "blocked", "flows", "bytes", "alert_sources", "signatures"); got != "6|4|3|2|1003400|2|2" {
		t.Errorf("netfw totals %s", got)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"signatures", "signature sid action alerts sources top_dest", "block known command and control 100 blocked 3 1 c2.exfil.example.net, allow updates 1 allowed 1 1 updates.example.org"},
		{"sources", "client_ip alerts blocked flows", "10.0.3.99 3 3 0, 10.0.2.16 1 0 1, 10.0.2.20 0 0 1"},
		{"dests", "dest name alerts flows mb", "198.51.100.9 c2.exfil.example.net 4 0 <nil>, 192.0.2.80 <nil> 0 2 1"},
		{"names", "host alerts blocked", "c2.exfil.example.net 3 3, updates.example.org 1 0"},
		{"ports", "port protocol events alerts", "443 TCP 5 4, 5432 TCP 1 0"},
		// The newest first, and the two of the same second by address.
		{"requests", "action client_ip port name", "blocked 10.0.3.99 443 c2.exfil.example.net, blocked 10.0.3.99 443 c2.exfil.example.net, allowed 10.0.2.16 443 updates.example.org, blocked 10.0.3.99 443 c2.exfil.example.net"},
	} {
		if got := rows(d, c.panel, strings.Fields(c.cols)...); got != c.want {
			t.Errorf("netfw %s: %s, want %s", c.panel, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Rule: "100"}, "3|3"},
		{DashboardFilter{Rule: "allow updates"}, "1|1"},
		{DashboardFilter{Action: "BLOCKED"}, "3|3"},
		{DashboardFilter{Port: "5432"}, "1|0"},
		{DashboardFilter{Host: "updates.example.org", Protocol: "tcp"}, "1|1"},
		{DashboardFilter{Dest: "192.0.2.80"}, "2|0"},
		{DashboardFilter{ClientIP: "10.0.3.99", Group: "edge-fw"}, "3|3"},
		{DashboardFilter{Rule: "x' OR 1=1 --"}, "0|0"},
	} {
		if got := totals(board("network_firewall_logs", c.f), "events", "alerts"); got != c.want {
			t.Errorf("netfw %+v: %s, want %s", c.f, got, c.want)
		}
	}

	// Each kind's filters belong to it.
	for _, c := range []struct {
		table string
		f     DashboardFilter
		want  string
	}{
		{"resolver_query_logs", DashboardFilter{Port: "53"}, "not for resolver_query_logs"},
		{"resolver_query_logs", DashboardFilter{Path: "/"}, "no path"},
		{"network_firewall_logs", DashboardFilter{Domain: "example.com"}, "not for network_firewall_logs"},
		{"network_firewall_logs", DashboardFilter{Interface: "eni-1"}, "not for network_firewall_logs"},
		{"network_firewall_logs", DashboardFilter{Rcode: "NXDOMAIN"}, "not for network_firewall_logs"},
		{"cloudfront_realtime_logs", DashboardFilter{QType: "A"}, "for the boards of"},
		{"resolver_query_logs", DashboardFilter{Domain: "a\x00b"}, "control character"},
	} {
		_, err := e.Dashboard(ctx, DashboardRequest{Table: c.table, Last: -1, Filter: c.f})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %v, want %q", c.table, c.f, err, c.want)
		}
	}
	// CloudFront's real-time logs have the HTTP dashboard.
	if d := board("cloudfront_realtime_logs", DashboardFilter{}); d.Kind != "http" || d.Panels["paths"] == nil {
		t.Errorf("real-time: kind %s", d.Kind)
	}
}

func TestExplainNetBoards(t *testing.T) {
	e := netBoardsFixture(t)
	ctx := context.Background()
	// The random names came at 10:30: that stretch's failures are the zone
	// and the instance they came from.
	x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Table: "resolver_query_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z"},
		SelFrom: "2026-12-01T10:29:00Z", SelTo: "2026-12-01T10:32:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "resolver" || x.BadName != "failed" || x.Unit != "queries" || x.Selected.Requests != 30 || x.Result == nil {
		t.Fatalf("explain: %+v", x)
	}
	found := map[string]bool{}
	for i := range x.Result.Rows {
		found[col(t, x.Result, i, "filter_key")+"="+col(t, x.Result, i, "value")] = true
	}
	if !found["domain=example.net"] || !found["client_ip=10.0.3.99"] {
		t.Errorf("explain rows: %v", found)
	}

	x, err = e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Table: "network_firewall_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T10:05:00Z"},
		SelFrom: "2026-12-01T10:00:00Z", SelTo: "2026-12-01T10:01:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if x.Kind != "netfw" || x.BadName != "blocked" || x.Unit != "events" || x.Selected.Requests != 3 {
		t.Errorf("netfw explain: %+v", x)
	}
}
