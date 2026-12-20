package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Route 53 Resolver query logs, AWS Network Firewall logs and CloudFront
// real-time logs, as AWS lays them out in S3 (and Firehose, for real-time).
var (
	resolverLines = []string{
		`{"version":"1.100000","account_id":"111122223333","region":"us-east-1","vpc_id":"vpc-0d4a5cbd1EXAMPLE","query_timestamp":"2026-12-01T10:00:00.123Z","query_name":"www.Example.com.","query_type":"A","query_class":"IN","rcode":"NOERROR","answers":[{"Rdata":"203.0.113.16","Type":"A","Class":"IN"},{"Rdata":"203.0.113.17","Type":"A","Class":"IN"}],"srcaddr":"10.0.1.5","srcport":"53424","transport":"UDP","srcids":{"instance":"i-0123456789abcdef0"}}`,
		`{"version":"1.100000","account_id":"111122223333","region":"us-east-1","vpc_id":"vpc-0d4a5cbd1EXAMPLE","query_timestamp":"2026-12-01T10:00:01Z","query_name":"x7f3k.bad.example.","query_type":"TXT","query_class":"IN","rcode":"NXDOMAIN","answers":[],"srcaddr":"10.0.1.6","srcport":"40000","transport":"UDP","srcids":{"instance":"i-0fedcba9876543210","resolver_endpoint":"rslvr-in-1"},"firewall_rule_group_id":"rslvr-frg-1","firewall_rule_action":"BLOCK","firewall_domain_list_id":"rslvr-fdl-1"}`,
		`{"version":"1.100000","query_name":"no.time.example."}`,
		`not json`,
	}
	netFirewallLines = []string{
		`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":"1796119200","event":{"timestamp":"2026-12-01T10:00:00.006481+0000","flow_id":1582438383425873,"event_type":"alert","src_ip":"203.0.113.4","src_port":55555,"dest_ip":"10.0.2.16","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"action":"blocked","signature_id":5,"rev":0,"signature":"block bad.example","category":"","severity":1},"tls":{"sni":"bad.example"}}}`,
		`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":1796119230,"event":{"timestamp":"2026-12-01T10:00:30.000000+0000","flow_id":1582438383425874,"event_type":"netflow","src_ip":"10.0.2.16","src_port":40000,"dest_ip":"198.51.100.9","dest_port":5432,"proto":"TCP","app_proto":"failed","netflow":{"pkts":12,"bytes":3400,"start":"2026-12-01T09:59:00.000000+0000","end":"2026-12-01T10:00:00.000000+0000","age":60,"min_ttl":64,"max_ttl":64},"tcp":{"tcp_flags":"1b","syn":true,"ack":true}}}`,
		`{"firewall_name":"edge-fw","availability_zone":"us-east-1a","event_timestamp":1796119260,"event":{"src_ip":"10.0.2.20","src_port":"51000","revocation_check":{"leaf_cert_fpr":"abc","action":"PASS","status":"GOOD"},"dest_ip":"192.0.2.80","dest_port":"443","timestamp":"2026-12-01T10:01:00.441824Z","sni":"api.example.com"}}`,
		`{"firewall_name":"edge-fw","event":"not an object"}`,
	}
	// Every field, in AWS's order: a hit, and an origin error.
	cfRealtimeLines = []string{
		strings.Join([]string{"1796119200.123", "192.0.2.100", "0.002", "200", "392", "GET", "https", "www.example.com",
			"/index.html?a=1", "23", "LAX1-C1", "SOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==", "d111111abcdef8.cloudfront.net",
			"0.005", "HTTP/2.0", "IPv4", "Mozilla/5.0%20(X11;%20Linux)", "-", "-", "a=1", "Hit", "-", "TLSv1.3", "TLS_AES_128_GCM_SHA256",
			"Hit", "-", "-", "text/html", "78", "-", "-", "11040", "Hit", "US", "gzip", "*/*", "*", "-", "-", "5", "-", "-", "16509"}, "\t"),
		strings.Join([]string{"1796119201.500", "192.0.2.222", "1.190", "502", "512", "POST", "https", "www.example.com",
			"/api/orders", "900", "FRA56-P2", "abc==", "d111111abcdef8.cloudfront.net",
			"1.200", "HTTP/1.1", "IPv4", "curl/8.4.0", "-", "-", "-", "Error", "-", "TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256",
			"Error", "-", "-", "-", "-", "-", "-", "40000", "OriginCommError", "DE", "-", "*/*", "/api/*", "-", "-", "4", "1.150", "1.180", "3320"}, "\t"),
		"1796119202.000\ttoo\tfew",
	}
)

func TestNewFormats(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/111122223333/vpcdnsquerylogs/vpc-0d4a5cbd1EXAMPLE/2026/12/01/111122223333_vpcdnsquerylogs_vpc-0d4a5cbd1EXAMPLE_20261201T1000Z_1a2b3c4d.log.gz"), resolverLines...)
	writeGz(t, filepath.Join(dir, "AWSLogs/111122223333/network-firewall/alert/2026/12/01/10/111122223333_network-firewall_alert_202612011000_1a2b3c4d.log.gz"), netFirewallLines...)
	writeGz(t, filepath.Join(dir, "rt/2026/12/01/10/cf-realtime-1-2026-12-01-10-00-00-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d.gz"), cfRealtimeLines...)
	// Names that say nothing: found by what is inside.
	writePlain(t, filepath.Join(dir, "exports/dns.json"), resolverLines[0])
	writePlain(t, filepath.Join(dir, "exports/fw.log"), netFirewallLines[1])
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]string{}
	for _, ts := range st.Tables {
		counts[ts.Table] = fmt.Sprintf("%d/%d", ts.Rows, ts.UnparsedRows)
	}
	want := map[string]string{"resolver_query_logs": "3/2", "network_firewall_logs": "4/1", "cloudfront_realtime_logs": "2/1"}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
	}
	checks := []struct{ q, want string }{
		// Resolver: Athena's columns, answers and srcids as Athena types them, and the shortcuts.
		{`SELECT time, query_name, domain, query_type, rcode, answers[2].rdata, answers[1].type, srcaddr, srcport, transport, srcids.instance, instance, answer_count, firewall_rule_action, day
		  FROM resolver_query_logs WHERE rcode = 'NOERROR' AND source_file LIKE '%vpcdnsquerylogs%'`,
			"2026-12-01 10:00:00.123|www.Example.com.|www.example.com|A|NOERROR|203.0.113.17|A|10.0.1.5|53424|UDP|i-0123456789abcdef0|i-0123456789abcdef0|2|NULL|2026-12-01"},
		{`SELECT domain, rcode, answer_count, srcids.resolver_endpoint, firewall_rule_action, firewall_rule_group_id, firewall_domain_list_id FROM resolver_query_logs WHERE rcode = 'NXDOMAIN'`,
			"x7f3k.bad.example|NXDOMAIN|0|rslvr-in-1|BLOCK|rslvr-frg-1|rslvr-fdl-1"},
		// Network Firewall: alert, flow and TLS logs in one table.
		{`SELECT time, log_type, event_type, firewall_name, src_ip, dest_ip, dest_port, proto, app_proto, action, signature_id, signature, category, severity, sni, event.alert.signature, event_timestamp
		  FROM network_firewall_logs WHERE log_type = 'alert'`,
			"2026-12-01 10:00:00.006481|alert|alert|edge-fw|203.0.113.4|10.0.2.16|443|TCP|tls|blocked|5|block bad.example|NULL|1|bad.example|block bad.example|1796119200"},
		{`SELECT log_type, app_proto, packets, bytes, event.netflow."end", event.tcp.syn, event_timestamp FROM network_firewall_logs WHERE log_type = 'flow' LIMIT 1`,
			"flow|NULL|12|3400|2026-12-01T10:00:00.000000+0000|true|1796119230"},
		{`SELECT time, log_type, src_port, dest_port, sni, event.revocation_check.status, event_json->'revocation_check'->>'action' FROM network_firewall_logs WHERE log_type = 'tls'`,
			"2026-12-01 10:01:00.441824|tls|51000|443|api.example.com|GOOD|PASS"},
		// CloudFront real-time: the columns the standard logs' table has.
		{`SELECT time, request_ip, status, method, host, host_header, uri, query_string, location, time_taken, time_to_first_byte, user_agent, result_type, ssl_protocol, c_country, headers_count, asn, origin_fbl, day
		  FROM cloudfront_realtime_logs WHERE status = 200`,
			"2026-12-01 10:00:00.123|192.0.2.100|200|GET|d111111abcdef8.cloudfront.net|www.example.com|/index.html|a=1|LAX1-C1|0.005|0.002|Mozilla/5.0 (X11; Linux)|Hit|TLSv1.3|US|5|16509|NULL|2026-12-01"},
		{`SELECT uri, query_string, x_edge_detailed_result_type, cache_behavior_path_pattern, origin_fbl, origin_lbl, cmcd_session_id FROM cloudfront_realtime_logs WHERE status = 502`,
			"/api/orders|NULL|OriginCommError|/api/*|1.15|1.18|NULL"},
	}
	for _, c := range checks {
		if got := rowString(t, e, c.q); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", strings.Join(strings.Fields(c.q), " "), got, c.want)
		}
	}
	for _, s := range e.Samples() {
		if _, err := e.Query(context.Background(), s.SQL, 5, ""); err != nil {
			t.Errorf("sample %q: %v", s.Name, err)
		}
	}
	// Real-time logs get the HTTP dashboard.
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "cloudfront_realtime_logs", From: "2026-12-01T09:00:00Z", To: "2026-12-01T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "2" {
		t.Errorf("dashboard: %s requests", got)
	}
}

func TestCloudFrontRealtimeFields(t *testing.T) {
	t.Cleanup(func() { _ = logformat.ConfigureCloudFrontRealtime("") })
	for _, bad := range []string{"c-ip,timestamp", "c-ip,sc-status", "timestamp,c-ip,c-ip", "timestamp;rm", "timestamp,c_ip"} {
		if err := logformat.ConfigureCloudFrontRealtime(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// Some fields, a newer one and one AWS added since, as
	// get-realtime-log-config lists them.
	if err := logformat.ConfigureCloudFrontRealtime("timestamp, c-ip, sc-status, cs-uri-stem, x-edge-location, time-taken, cmcd-session-id, r-host"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePlain(t, filepath.Join(dir, "rt/cf-realtime-1-2026-12-01-10-00-00-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"),
		"1796119260.500\t198.51.100.1\t304\t/logo.png?v=2\tFRA56-P2\t0.002\tsess-1\torigin.example.com",
		cfRealtimeLines[0])
	e := open(t, Options{Source: dir})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tables) != 1 || st.Tables[0].Rows != 1 || st.Tables[0].UnparsedRows != 1 {
		t.Fatalf("%+v", st.Tables)
	}
	if got, want := rowString(t, e, `SELECT time, request_ip, status, uri, query_string, time_taken, location, cmcd_session_id, r_host, method, user_agent FROM cloudfront_realtime_logs`),
		"2026-12-01 10:01:00.5|198.51.100.1|304|/logo.png|v=2|0.002|FRA56-P2|sess-1|origin.example.com|NULL|NULL"; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}
