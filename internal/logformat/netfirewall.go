package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// The parts of event Athena's anf_logs table types, and those of alert and
// TLS logs, as a DuckDB struct, so event.src_ip and event.alert.signature
// work. netflow's end keeps its name; Athena calls it finish.
const netFirewallEventType = `{"timestamp":"VARCHAR","flow_id":"BIGINT","event_type":"VARCHAR",` +
	`"src_ip":"VARCHAR","src_port":"INTEGER","dest_ip":"VARCHAR","dest_port":"INTEGER","proto":"VARCHAR","app_proto":"VARCHAR",` +
	`"netflow":{"pkts":"BIGINT","bytes":"BIGINT","start":"VARCHAR","end":"VARCHAR","age":"INTEGER","min_ttl":"INTEGER","max_ttl":"INTEGER"},` +
	`"alert":{"action":"VARCHAR","signature_id":"BIGINT","rev":"INTEGER","signature":"VARCHAR","category":"VARCHAR","severity":"INTEGER"},` +
	`"tls":{"sni":"VARCHAR","version":"VARCHAR","subject":"VARCHAR","issuerdn":"VARCHAR","ja3":{"hash":"VARCHAR"}},` +
	`"http":{"hostname":"VARCHAR","url":"VARCHAR","http_user_agent":"VARCHAR","http_method":"VARCHAR","status":"INTEGER"},` +
	`"tcp":{"tcp_flags":"VARCHAR","syn":"BOOLEAN","ack":"BOOLEAN","fin":"BOOLEAN","rst":"BOOLEAN"},` +
	`"sni":"VARCHAR","revocation_check":{"leaf_cert_fpr":"VARCHAR","action":"VARCHAR","status":"VARCHAR"},` +
	`"tls_error":{"error_message":"VARCHAR"}}`

// NetworkFirewall is AWS Network Firewall's logs: alert, flow and TLS logs
// alike, one JSON object per line, the stateful engine's event in event.
var NetworkFirewall = func() *Format {
	ts := `coalesce(CAST(TRY_CAST(ev.timestamp AS TIMESTAMPTZ) AS TIMESTAMP),
        CAST(to_timestamp(TRY_CAST(j->>'event_timestamp' AS BIGINT)) AS TIMESTAMP))`
	cols := []col{
		{"firewall_name", "j->>'firewall_name'", "Firewall that logged it"},
		{"availability_zone", "j->>'availability_zone'", "Availability Zone of the firewall endpoint"},
		{"event_timestamp", "TRY_CAST(j->>'event_timestamp' AS BIGINT)", "When the log was written, in Unix seconds"},
		{"event", "ev", "The stateful engine's event: timestamp, flow_id, event_type, src_ip, src_port, dest_ip, dest_port, proto, app_proto, netflow, alert, tls, http, tcp, sni, revocation_check (struct)"},
		{"event_json", "j->'event'", "The whole event, for fields the struct leaves out (JSON)"},
		{"time", ts, "When the engine saw it (UTC)"},
		{"log_type", `CASE ev.event_type WHEN 'alert' THEN 'alert' WHEN 'netflow' THEN 'flow' ELSE
        coalesce(ev.event_type, CASE WHEN ev.revocation_check IS NOT NULL OR ev.tls_error IS NOT NULL OR ev.sni IS NOT NULL THEN 'tls' END) END`,
			"alert, flow or tls: which log it came from"},
		{"event_type", "ev.event_type", "alert, netflow, tls, ... as the engine names it"},
		{"src_ip", "ev.src_ip", "Source address"},
		{"src_port", "ev.src_port", "Source port"},
		{"dest_ip", "ev.dest_ip", "Destination address"},
		{"dest_port", "ev.dest_port", "Destination port"},
		{"proto", "ev.proto", "TCP, UDP, ICMP, ..."},
		{"app_proto", "NULLIF(ev.app_proto, 'failed')", "Application protocol the engine detected: http, tls, dns, ..."},
		{"flow_id", "ev.flow_id", "Flow ID: an alert and its flow share it"},
		{"action", "ev.alert.action", "What an alert's rule did: allowed or blocked"},
		{"signature_id", "ev.alert.signature_id", "Rule's signature ID (sid)"},
		{"signature", "ev.alert.signature", "Rule's message"},
		{"category", "NULLIF(ev.alert.category, '')", "Rule's category"},
		{"severity", "ev.alert.severity", "Rule's severity: 1 (high) to 3 (low)"},
		{"sni", "coalesce(ev.tls.sni, ev.sni)", "Server name the TLS client asked for"},
		{"http_host", "ev.http.hostname", "HTTP Host the client asked for"},
		{"http_url", "ev.http.url", "HTTP URL the client asked for"},
		{"packets", "ev.netflow.pkts", "Packets in the flow (flow logs)"},
		{"bytes", "ev.netflow.bytes", "Bytes in the flow (flow logs)"},
		{"day", "CAST(" + ts + " AS DATE)", "Date of the event (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
)`, rel)
	}
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`, r AS MATERIALIZED (
    SELECT j, filename, json_transform(j->'event', %s) AS ev
    FROM j
    WHERE j->>'firewall_name' IS NOT NULL AND json_type(j->'event') = 'OBJECT'
)
SELECT
    %s,
    %s AS source_file
FROM r
`, SQLString(netFirewallEventType), selectList(cols), src)
	}
	line := regexp.MustCompile(`^\s*\{.*"firewall_name"\s*:`)
	event := regexp.MustCompile(`"event"\s*:\s*\{`)
	f := &Format{
		Name:    "netfw",
		Title:   "AWS Network Firewall",
		Table:   "network_firewall_logs",
		Columns: columnsOf(cols),
		parse:   parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM j
WHERE j IS NULL OR j->>'firewall_name' IS NULL OR json_type(j->'event') IS DISTINCT FROM 'OBJECT'
`, src)
		},
		byName: func(b string) bool {
			// <account>_network-firewall_<alert|flow|tls>_<time>_<id>.log.gz
			return strings.Contains(strings.ToLower(b), "_network-firewall_")
		},
		byLines: func(lines []string) bool {
			for _, l := range lines {
				if line.MatchString(l) && event.MatchString(l) {
					return true
				}
			}
			return false
		},
		Samples: []Sample{
			{"Events per hour", `SELECT date_trunc('hour', time) AS hour, log_type, count(*) AS events,
       count(*) FILTER (WHERE action = 'blocked') AS blocked
FROM {table}
GROUP BY ALL
ORDER BY hour, log_type;`},
			{"Alerts by rule", `SELECT signature_id, signature, action, any_value(category) AS category, min(severity) AS severity,
       count(*) AS alerts, count(DISTINCT src_ip) AS sources, max(time) AS last
FROM {table}
WHERE log_type = 'alert'
GROUP BY signature_id, signature, action
ORDER BY alerts DESC
LIMIT 25;`},
			{"Blocked traffic", `SELECT src_ip, dest_ip, dest_port, proto, coalesce(sni, http_host) AS name,
       count(*) AS blocked, any_value(signature) AS rule
FROM {table}
WHERE action = 'blocked'
GROUP BY ALL
ORDER BY blocked DESC
LIMIT 25;`},
			{"Top talkers", `SELECT src_ip, dest_ip, dest_port, proto, sum(bytes) AS bytes, sum(packets) AS packets, count(*) AS flows
FROM {table}
WHERE log_type = 'flow'
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 25;`},
			{"TLS server names", `SELECT sni, count(*) AS events, count(DISTINCT src_ip) AS clients,
       count(*) FILTER (WHERE action = 'blocked') AS blocked
FROM {table}
WHERE sni IS NOT NULL
GROUP BY sni
ORDER BY events DESC
LIMIT 25;`},
			{"Application protocols on unusual ports", `SELECT app_proto, dest_port, count(*) AS flows, count(DISTINCT src_ip) AS sources
FROM {table}
WHERE app_proto IS NOT NULL
  AND NOT (app_proto = 'tls' AND dest_port = 443) AND NOT (app_proto = 'http' AND dest_port = 80)
  AND NOT (app_proto = 'dns' AND dest_port = 53)
GROUP BY ALL
ORDER BY flows DESC
LIMIT 25;`},
			{"Everything from one address", `SELECT time, log_type, action, src_ip, src_port, dest_ip, dest_port, proto, app_proto, signature, sni
FROM {table}
WHERE src_ip = '203.0.113.7'
ORDER BY time DESC
LIMIT 100;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("netfw", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()
