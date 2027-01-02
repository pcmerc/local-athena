package engine

import (
	"fmt"
	"sort"
	"strings"
)

// The board of Network Load Balancer access logs: a line for each TLS
// connection, written when it closed. TCP and UDP listeners write none.

const (
	// nlbTLS is the TLS version an NLB logs (tlsv12) as the HTTP logs name
	// it (TLSv1.2), NULL when the handshake didn't finish.
	nlbTLS = `CASE lower(tls_protocol_version) WHEN 'sslv3' THEN 'SSLv3' WHEN 'tlsv1' THEN 'TLSv1' WHEN 'tlsv11' THEN 'TLSv1.1'
    WHEN 'tlsv12' THEN 'TLSv1.2' WHEN 'tlsv13' THEN 'TLSv1.3' ELSE NULLIF(tls_protocol_version, '-') END`
	// nlbOutcome is how a connection went: failed, its TLS handshake (or
	// its TCP connection) didn't finish; alert, it did, and the client then
	// sent a TLS alert other than a plain close (close_notify,
	// user_canceled); else completed. The alert is a number, in decimal or
	// hex.
	nlbOutcome = `(CASE WHEN tls_handshake_time_ms < 0 OR tcp_connection_time_ms < 0 THEN 'failed'
    WHEN incoming_tls_alert IS NOT NULL AND coalesce(TRY_CAST(incoming_tls_alert AS INTEGER), -1) NOT IN (0, 90) THEN 'alert'
    ELSE 'completed' END)`
	// nlbBytes are a connection's bytes both ways.
	nlbBytes = `(coalesce(received_bytes, 0) + coalesce(sent_bytes, 0))`
)

// tlsAlerts are the TLS alerts by number (RFC 8446 and before).
var tlsAlerts = map[int]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
	45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
	50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
	86: "inappropriate_fallback", 90: "user_canceled", 100: "no_renegotiation", 109: "missing_extension",
	110: "unsupported_extension", 112: "unrecognized_name", 113: "bad_certificate_status_response",
	115: "unknown_psk_identity", 116: "certificate_required", 120: "no_application_protocol",
}

// nlbAlertName is the alert a client sent, by name where it is known, else
// as logged; NULL when it sent none.
var nlbAlertName = func() string {
	codes := make([]int, 0, len(tlsAlerts))
	for c := range tlsAlerts {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	var b strings.Builder
	b.WriteString("(CASE TRY_CAST(incoming_tls_alert AS INTEGER)")
	for _, c := range codes {
		fmt.Fprintf(&b, " WHEN %d THEN '%s'", c, tlsAlerts[c])
	}
	b.WriteString(" ELSE incoming_tls_alert END)")
	return b.String()
}()

// nlbTLSQuery is one of the HTTP dashboard's TLS panels on an NLB's
// connections: those whose handshake finished, the only ones with a version.
func nlbTLSQuery(q string) string {
	return strings.NewReplacer(
		"{tls_proto}", "{nlb_tls}", "{tls_cipher}", "tls_cipher_suite", "{client}", "CAST(client_ip AS VARCHAR)",
		"WHERE {where}", "WHERE {where}\n    AND tls_handshake_time_ms >= 0",
		"AS requests", "AS connections", "BY requests", "BY connections",
	).Replace(q)
}

// The NLB board's queries.
var nlbQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS connections,
  count(*) FILTER (WHERE {cur} AND {outcome} = 'failed') AS failed,
  count(*) FILTER (WHERE {cur} AND {outcome} = 'alert') AS alerts,
  count(DISTINCT client_ip) FILTER (WHERE {cur}) AS clients,
  count(DISTINCT client_ip) FILTER (WHERE {cur} AND {outcome} = 'failed') AS failed_clients,
  count(DISTINCT domain_name) FILTER (WHERE {cur}) AS names,
  round(quantile_cont(tls_handshake_time_ms, 0.5) FILTER (WHERE {cur} AND tls_handshake_time_ms >= 0), 1) AS p50_handshake_ms,
  round(quantile_cont(tls_handshake_time_ms, 0.95) FILTER (WHERE {cur} AND tls_handshake_time_ms >= 0), 1) AS p95_handshake_ms,
  count(*) FILTER (WHERE {cur} AND ({nlb_tls}) ` + oldTLS + `) AS old_tls,
  coalesce(sum(received_bytes) FILTER (WHERE {cur}), 0) AS bytes_in,
  coalesce(sum(sent_bytes) FILTER (WHERE {cur}), 0) AS bytes_out,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_connections,
  count(*) FILTER (WHERE NOT ({cur}) AND {outcome} = 'failed') AS prev_failed,
  count(*) FILTER (WHERE NOT ({cur}) AND {outcome} = 'alert') AS prev_alerts,
  count(DISTINCT client_ip) FILTER (WHERE NOT ({cur})) AS prev_clients,
  round(quantile_cont(tls_handshake_time_ms, 0.95) FILTER (WHERE NOT ({cur}) AND tls_handshake_time_ms >= 0), 1) AS prev_p95_handshake_ms,
  count(*) FILTER (WHERE NOT ({cur}) AND ({nlb_tls}) ` + oldTLS + `) AS prev_old_tls,
  coalesce(sum({bytes}) FILTER (WHERE NOT ({cur})), 0) AS prev_bytes
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS connections,
         count(*) FILTER (WHERE {outcome} = 'completed') AS completed,
         count(*) FILTER (WHERE {outcome} = 'alert') AS alerts,
         count(*) FILTER (WHERE {outcome} = 'failed') AS failed,
         round(quantile_cont(tls_handshake_time_ms, 0.5) FILTER (WHERE tls_handshake_time_ms >= 0), 1) AS p50_handshake_ms,
         round(quantile_cont(tls_handshake_time_ms, 0.95) FILTER (WHERE tls_handshake_time_ms >= 0), 1) AS p95_handshake_ms,
         sum({bytes}) AS bytes,
         count(DISTINCT client_ip) FILTER (WHERE {outcome} = 'failed') AS failed_clients
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(connections, 0) AS connections, coalesce(completed, 0) AS completed, coalesce(alerts, 0) AS alerts,
       coalesce(failed, 0) AS failed, p50_handshake_ms, p95_handshake_ms, coalesce(bytes, 0) AS bytes,
       coalesce(failed_clients, 0) AS failed_clients
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	// The server names (SNI) clients asked for.
	"names": `SELECT coalesce(domain_name, '-') AS host, count(*) AS connections,
       count(*) FILTER (WHERE {outcome} = 'failed') AS failed,
       round(100.0 * count(*) FILTER (WHERE {outcome} = 'failed') / count(*), 1) AS "failed %",
       round(quantile_cont(tls_handshake_time_ms, 0.95) FILTER (WHERE tls_handshake_time_ms >= 0), 1) AS p95_handshake_ms,
       round(sum({bytes}) / 1e6, 1) AS mb,
       count(DISTINCT client_ip) AS clients
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY connections DESC, host
LIMIT 15`,

	"targets": `SELECT coalesce(CAST(target_ip AS VARCHAR), '-') AS dest, target_port AS port, count(*) AS connections,
       count(*) FILTER (WHERE {outcome} = 'failed') AS failed,
       round(quantile_cont(tcp_connection_time_ms, 0.5) FILTER (WHERE tcp_connection_time_ms >= 0) / 1000, 1) AS median_s,
       round(quantile_cont(tcp_connection_time_ms, 0.95) FILTER (WHERE tcp_connection_time_ms >= 0) / 1000, 1) AS p95_s,
       round(sum({bytes}) / 1e6, 1) AS mb,
       string_agg(DISTINCT listener_id, ', ' ORDER BY listener_id) AS listener
FROM {t}
WHERE {where}
GROUP BY 1, 2
ORDER BY connections DESC, dest, port
LIMIT 15`,

	"listeners": `SELECT listener_id AS listener, count(*) AS connections,
       count(*) FILTER (WHERE {outcome} = 'failed') AS failed,
       count(*) FILTER (WHERE {outcome} = 'alert') AS alerts,
       count(DISTINCT domain_name) AS names,
       count(DISTINCT CAST(target_ip AS VARCHAR) || ':' || target_port) AS targets,
       round(sum({bytes}) / 1e6, 1) AS mb
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY connections DESC, listener
LIMIT 15`,

	"tls":        nlbTLSQuery(tlsSQL),
	"tls_policy": nlbTLSQuery(tlsPolicySQL),

	// What went wrong: the alert a client sent, or none when the handshake
	// just stopped.
	"alerts": `SELECT coalesce({alert_name}, CASE WHEN tcp_connection_time_ms < 0 THEN 'none: no TCP connection' ELSE 'none: handshake not finished' END) AS alert,
       {outcome} AS outcome,
       coalesce(domain_name, '-') AS host,
       count(*) AS connections,
       count(DISTINCT client_ip) AS clients,
       mode(CAST(client_ip AS VARCHAR) ORDER BY CAST(client_ip AS VARCHAR)) AS top_client,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND {outcome} <> 'completed'
GROUP BY 1, 2, 3
ORDER BY connections DESC, alert, host
LIMIT 15`,

	"clients": `SELECT CAST(client_ip AS VARCHAR) AS client_ip, count(*) AS connections,
       count(*) FILTER (WHERE {outcome} = 'failed') AS failed,
       count(*) FILTER (WHERE {outcome} = 'alert') AS alerts,
       round(sum({bytes}) / 1e6, 1) AS mb,
       mode(domain_name ORDER BY domain_name) AS top_host,
       string_agg(DISTINCT {nlb_tls}, ', ' ORDER BY {nlb_tls}) AS tls_version,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY failed DESC, alerts DESC, connections DESC, client_ip
LIMIT 15`,

	"requests": `SELECT time, {outcome} AS outcome, CAST(client_ip AS VARCHAR) AS client_ip, client_port,
       coalesce(domain_name, '-') AS host, CAST(target_ip AS VARCHAR) || ':' || target_port AS target,
       {nlb_tls} AS tls_version, tls_cipher_suite AS cipher, {alert_name} AS alert,
       tls_handshake_time_ms AS handshake_ms, round(tcp_connection_time_ms / 1000, 1) AS connection_s,
       received_bytes, sent_bytes, listener_id AS listener
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, client_port
LIMIT 50`,
}

func init() {
	boardGeoQueries["nlb"] = map[string]string{
		"countries": `SELECT coalesce(geo_country(src), '-') AS country, sum(n) AS connections, sum(f) AS failed,
       count(*) AS clients
FROM (
  SELECT CAST(client_ip AS VARCHAR) AS src, count(*) AS n, count(*) FILTER (WHERE {outcome} = 'failed') AS f
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
GROUP BY 1
ORDER BY connections DESC, country
LIMIT 15`,
	}
}
