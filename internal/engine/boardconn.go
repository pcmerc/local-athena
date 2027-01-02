package engine

import (
	"strings"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of Application Load Balancer connection logs: a line for each
// connection a client opened, or tried to, with the client certificate it
// showed on a mutual TLS listener.

const (
	// connOutcome is how a connection went: failed (its TLS handshake, as a
	// rule over the client's certificate), plain (no TLS, as on port 80) or
	// completed.
	connOutcome = `(CASE WHEN starts_with(tls_verify_status, 'Failed') THEN 'failed'
    WHEN tls_protocol IS NULL THEN 'plain' ELSE 'completed' END)`
	// connError is why it failed: AWS's error code.
	connError = `(CASE WHEN starts_with(tls_verify_status, 'Failed') THEN coalesce(tls_verify_error, 'no reason logged') END)`
	connCert  = "leaf_client_cert_subject"
	connMS    = "tls_handshake_latency * 1000"
	// connExpiring is how soon a certificate running out counts as soon.
	connExpiring = "INTERVAL 30 DAY"
)

// connTLSQuery is one of the HTTP dashboard's TLS panels on the connections
// that were made.
func connTLSQuery(q string) string {
	return strings.NewReplacer(
		"{tls_proto}", "tls_protocol", "{tls_cipher}", "tls_cipher", "{client}", "client_ip",
		"WHERE {where}", "WHERE {where}\n    AND {conn_outcome} <> 'failed'",
		"AS requests", "AS connections", "BY requests", "BY connections",
	).Replace(q)
}

// The connection log board's queries.
var connQueries = map[string]string{
	// A certificate that was renewed counts by its newest expiry, and only
	// one that got in counts at all: a scanner's own is no one's to renew.
	"totals": `WITH certs AS (
  SELECT ` + connCert + ` AS cert, max(leaf_client_cert_not_after) AS expires
  FROM {t}
  WHERE {where} AND {conn_outcome} = 'completed' AND ` + connCert + ` IS NOT NULL
  GROUP BY 1
)
SELECT
  count(*) FILTER (WHERE {cur}) AS connections,
  count(*) FILTER (WHERE {cur} AND {conn_outcome} = 'failed') AS failed,
  count(*) FILTER (WHERE {cur} AND {conn_outcome} = 'plain') AS plain,
  count(DISTINCT client_ip) FILTER (WHERE {cur}) AS clients,
  count(DISTINCT client_ip) FILTER (WHERE {cur} AND {conn_outcome} = 'failed') AS failed_clients,
  round(quantile_cont({conn_ms}, 0.5) FILTER (WHERE {cur}), 1) AS p50_handshake_ms,
  round(quantile_cont({conn_ms}, 0.95) FILTER (WHERE {cur}), 1) AS p95_handshake_ms,
  count(*) FILTER (WHERE {cur} AND tls_protocol ` + oldTLS + `) AS old_tls,
  count(DISTINCT client_ip) FILTER (WHERE {cur} AND tls_protocol ` + oldTLS + `) AS old_tls_clients,
  (SELECT count(*) FROM certs) AS certs,
  (SELECT count(*) FROM certs WHERE expires <= {to}) AS expired_certs,
  (SELECT count(*) FROM certs WHERE expires > {to} AND expires <= {to} + ` + connExpiring + `) AS expiring_certs,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_connections,
  count(*) FILTER (WHERE NOT ({cur}) AND {conn_outcome} = 'failed') AS prev_failed,
  round(quantile_cont({conn_ms}, 0.95) FILTER (WHERE NOT ({cur})), 1) AS prev_p95_handshake_ms,
  count(*) FILTER (WHERE NOT ({cur}) AND tls_protocol ` + oldTLS + `) AS prev_old_tls
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS connections,
         count(*) FILTER (WHERE {conn_outcome} = 'completed') AS completed,
         count(*) FILTER (WHERE {conn_outcome} = 'plain') AS plain,
         count(*) FILTER (WHERE {conn_outcome} = 'failed') AS failed,
         round(quantile_cont({conn_ms}, 0.5), 1) AS p50_handshake_ms,
         round(quantile_cont({conn_ms}, 0.95), 1) AS p95_handshake_ms,
         count(DISTINCT client_ip) FILTER (WHERE {conn_outcome} = 'failed') AS failed_clients
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(connections, 0) AS connections, coalesce(completed, 0) AS completed, coalesce(plain, 0) AS plain,
       coalesce(failed, 0) AS failed, p50_handshake_ms, p95_handshake_ms, coalesce(failed_clients, 0) AS failed_clients
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	"failures": `SELECT {conn_error} AS error, count(*) AS connections,
       count(DISTINCT client_ip) AS clients,
       mode(client_ip ORDER BY client_ip) AS top_client,
       mode(` + connCert + ` ORDER BY ` + connCert + `) AS top_certificate,
       mode(listener_port ORDER BY listener_port) AS port,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND {conn_outcome} = 'failed'
GROUP BY 1
ORDER BY connections DESC, error
LIMIT 15`,

	// Client certificates, those that got in first, by when they run out.
	"certs": `SELECT ` + connCert + ` AS certificate, max(leaf_client_cert_not_after) AS expires,
       CASE WHEN max(leaf_client_cert_not_after) IS NULL THEN '-'
            WHEN max(leaf_client_cert_not_after) <= {to} THEN 'expired'
            WHEN max(leaf_client_cert_not_after) <= {to} + ` + connExpiring + ` THEN
              CASE date_diff('day', {to}, max(leaf_client_cert_not_after)) WHEN 0 THEN 'expires today' WHEN 1 THEN 'expires in 1 day'
                   ELSE format('expires in {} days', date_diff('day', {to}, max(leaf_client_cert_not_after))) END
            ELSE 'ok' END AS note,
       count(*) AS connections,
       count(*) FILTER (WHERE {conn_outcome} = 'failed') AS failed,
       mode({conn_error} ORDER BY {conn_error}) AS error,
       count(DISTINCT client_ip) AS clients,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND ` + connCert + ` IS NOT NULL
GROUP BY 1
ORDER BY (count(*) FILTER (WHERE {conn_outcome} = 'completed') = 0), expires, connections DESC, certificate
LIMIT 15`,

	"tls":        connTLSQuery(tlsSQL),
	"tls_policy": connTLSQuery(tlsPolicySQL),

	"listeners": `SELECT listener_port AS port, count(*) AS connections,
       count(*) FILTER (WHERE {conn_outcome} = 'failed') AS failed,
       round(100.0 * count(*) FILTER (WHERE {conn_outcome} = 'failed') / count(*), 1) AS "failed %",
       count(*) FILTER (WHERE {conn_outcome} = 'plain') AS plain,
       count(*) FILTER (WHERE tls_protocol ` + oldTLS + `) AS old_tls,
       count(DISTINCT ` + connCert + `) AS certificates,
       round(quantile_cont({conn_ms}, 0.95), 1) AS p95_handshake_ms
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY connections DESC, port
LIMIT 15`,

	"clients": `SELECT client_ip, count(*) AS connections,
       count(*) FILTER (WHERE {conn_outcome} = 'failed') AS failed,
       mode({conn_error} ORDER BY {conn_error}) AS error,
       count(*) FILTER (WHERE tls_protocol ` + oldTLS + `) AS old_tls,
       string_agg(DISTINCT tls_protocol, ', ' ORDER BY tls_protocol) AS tls_version,
       mode(` + connCert + ` ORDER BY ` + connCert + `) AS top_certificate,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY failed DESC, old_tls DESC, connections DESC, client_ip
LIMIT 15`,

	"requests": `SELECT time, {conn_outcome} AS outcome, {conn_error} AS error, client_ip, client_port, listener_port AS port,
       tls_protocol AS tls_version, tls_cipher AS cipher, round({conn_ms}, 1) AS handshake_ms,
       ` + connCert + ` AS certificate, leaf_client_cert_not_after AS expires
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, client_port
LIMIT 50`,
}

func init() {
	const kind = "alb-conn"
	boards[kind] = &boardSpec{
		kind:   kind,
		client: "client_ip",
		group:  "elb",
		labels: logformat.DashLabels{Group: "Load balancer", GroupAll: "All load balancers"},
		filters: map[string]string{
			"action": connOutcome, // completed, failed or plain
			"error":  connError,
			"port":   "listener_port",
			// Who connected: the certificate's subject, which redaction
			// treats as it does any other name of someone.
			"actor": connCert,
		},
		tls: "tls_protocol",
	}
	boardQueries[kind] = connQueries
	boardLatest[kind] = connOutcome + " = 'failed'"
	boardBad[kind] = boardMeasure{connOutcome + " = 'failed'", "failed", "connections"}
	boardDims[kind] = []changeDim{
		{key: "action", label: "Outcome", expr: connOutcome, trivial: true},
		{key: "error", label: "Error", expr: connError},
		{key: "actor", label: "Client certificate", expr: connCert, rates: true},
		{key: "client_ip", label: "Client", expr: "client_ip", rates: true},
		{key: "tls", label: "TLS version", expr: "coalesce(tls_protocol, 'none')", rates: true, unsaid: "none"},
		{key: "port", label: "Listener port", expr: "CAST(listener_port AS VARCHAR)", rates: true},
		{key: "group", label: "Load balancer", expr: "{group}", rates: true},
	}
	boardGeoQueries[kind] = map[string]string{
		"countries": `SELECT coalesce(geo_country(src), '-') AS country, sum(n) AS connections, sum(f) AS failed,
       count(*) AS clients
FROM (
  SELECT client_ip AS src, count(*) AS n, count(*) FILTER (WHERE {conn_outcome} = 'failed') AS f
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
GROUP BY 1
ORDER BY connections DESC, country
LIMIT 15`,
	}
}
