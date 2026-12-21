package logformat

import (
	"regexp"
	"strings"
)

// ALBConnections is the Application Load Balancer connection log: a line
// per TLS (or plain TCP) connection a client opened, with the TLS version,
// how long the handshake took, the client certificate of mutual TLS and
// whether it was accepted. AWS writes these to a prefix of their own, next
// to the access logs, in files whose names start conn_log_ (AWS's
// documentation has conn_log., so that is taken too).
var ALBConnections = func() *Format {
	f := &Format{
		Name:   "alb-conn",
		Title:  "Application Load Balancer connection log",
		Table:  "alb_connection_logs",
		byName: isConnLog,
		byLines: anyLine(regexp.MustCompile(
			`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z [0-9A-Fa-f.:]+ \d+ \d+ (TLSv[0-9.]+|-) [^ ]+ ([0-9.]+|-) ("|- )`)),
		Samples: []Sample{
			{"Connections per day", `SELECT day, count(*) AS connections,
       count(*) FILTER (WHERE tls_verify_status LIKE 'Failed%') AS failed,
       count(*) FILTER (WHERE leaf_client_cert_subject IS NOT NULL) AS with_client_cert,
       round(quantile_cont(tls_handshake_latency, 0.95) * 1000, 1) AS p95_handshake_ms
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"TLS versions and ciphers", `SELECT tls_protocol, tls_cipher, count(*) AS connections,
       count(DISTINCT client_ip) AS clients
FROM {table}
GROUP BY ALL
ORDER BY connections DESC;`},
			{"Clients still on TLS 1.0 or 1.1", `SELECT client_ip, tls_protocol, tls_cipher, count(*) AS connections, max(time) AS last_seen
FROM {table}
WHERE tls_protocol IN ('TLSv1', 'TLSv1.1')
GROUP BY ALL
ORDER BY connections DESC
LIMIT 50;`},
			{"Failed connections", `SELECT tls_verify_error, client_ip, leaf_client_cert_subject,
       count(*) AS connections, min(time) AS first_seen, max(time) AS last_seen
FROM {table}
WHERE tls_verify_status LIKE 'Failed%'
GROUP BY ALL
ORDER BY connections DESC
LIMIT 50;`},
			{"Slow TLS handshakes", `SELECT listener_port, tls_protocol, count(*) AS connections,
       round(quantile_cont(tls_handshake_latency, 0.50) * 1000, 1) AS p50_ms,
       round(quantile_cont(tls_handshake_latency, 0.95) * 1000, 1) AS p95_ms,
       round(max(tls_handshake_latency) * 1000, 1) AS max_ms
FROM {table}
WHERE tls_handshake_latency IS NOT NULL
GROUP BY ALL
ORDER BY p95_ms DESC;`},
			{"Client certificates by expiry", `SELECT leaf_client_cert_subject, leaf_client_cert_serial_number,
       max(leaf_client_cert_not_after) AS not_after,
       date_diff('day', max(time), max(leaf_client_cert_not_after)) AS days_left_when_last_seen,
       count(*) AS connections, count(DISTINCT client_ip) AS clients, max(time) AS last_seen
FROM {table}
WHERE leaf_client_cert_subject IS NOT NULL
GROUP BY ALL
ORDER BY not_after;`},
			{"Requests on each connection (with the access logs)", `-- Needs the access logs loaded too, as alb_logs.
SELECT c.time AS connected, c.client_ip, c.tls_protocol,
       round(c.tls_handshake_latency * 1000, 1) AS handshake_ms,
       count(a.time) AS requests, max(a.time) AS last_request
FROM {table} c
LEFT JOIN alb_logs a USING (conn_trace_id)
WHERE c.conn_trace_id IS NOT NULL
GROUP BY ALL
ORDER BY requests DESC
LIMIT 50;`},
			unparsedSample(),
		},
	}
	regexSpec{
		required: []rfield{
			custom(reISOTime, "time"), tok("client_ip"), tok("client_port"), tok("listener_port"),
			tok("protocol"), tok("cipher"), tok("handshake"), quotedOrDash("subject"),
			tok("validity"), tok("serial"), tok("verify"),
		},
		optional: []rfield{tok("conn_trace_id")},
		key:      "time",
		cols: []col{
			{"time", mISOTime("time"), "When the load balancer set up the connection, or failed to (UTC)"},
			// Which load balancer: the file's name says, as app.<name>.<id>.
			{"elb", `NULLIF(regexp_replace(regexp_extract(filename, ` + SQLString(connLogELB) + `, 1), '\.', '/', 'g'), '')`,
				"Load balancer, as app/<name>/<id> (from the file's name, as alb_logs.elb has it)"},
			{"client_ip", mStr("client_ip"), "Client IP address"},
			{"client_port", mNum("client_port", "INTEGER"), "Client port"},
			{"listener_port", mNum("listener_port", "INTEGER"), "Port of the listener the client connected to"},
			{"tls_protocol", mStr("protocol"), "TLS version negotiated (NULL when not TLS)"},
			{"tls_cipher", mStr("cipher"), "Cipher negotiated (NULL when not TLS)"},
			{"tls_handshake_latency", mNum("handshake", "DOUBLE"), "Seconds the TLS handshake took, to the millisecond (NULL when not TLS, or it failed)"},
			{"leaf_client_cert_subject", mUnquote("subject"), "Subject of the client's certificate, with mutual TLS"},
			{"leaf_client_cert_validity", mStr("validity"), "NotBefore and NotAfter of the client's certificate, as logged"},
			{"leaf_client_cert_not_before", certTime("NotBefore"), "When the client's certificate became valid (UTC)"},
			{"leaf_client_cert_not_after", certTime("NotAfter"), "When the client's certificate expires (UTC)"},
			{"leaf_client_cert_serial_number", mStr("serial"), "Serial number of the client's certificate"},
			{"tls_verify_status", mStr("verify"), "Success, or Failed:<error code>"},
			{"tls_verify_error", "NULLIF(regexp_extract(m.verify, '^Failed:(.*)$', 1), '')", "Why the connection failed, such as ClientCertExpired"},
			{"conn_trace_id", mStr("conn_trace_id"), "Connection ID; alb_logs.conn_trace_id has it for the connection's requests"},
			{"extra", "NULLIF(trim(m.extra), '')", "Fields added after this version of local-athena"},
			{"day", "CAST(" + mISOTime("time") + " AS DATE)", "Date of the connection (UTC)"},
		},
	}.apply(f)
	return f
}()

// connLogELB finds the load balancer in a connection log's file name:
// conn_log_<account>_elasticloadbalancing_<region>_app.<name>.<id>_<end>_<ip>_<random>.log.gz,
// or with conn_log. in front, as AWS's documentation writes it.
const connLogELB = `conn_log[._][0-9]+_elasticloadbalancing_[a-z0-9-]+_(app\.[A-Za-z0-9-]+\.[0-9a-f]+)_`

// isConnLog reports whether base is a connection log's name. AWS names
// them conn_log_<account>_elasticloadbalancing_…; its documentation says
// conn_log.<account>_…, so both are taken.
func isConnLog(base string) bool {
	return (strings.HasPrefix(base, "conn_log_") || strings.HasPrefix(base, "conn_log.")) &&
		strings.Contains(base, "_elasticloadbalancing_")
}

// certTime is one end of a leaf_client_cert_validity such as
// NotBefore=2026-01-01T00:00:00Z;NotAfter=2027-01-01T00:00:00Z.
func certTime(which string) string {
	return "TRY_CAST(rtrim(NULLIF(regexp_extract(m.validity, " + SQLString(which+`=([^;]+)`) + ", 1), ''), 'Z') AS TIMESTAMP)"
}
