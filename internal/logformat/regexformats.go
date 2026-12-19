package logformat

import (
	"regexp"
	"strings"
)

const reISOTime = `(\d{4}-\d\d-\d\dT[^ ]*)`

// request splits an "VERB URL PROTOCOL" field.
func requestPart(field string, i int) string {
	return "NULLIF(NULLIF(trim(split_part(replace(m." + field + `, '\"', '"'), ' ', ` + string(rune('0'+i)) + ")), ''), '-')"
}

// ELB is the Classic Load Balancer access log.
var ELB = func() *Format {
	f := &Format{
		Name:  "elb",
		Title: "Classic Load Balancer",
		Table: "elb_logs",
		byName: func(b string) bool {
			// ALB and NLB names say _app. or _net.; Classic names have neither.
			return strings.Contains(b, "_elasticloadbalancing_") && !strings.Contains(b, "_app.") && !strings.Contains(b, "_net.")
		},
		byLines: anyLine(regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z [^ ]+ [^ ]+:\d+ [^ ]+ -?[\d.]+ -?[\d.]+ -?[\d.]+ `)),
		Samples: []Sample{
			{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE elb_response_code >= 500) AS errors_5xx
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Status codes", `SELECT elb_response_code, backend_response_code, count(*) AS requests
FROM {table}
GROUP BY ALL
ORDER BY requests DESC;`},
			{"Top client IPs", `SELECT request_ip, count(*) AS requests, sum(sent_bytes) AS bytes_out
FROM {table}
GROUP BY request_ip
ORDER BY requests DESC
LIMIT 25;`},
			{"Slowest URLs (p95)", `SELECT request_verb, url_extract_path(url) AS path, count(*) AS requests,
       round(quantile_cont(backend_processing_time, 0.95), 3) AS p95
FROM {table}
WHERE backend_processing_time >= 0
GROUP BY ALL
HAVING count(*) >= 10
ORDER BY p95 DESC
LIMIT 25;`},
			{"5xx errors", `SELECT time, request_ip, elb_response_code, backend_response_code, request_verb, url, backend_ip
FROM {table}
WHERE elb_response_code >= 500
ORDER BY time DESC
LIMIT 100;`},
			{"Requests per back end", `SELECT backend_ip, backend_port, count(*) AS requests,
       count(*) FILTER (WHERE backend_response_code >= 500) AS backend_5xx
FROM {table}
GROUP BY ALL
ORDER BY requests DESC;`},
			unparsedSample(),
		},
		Trace: &Trace{
			Client:  "request_ip",
			Summary: "time, elb_name, elb_response_code AS status, request_verb AS method, url, backend_processing_time AS backend_s, backend_ip AS backend",
			Method:  "request_verb", URL: "url", UserAgent: "user_agent",
		},
		Dash: &Dash{
			Status:      "elb_response_code",
			TLSProtocol: "ssl_protocol", TLSCipher: "ssl_cipher",
			Upstream: "backend_response_code",
			Latency:  "backend_processing_time",
			Path:     "url_extract_path(url)",
			Target:   `CASE WHEN backend_ip IS NULL THEN '(no back end)' ELSE backend_ip || ':' || coalesce(CAST(backend_port AS VARCHAR), '') END`,
			Backend:  `backend_ip || ':' || coalesce(CAST(backend_port AS VARCHAR), '')`,
			Phases: []Phase{
				{"Load balancer, request", "lb_in", "request_processing_time"},
				{"Back end", "backend", "backend_processing_time"},
				{"To the client", "to_client", "client_response_time"},
			},
			Client:    "request_ip",
			UserAgent: "user_agent",
			Bytes:     "sent_bytes",
			Group:     "elb_name",
			Labels: DashLabels{
				Group: "Load balancer", GroupAll: "All load balancers",
				Target: "Back end", Targets: "Back-end instances",
				TargetsHint:  "lb_5xx: the load balancer answered 5xx itself (no healthy back end, or it timed out)",
				Own5xx:       "from the load balancer",
				Latency:      "back-end time",
				LatencyChart: "Back-end response time",
			},
		},
	}
	regexSpec{
		required: []rfield{
			custom(reISOTime, "time"), tok("elb"), hostPort("client_ip", "client_port"),
			hostPort("backend_ip", "backend_port"), tok("rpt"), tok("bpt"), tok("cpt"),
			tok("elb_code"), tok("backend_code"), tok("received"), tok("sent"), quoted("request"),
		},
		optional: []rfield{quoted("user_agent"), custom(reTok+" "+reTok, "ssl_cipher", "ssl_protocol")},
		key:      "time",
		cols: []col{
			{"timestamp", "m.time", "When the load balancer got the request, as logged (ISO 8601)"},
			{"time", mISOTime("time"), "When the load balancer got the request (UTC)"},
			{"elb_name", mStr("elb"), "Load balancer name"},
			{"request_ip", mStr("client_ip"), "Client IP address"},
			{"request_port", mNum("client_port", "INTEGER"), "Client port"},
			{"backend_ip", mStr("backend_ip"), "Back-end instance IP (NULL if none)"},
			{"backend_port", mNum("backend_port", "INTEGER"), "Back-end instance port"},
			{"request_processing_time", mNum("rpt", "DOUBLE"), "Seconds from request received to sent to a back end (-1 on failure)"},
			{"backend_processing_time", mNum("bpt", "DOUBLE"), "Seconds the back end took to respond (-1 on failure)"},
			{"client_response_time", mNum("cpt", "DOUBLE"), "Seconds to send the response to the client (-1 on failure)"},
			{"elb_response_code", mNum("elb_code", "INTEGER"), "Status code from the load balancer (NULL for TCP)"},
			{"backend_response_code", mNum("backend_code", "INTEGER"), "Status code from the back end (NULL if none)"},
			{"received_bytes", mNum("received", "BIGINT"), "Request bytes from the client"},
			{"sent_bytes", mNum("sent", "BIGINT"), "Response bytes to the client"},
			{"request_verb", requestPart("request", 1), "HTTP method"},
			{"url", requestPart("request", 2), "Request URL"},
			{"protocol", requestPart("request", 3), "HTTP version"},
			{"user_agent", mUnquote("user_agent"), "User-Agent header"},
			{"ssl_cipher", mStr("ssl_cipher"), "TLS cipher (HTTPS/SSL listeners)"},
			{"ssl_protocol", mStr("ssl_protocol"), "TLS version (HTTPS/SSL listeners)"},
			{"extra", "NULLIF(trim(m.extra), '')", "Fields added after this version of local-athena"},
			{"day", "CAST(" + mISOTime("time") + " AS DATE)", "Date of the request (UTC)"},
		},
	}.apply(f)
	return f
}()

// NLB is the Network Load Balancer TLS listener access log.
var NLB = func() *Format {
	f := &Format{
		Name:  "nlb",
		Title: "Network Load Balancer (TLS)",
		Table: "nlb_logs",
		byName: func(b string) bool {
			return strings.Contains(b, "_elasticloadbalancing_") && strings.Contains(b, "_net.")
		},
		byLines: anyLine(regexp.MustCompile(`^tls [^ ]+ \d{4}-\d\d-\d\dT[^ ]+ net/`)),
		Samples: []Sample{
			{"Connections per day", `SELECT day, count(*) AS connections, sum(received_bytes) AS bytes_in, sum(sent_bytes) AS bytes_out
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Top clients", `SELECT client_ip, count(*) AS connections, sum(sent_bytes) AS bytes_out
FROM {table}
GROUP BY client_ip
ORDER BY connections DESC
LIMIT 25;`},
			{"TLS versions and ciphers", `SELECT tls_protocol_version, tls_cipher_suite, count(*) AS connections
FROM {table}
GROUP BY ALL
ORDER BY connections DESC;`},
			{"Slow TLS handshakes", `SELECT domain_name, count(*) AS connections,
       round(quantile_cont(tls_handshake_time_ms, 0.95), 1) AS p95_handshake_ms
FROM {table}
WHERE tls_handshake_time_ms >= 0
GROUP BY domain_name
ORDER BY p95_handshake_ms DESC
LIMIT 25;`},
			{"TLS alerts", `SELECT time, client_ip, domain_name, incoming_tls_alert, tls_protocol_version
FROM {table}
WHERE incoming_tls_alert IS NOT NULL
ORDER BY time DESC
LIMIT 100;`},
			{"Traffic per target", `SELECT listener_id, target_ip, target_port, count(*) AS connections, sum(sent_bytes) AS bytes_out
FROM {table}
GROUP BY ALL
ORDER BY connections DESC;`},
			unparsedSample(),
		},
	}
	regexSpec{
		required: []rfield{
			tok("type"), tok("version"), custom(reISOTime, "time"), tok("elb"), tok("listener"),
			hostPort("client_ip", "client_port"), hostPort("target_ip", "target_port"),
			tok("conn"), tok("tls_hs"), tok("received"), tok("sent"), tok("alert"),
			tok("cert_arn"), tok("cert_serial"), tok("cipher"), tok("tls_version"), tok("named_group"), tok("domain"),
		},
		optional: []rfield{
			custom(reTok+" "+reTok+" "+reTok, "alpn_fe", "alpn_be", "alpn_client"),
			tok("created"),
		},
		key: "time",
		cols: []col{
			{"type", mStr("type"), "Listener type: tls"},
			{"version", mStr("version"), "Log entry version"},
			{"time", mISOTime("time"), "When the TLS connection ended (UTC)"},
			{"elb", mStr("elb"), "Load balancer resource ID"},
			{"listener_id", mStr("listener"), "TLS listener ID"},
			{"client_ip", mStr("client_ip"), "Client IP address"},
			{"client_port", mNum("client_port", "INTEGER"), "Client port"},
			{"target_ip", mStr("target_ip"), "Target IP address"},
			{"target_port", mNum("target_port", "INTEGER"), "Target port"},
			{"tcp_connection_time_ms", mNum("conn", "DOUBLE"), "Milliseconds the connection lasted (-1 if not set up)"},
			{"tls_handshake_time_ms", mNum("tls_hs", "DOUBLE"), "Milliseconds the TLS handshake took (-1 if not set up)"},
			{"received_bytes", mNum("received", "BIGINT"), "Bytes received from the client, after decryption"},
			{"sent_bytes", mNum("sent", "BIGINT"), "Bytes sent to the client, before encryption"},
			{"incoming_tls_alert", mStr("alert"), "TLS alert the client sent, if any"},
			{"cert_arn", mStr("cert_arn"), "ARN of the certificate served"},
			{"certificate_serial", mStr("cert_serial"), "Serial number of the certificate (NULL in new logs)"},
			{"tls_cipher_suite", mStr("cipher"), "Cipher suite negotiated"},
			{"tls_protocol_version", mStr("tls_version"), "TLS version negotiated"},
			{"tls_named_group", mStr("named_group"), "Key exchange group negotiated"},
			{"domain_name", mStr("domain"), "Server name (SNI) the client asked for"},
			{"alpn_fe_protocol", mStr("alpn_fe"), "Application protocol agreed with the client"},
			{"alpn_be_protocol", mStr("alpn_be"), "Application protocol agreed with the target"},
			{"alpn_client_preference_list", mStr("alpn_client"), "Application protocols the client offered"},
			{"tls_connection_creation_time", mISOTime("created"), "When the TLS connection started (UTC)"},
			{"extra", "NULLIF(trim(m.extra), '')", "Fields added after this version of local-athena"},
			{"day", "CAST(" + mISOTime("time") + " AS DATE)", "Date the connection ended (UTC)"},
		},
	}.apply(f)
	return f
}()

// S3 is the S3 server access log.
var S3 = func() *Format {
	f := &Format{
		Name:  "s3",
		Title: "S3 server access",
		Table: "s3_access_logs",
		byName: func(b string) bool {
			return s3Name.MatchString(b)
		},
		byLines: anyLine(regexp.MustCompile(`^[^ ]+ [^ ]+ \[\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] `)),
		Samples: []Sample{
			{"Requests per operation", `SELECT operation, count(*) AS requests,
       count(*) FILTER (WHERE httpstatus >= 400) AS errors,
       sum(bytessent) AS bytes_sent
FROM {table}
GROUP BY operation
ORDER BY requests DESC;`},
			{"Errors by code", `SELECT httpstatus, errorcode, operation, count(*) AS requests
FROM {table}
WHERE httpstatus >= 400
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Who reads the bucket", `SELECT requester, remoteip, count(*) AS requests, sum(bytessent) AS bytes_sent
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Most downloaded objects", `SELECT bucket_name, url_decode(key) AS key, count(*) AS downloads, sum(bytessent) AS bytes_sent
FROM {table}
WHERE operation = 'REST.GET.OBJECT'
GROUP BY ALL
ORDER BY bytes_sent DESC
LIMIT 25;`},
			{"Deletes", `SELECT time, requester, remoteip, operation, url_decode(key) AS key, httpstatus
FROM {table}
WHERE operation LIKE '%DELETE%'
ORDER BY time DESC
LIMIT 100;`},
			{"Slowest requests", `SELECT time, operation, url_decode(key) AS key, objectsize, totaltime, turnaroundtime
FROM {table}
ORDER BY totaltime DESC NULLS LAST
LIMIT 25;`},
			{"Requests not using SigV4 or TLS 1.2+", `SELECT requester, sigv, tlsversion, authtype, count(*) AS requests
FROM {table}
WHERE sigv IS DISTINCT FROM 'SigV4' OR tlsversion IN ('TLSv1', 'TLSv1.1')
GROUP BY ALL
ORDER BY requests DESC;`},
			unparsedSample(),
		},
		Trace: &Trace{
			ID: "requestid", IDName: "requestid", Client: "remoteip",
			Summary: "time, bucket_name, operation, key, httpstatus, errorcode, totaltime, requestid",
			Method:  "NULLIF(split_part(request_uri, ' ', 1), '')",
			URL: "'https://' || coalesce(endpoint, bucket_name || '.s3.amazonaws.com') || " +
				"NULLIF(split_part(request_uri, ' ', 2), '')",
			UserAgent: "useragent",
		},
		Dash: &Dash{
			Status:      "httpstatus",
			TLSProtocol: "tlsversion", TLSCipher: "ciphersuite",
			Latency: "totaltime / 1000.0",
			Path:    "'/' || coalesce(url_decode(key), '')",
			Target:  "coalesce(operation, '-')",
			Phases: []Phase{
				{"S3 processing", "s3", "turnaroundtime / 1000.0"},
				{"Network and transfer", "transfer", "(totaltime - turnaroundtime) / 1000.0"},
			},
			Client:    "remoteip",
			UserAgent: "useragent",
			Bytes:     "bytessent",
			Group:     "bucket_name",
			Detail:    "errorcode",
			Labels: DashLabels{
				Group: "Bucket", GroupAll: "All buckets",
				Target: "Operation", Targets: "Operations",
				TargetsHint:  "S3 API operations, such as REST.GET.OBJECT",
				Latency:      "total time",
				LatencyChart: "Total time",
				Detail:       "errorcode",
			},
		},
	}
	regexSpec{
		required: []rfield{
			tok("owner"), tok("bucket"), custom(`\[([^\]]*)\]`, "when"), tok("ip"), tok("requester"),
			tok("request_id"), tok("operation"), tok("key"), quotedOrDash("uri"), tok("status"),
			tok("error"), tok("sent"), tok("size"), tok("total"), tok("turnaround"),
			quotedOrDash("referrer"), quotedOrDash("agent"),
		},
		optional: []rfield{
			tok("version_id"), tok("host_id"), tok("sigv"), tok("cipher"), tok("auth"),
			tok("endpoint"), tok("tls"), tok("ap_arn"), tok("acl"),
		},
		key: "when",
		cols: []col{
			{"bucketowner", mStr("owner"), "Canonical user ID of the bucket owner"},
			{"bucket_name", mStr("bucket"), "Bucket name"},
			{"requestdatetime", "m.when", "When the request was received, as logged"},
			{"time", "CAST(try_strptime(m.when, '%d/%b/%Y:%H:%M:%S %z') AS TIMESTAMP)", "When the request was received (UTC)"},
			{"remoteip", mStr("ip"), "Requester's IP address"},
			{"requester", mStr("requester"), "Requester's IAM identity or canonical ID (NULL if anonymous)"},
			{"requestid", mStr("request_id"), "Request ID"},
			{"operation", mStr("operation"), "Operation, such as REST.GET.OBJECT"},
			{"key", mStr("key"), "Object key, URL-encoded (NULL if none)"},
			{"request_uri", mUnquote("uri"), "Request line: method, URI and HTTP version"},
			{"httpstatus", mNum("status", "INTEGER"), "HTTP status code"},
			{"errorcode", mStr("error"), "S3 error code, such as NoSuchKey"},
			{"bytessent", mNum("sent", "BIGINT"), "Response bytes sent, without headers"},
			{"objectsize", mNum("size", "BIGINT"), "Size of the object"},
			{"totaltime", mNum("total", "INTEGER"), "Milliseconds the request was in flight, from S3's side"},
			{"turnaroundtime", mNum("turnaround", "INTEGER"), "Milliseconds S3 spent processing the request"},
			{"referrer", mUnquote("referrer"), "Referer header"},
			{"useragent", mUnquote("agent"), "User-Agent header"},
			{"versionid", mStr("version_id"), "Object version ID"},
			{"hostid", mStr("host_id"), "x-amz-id-2 request ID"},
			{"sigv", mStr("sigv"), "Signature version: SigV2 or SigV4 (NULL if unsigned)"},
			{"ciphersuite", mStr("cipher"), "TLS cipher (HTTPS requests)"},
			{"authtype", mStr("auth"), "AuthHeader, QueryString or NULL"},
			{"endpoint", mStr("endpoint"), "Endpoint the request was made to"},
			{"tlsversion", mStr("tls"), "TLS version (HTTPS requests)"},
			{"accesspointarn", mStr("ap_arn"), "Access point ARN, if any"},
			{"aclrequired", mStr("acl"), "Yes if an ACL was needed to authorise the request"},
			{"extra", "NULLIF(trim(m.extra), '')", "Fields added after this version of local-athena"},
			{"day", "CAST(CAST(try_strptime(m.when, '%d/%b/%Y:%H:%M:%S %z') AS TIMESTAMP) AS DATE)", "Date of the request (UTC)"},
		},
	}.apply(f)
	return f
}()

// S3 names its log objects YYYY-mm-DD-HH-MM-SS-UniqueString.
var s3Name = regexp.MustCompile(`^\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d-[0-9A-F]{16}$`)
