package logformat

import (
	"regexp"
	"strings"
)

// VPC Lattice access logs: a JSON object for each request one service made
// of another. They get the web table's column names where a value means the
// same, as the proxies' logs do, so the dashboard and the queries people
// write carry across.
//
// AWS writes "-" for a value a request doesn't have, and for some of them
// "null".

func latticeValue(key string) string {
	return "NULLIF(NULLIF(NULLIF(j->>" + SQLString(key) + ", '-'), ''), 'null')"
}

// latticeID is the last part of a Lattice ARN: svc-…, tg-…, sn-….
func latticeID(arn string) string { return "NULLIF(regexp_extract(" + arn + ", '[^/]+$'), '')" }

// VPCLattice is the VPC Lattice access log.
var VPCLattice = func() *Format {
	f := &Format{
		Name:  "lattice",
		Title: "VPC Lattice",
		Table: "vpc_lattice_logs",
		byName: func(b string) bool {
			return strings.Contains(b, "_VpcLatticeAccessLogs_")
		},
		Samples: []Sample{
			{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       count(*) FILTER (WHERE auth_denied_reason IS NOT NULL) AS denied
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Who calls which service", `SELECT coalesce(host, service_id) AS service, source_vpc_id, resolved_user, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Requests an auth policy denied", `SELECT coalesce(host, service_id) AS service, resolved_user, source_vpc_id, client_ip,
       auth_denied_reason, count(*) AS requests, max(time) AS last_seen
FROM {table}
WHERE auth_denied_reason IS NOT NULL
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Why requests failed", `SELECT status, failure_reason, target_group_id, upstream_addr, count(*) AS requests
FROM {table}
WHERE status >= 500 OR failure_reason IS NOT NULL
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Targets", `SELECT target_group_id, upstream_addr, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(upstream_time, 0.95), 3) AS target_p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Top paths", `SELECT method, path, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			unparsedSample(),
		},
	}
	v := latticeValue
	num := func(key string) string { return "TRY_CAST(" + v(key) + " AS DOUBLE)" }
	fields := []pfield{
		{"time", "", isoTime(v("startTime"))},
		{"source", "", v("sourceIpPort")},
		{"dest", "", v("targetIpPort")},
		{"method", "", v("requestMethod")},
		{"uri", "", v("requestPath")},
		{"protocol", "", v("protocol")},
		{"status", "", v("responseCode")},
		{"received", "", v("bytesReceived")},
		{"sent", "", v("bytesSent")},
		{"agent", "", v("userAgent")},
		{"total_ms", "", num("duration")},
		{"to_ms", "", num("requestToTargetDuration")},
		{"from_ms", "", num("responseFromTargetDuration")},
		{"hosthdr", "", v("hostHeader")},
		{"sslp", "", v("tlsVersion")},
		{"sslc", "", v("sslCipher")},
		{"sni", "", v("serverNameIndication")},
		{"svc", "", v("serviceArn")},
		{"net", "", v("serviceNetworkArn")},
		{"tg", "", v("targetGroupArn")},
		{"src_vpc", "", v("sourceVpcId")},
		{"dst_vpc", "", v("destinationVpcId")},
		{"who", "", v("resolvedUser")},
		{"principal", "", v("callerPrincipal")},
		{"denied", "", v("authDeniedReason")},
		{"failure", "", v("failureReason")},
		{"listener", "", v("listenerType")},
		{"grpc", "", v("grpcResponseCode")},
	}
	// What is left of the whole once the request was sent on and before the
	// answer came back.
	target := "CASE WHEN dest IS NOT NULL AND total_ms >= 0 THEN greatest(total_ms - coalesce(to_ms, 0) - coalesce(from_ms, 0), 0) / 1000.0 END"
	portOf := func(e string) string { return "regexp_extract(" + e + ", ':([0-9]+)$', 1)" }
	cols := []col{
		pcol("time", "TIMESTAMP", "time", "When the request started (UTC)"),
		pcol("client_ip", "", hostOf("source"), "Address the request came from, in the caller's VPC"),
		pcol("client_port", "INTEGER", portOf("source"), "Port the request came from"),
		pcol("method", "", "method", ""),
		pcol("url", "", "uri", "Path as logged, with the query if it has one"),
		pcol("path", "", pathOf("uri"), ""),
		pcol("query", "", queryOf("uri"), ""),
		pcol("protocol", "", "protocol", ""),
		pcol("status", "INTEGER", "status", "HTTP status code (NULL for a connection a TLS listener passed through)"),
		pcol("bytes_sent", "BIGINT", "sent", "Bytes sent to the caller, headers and body"),
		pcol("bytes_received", "BIGINT", "received", "Bytes received from the caller, headers and body"),
		pcol("user_agent", "", "agent", ""),
		pcol("request_time", "DOUBLE", "CASE WHEN total_ms >= 0 THEN total_ms / 1000.0 END", "Seconds from the request's start to the last byte sent"),
		pcol("upstream_time", "DOUBLE", target, "Seconds the target took: the whole time less those of sending it the request and of sending its answer on"),
		pcol("upstream_addr", "", "dest", "Target the request went to (ip:port); NULL when it went to none, or to a Lambda function"),
		pcol("host", "", "regexp_replace(hosthdr, ':[0-9]+$', '')", "Host header: the name the caller used for the service"),
		pcol("ssl_protocol", "", tlsName("sslp"), "TLS version (NULL: plain HTTP)"),
		pcol("ssl_cipher", "", "sslc", "TLS cipher"),
		pcol("sni", "", "sni", "TLS server name the caller asked for"),
		pcol("service_id", "", latticeID("svc"), "Service called (svc-…)"),
		pcol("service_network_id", "", latticeID("net"), "Service network the request came through (sn-…)"),
		pcol("target_group_id", "", latticeID("tg"), "Target group (tg-…)"),
		pcol("source_vpc_id", "", "src_vpc", "VPC of the caller"),
		pcol("destination_vpc_id", "", "dst_vpc", "VPC of the target"),
		pcol("resolved_user", "", "who", "ARN of the caller when it was authenticated; or Anonymous, or Unknown"),
		pcol("caller_principal", "", "principal", "Principal of the caller, where logged"),
		pcol("auth_denied_reason", "", "denied", "Which auth policy denied the request, or why (Service, Network, Identity); NULL if none did"),
		pcol("failure_reason", "", "failure", "Why the request failed, where logged"),
		pcol("listener_type", "", "listener", "Listener's protocol, where logged"),
		pcol("grpc_status", "INTEGER", "grpc", "gRPC status code (NULL if not gRPC)"),
		pcol("to_target_ms", "DOUBLE", "to_ms", "Milliseconds from the start to the request's last byte sent to the target"),
		pcol("from_target_ms", "DOUBLE", "from_ms", "Milliseconds from the target's first byte to the last one sent to the caller"),
		pcol("service_arn", "", "svc", "Service's ARN"),
		pcol("service_network_arn", "", "net", "Service network's ARN"),
		pcol("target_group_arn", "", "tg", "Target group's ARN"),
		pcol("record", "", "j", "The whole entry: record->>'yourField' for fields not read above"),
		pcol("day", "DATE", "CAST(time AS DATE)", "Date of the request (UTC)"),
	}
	proxySpec{
		isJSON: v("startTime") + " IS NOT NULL AND coalesce(" + v("serviceNetworkArn") + ", " + v("serviceArn") + ", " + v("targetGroupArn") + ") LIKE 'arn:%:vpc-lattice:%'",
		fields: fields,
		cols:   cols,
	}.apply(f)
	f.byLines = anyUnwrapped(func(l string) bool {
		return strings.HasPrefix(l, "{") && strings.Contains(l, `"startTime"`) && latticeJSON.MatchString(l)
	})
	f.Dash = &Dash{
		Status:  "status",
		Latency: "request_time",
		Path:    "path",
		// A Lambda function has no address: its target group stands for it.
		Target:  "coalesce(upstream_addr, target_group_id, '(none)')",
		Backend: "upstream_addr",
		Phases: []Phase{
			{"Lattice, sending the request on", "to_target", "CASE WHEN upstream_time IS NULL THEN -1 ELSE coalesce(to_target_ms, -1) / 1000.0 END"},
			{"The target", "target", "coalesce(upstream_time, -1)"},
			{"Sending the answer back", "from_target", "coalesce(from_target_ms, -1) / 1000.0"},
		},
		Client:      "client_ip",
		UserAgent:   "user_agent",
		Bytes:       "bytes_sent",
		Group:       "coalesce(host, service_id, '-')",
		Detail:      "coalesce('denied: ' || auth_denied_reason, failure_reason)",
		TLSProtocol: "ssl_protocol",
		TLSCipher:   "ssl_cipher",
		Labels: DashLabels{
			Group: "Service", GroupAll: "All services",
			Target: "Target", Targets: "Targets",
			TargetsHint:  "Where Lattice sent the requests: an address, or for a Lambda function its target group",
			Latency:      "request time",
			LatencyChart: "Request time",
			Detail:       "reason",
		},
	}
	f.Trace = &Trace{
		Client:    "client_ip",
		Summary:   "time, status, method, url, request_time, upstream_addr, auth_denied_reason, failure_reason",
		Method:    "method",
		URL:       "CASE WHEN host IS NULL THEN url ELSE CASE WHEN ssl_protocol IS NULL THEN 'http://' ELSE 'https://' END || host || coalesce(url, '/') END",
		UserAgent: "user_agent",
	}
	return f
}()

var latticeJSON = regexp.MustCompile(`"(?:serviceNetworkArn|serviceArn|targetGroupArn)"\s*:\s*"arn:[a-z-]+:vpc-lattice:`)
