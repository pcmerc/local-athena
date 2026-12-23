package logformat

import (
	"regexp"
	"strings"
)

// CloudFront's legacy standard log fields, in order: what files without a
// #Fields: header hold.
var cloudFrontFields = strings.Fields(`date time x-edge-location sc-bytes c-ip cs-method cs(Host)
cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type
x-edge-request-id x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol
ssl-cipher x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port
time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len sc-range-start sc-range-end`)

// Legacy logs say date and time; standard logging v2 can say timestamp
// (seconds) or timestamp(ms) instead.
const cfTime = `coalesce(TRY_CAST({date} || ' ' || {time} AS TIMESTAMP),
        CAST(to_timestamp(TRY_CAST({timestamp} AS DOUBLE)) AS TIMESTAMP),
        epoch_ms(TRY_CAST({timestamp(ms)} AS BIGINT)))`

// CloudFront is the CloudFront standard (access) log.
var CloudFront = func() *Format {
	f := &Format{
		Name:  "cloudfront",
		Title: "CloudFront",
		Table: "cloudfront_logs",
		byName: func(b string) bool {
			return cloudFrontName.MatchString(b)
		},
		byLines: anyLine(regexp.MustCompile(`^#Version: |^#Fields: |^\d{4}-\d\d-\d\d\t\d\d:\d\d:\d\d\t`)),
		Samples: []Sample{
			{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       sum(bytes) AS bytes_sent
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Cache hit ratio", `SELECT host, count(*) AS requests,
       round(100.0 * count(*) FILTER (WHERE result_type IN ('Hit', 'RefreshHit')) / count(*), 1) AS "hit %",
       sum(bytes) AS bytes_sent
FROM {table}
GROUP BY host
ORDER BY requests DESC;`},
			{"Status codes and result types", `SELECT status, result_type, x_edge_detailed_result_type, count(*) AS requests
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Top URIs", `SELECT method, uri, count(*) AS requests,
       count(*) FILTER (WHERE result_type = 'Miss') AS misses,
       sum(bytes) AS bytes_sent
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Top client IPs", `SELECT request_ip, count(*) AS requests, sum(bytes) AS bytes_sent
FROM {table}
GROUP BY request_ip
ORDER BY requests DESC
LIMIT 25;`},
			{"Slowest URIs (p95)", `SELECT uri, count(*) AS requests,
       round(quantile_cont(time_taken, 0.95), 3) AS p95_s,
       round(quantile_cont(time_to_first_byte, 0.95), 3) AS p95_ttfb_s
FROM {table}
GROUP BY uri
HAVING count(*) >= 10
ORDER BY p95_s DESC
LIMIT 25;`},
			{"Traffic per edge location", `SELECT location, count(*) AS requests, sum(bytes) AS bytes_sent
FROM {table}
GROUP BY location
ORDER BY requests DESC;`},
			{"5xx errors", `SELECT time, request_ip, method, host_header, uri, status, x_edge_detailed_result_type, location
FROM {table}
WHERE status >= 500
ORDER BY time DESC
LIMIT 100;`},
			unparsedSample(),
		},
		Trace: &Trace{
			ID: "request_id", IDName: "request_id", Client: "request_ip",
			Summary: "time, host, location, status, method, uri, time_taken, x_edge_detailed_result_type AS result, request_id",
			Method:  "method",
			// ws and wss are HTTP until the upgrade.
			URL: "CASE lower(request_protocol) WHEN 'http' THEN 'http' WHEN 'ws' THEN 'http' ELSE 'https' END || '://' || " +
				"coalesce(host_header, host) || coalesce(uri, '/') || coalesce('?' || query_string, '')",
			UserAgent: "user_agent",
		},
		Dash: &Dash{
			Status:      "status",
			TLSProtocol: "ssl_protocol", TLSCipher: "ssl_cipher",
			Latency: "time_taken",
			Path:    "uri",
			Target:  "coalesce(location, '-')",
			Phases: []Phase{
				{"To the first byte", "first_byte", "time_to_first_byte"},
				{"Rest of the response", "rest", "time_taken - time_to_first_byte"},
			},
			Client:    "request_ip",
			UserAgent: "user_agent",
			Bytes:     "bytes",
			Group:     "host",
			Detail:    "x_edge_detailed_result_type",
			Labels: DashLabels{
				Group: "Distribution", GroupAll: "All distributions",
				Target: "Edge location", Targets: "Edge locations",
				TargetsHint:  "Where CloudFront served the requests from (airport code and number)",
				Latency:      "time taken",
				LatencyChart: "Time taken",
				Detail:       "result_type",
			},
		},
	}
	delimSpec{
		sep:      "chr(9)",
		isHeader: "starts_with(line, '#Fields:')",
		names:    `regexp_split_to_array(trim(substr(line, 9)), '\s+')`,
		skip:     "starts_with(line, '#')",
		defaults: cloudFrontFields,
		valid:    cfTime + " IS NOT NULL",
		cols: []col{
			{"date", "TRY_CAST({date} AS DATE)", "Date of the request (UTC)"},
			{"time", cfTime, "When CloudFront finished the response (UTC)"},
			{"location", "{x-edge-location}", "Edge location, such as IAD89-C1"},
			{"bytes", "TRY_CAST({sc-bytes} AS BIGINT)", "Bytes sent to the viewer, headers included"},
			{"request_ip", "{c-ip}", "Viewer IP address"},
			{"method", "{cs-method}", "HTTP method"},
			{"host", "{cs(Host)}", "Distribution domain name (dxxxx.cloudfront.net)"},
			{"uri", "{cs-uri-stem}", "Path, without the query string"},
			{"status", "TRY_CAST({sc-status} AS INTEGER)", "HTTP status code (NULL if the viewer went away)"},
			{"referrer", "{cs(Referer)}", "Referer header"},
			{"user_agent", "url_decode({cs(User-Agent)})", "User-Agent header, decoded"},
			{"query_string", "{cs-uri-query}", "Query string"},
			{"cookie", "{cs(Cookie)}", "Cookie header (if logged)"},
			{"result_type", "{x-edge-result-type}", "Hit, RefreshHit, Miss, LimitExceeded, CapacityExceeded, Error or Redirect"},
			{"request_id", "{x-edge-request-id}", "Request ID"},
			{"host_header", "{x-host-header}", "Host header the viewer sent"},
			{"request_protocol", "{cs-protocol}", "http, https, ws or wss"},
			{"request_bytes", "TRY_CAST({cs-bytes} AS BIGINT)", "Bytes in the request, headers included"},
			{"time_taken", "TRY_CAST({time-taken} AS DOUBLE)", "Seconds from request to the last byte sent"},
			{"xforwarded_for", "{x-forwarded-for}", "X-Forwarded-For, when the viewer came through a proxy"},
			{"ssl_protocol", "{ssl-protocol}", "TLS version (HTTPS)"},
			{"ssl_cipher", "{ssl-cipher}", "TLS cipher (HTTPS)"},
			{"response_result_type", "{x-edge-response-result-type}", "Result type when the response was sent"},
			{"http_version", "{cs-protocol-version}", "HTTP version"},
			{"fle_status", "{fle-status}", "Field-level encryption status"},
			{"fle_encrypted_fields", "TRY_CAST({fle-encrypted-fields} AS INTEGER)", "Field-level encrypted fields"},
			{"c_port", "TRY_CAST({c-port} AS INTEGER)", "Viewer port"},
			{"time_to_first_byte", "TRY_CAST({time-to-first-byte} AS DOUBLE)", "Seconds to the first byte of the response"},
			{"x_edge_detailed_result_type", "{x-edge-detailed-result-type}", "Detailed result type, such as OriginShieldHit or OriginCommError"},
			{"sc_content_type", "{sc-content-type}", "Content-Type of the response"},
			{"sc_content_len", "TRY_CAST({sc-content-len} AS BIGINT)", "Content-Length of the response"},
			{"sc_range_start", "TRY_CAST({sc-range-start} AS BIGINT)", "Start of a range response"},
			{"sc_range_end", "TRY_CAST({sc-range-end} AS BIGINT)", "End of a range response"},
			{"c_country", "{c-country}", "Viewer country (standard logging v2)"},
			{"asn", "TRY_CAST({asn} AS BIGINT)", "Viewer's autonomous system number (standard logging v2)"},
			{"day", "CAST(" + cfTime + " AS DATE)", "Date of the request (UTC)"},
		},
	}.apply(f)
	return f
}()

// CloudFront names its files <distribution>.YYYY-MM-DD-HH.<id>.gz.
var cloudFrontName = regexp.MustCompile(`^[A-Z0-9]{6,}\.\d{4}-\d\d-\d\d-\d\d\.[0-9A-Za-z]+(\.gz)?$`)

// The default (version 2) flow log fields.
var vpcFields = strings.Fields(`version account-id interface-id srcaddr dstaddr srcport dstport protocol
packets bytes start end action log-status`)

// VPCTags are the fields that hold tags' values (version 11): up to two of
// each kind of resource, of the keys the flow log is set to read. The log
// doesn't say which keys those are.
var VPCTags = []string{"instance-tag", "instance-tag-2", "asg-tag", "asg-tag-2", "interface-tag", "interface-tag-2"}

// VPCPodLabels are the fields that hold a Kubernetes pod's labels (version
// 12), each as key=value: six by their own keys, then up to four others.
var VPCPodLabels = []string{"eks-label-app", "eks-label-app-kubernetes-io-name", "eks-label-app-kubernetes-io-instance",
	"eks-label-app-kubernetes-io-component", "eks-label-app-kubernetes-io-version", "eks-label-app-kubernetes-io-managed-by",
	"eks-label-1", "eks-label-2", "eks-label-3", "eks-label-4"}

// VPC is the VPC Flow Log, in any field selection.
var VPC = func() *Format {
	f := &Format{
		Name:  "vpc",
		Title: "VPC Flow Logs",
		Table: "vpc_flow_logs",
		byName: func(b string) bool {
			return strings.Contains(b, "_vpcflowlogs_")
		},
		byLines: anyLine(regexp.MustCompile(`^[a-z0-9 -]*\b(srcaddr|interface-id|log-status)\b[a-z0-9 -]*$|^\d+ \d{12} (eni-[0-9a-f]+|-) `)),
		Samples: []Sample{
			{"Rejected traffic", `SELECT srcaddr, dstaddr, dstport, protocol_name, count(*) AS flows, sum(packets) AS packets
FROM {table}
WHERE action = 'REJECT'
GROUP BY ALL
ORDER BY flows DESC
LIMIT 25;`},
			{"Top talkers", `SELECT srcaddr, dstaddr, sum(bytes) AS bytes, sum(packets) AS packets, count(*) AS flows
FROM {table}
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 25;`},
			{"Top destination ports", `SELECT dstport, protocol_name, count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected
FROM {table}
GROUP BY ALL
ORDER BY flows DESC
LIMIT 25;`},
			{"Traffic per interface", `SELECT interface_id, sum(bytes) AS bytes,
       count(*) FILTER (WHERE action = 'ACCEPT') AS accepted,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected
FROM {table}
GROUP BY interface_id
ORDER BY bytes DESC;`},
			{"Bytes per hour", `SELECT date_trunc('hour', time) AS hour, sum(bytes) AS bytes,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected_flows
FROM {table}
GROUP BY hour
ORDER BY hour;`},
			{"SSH and RDP from outside", `SELECT srcaddr, dstaddr, dstport, action, count(*) AS flows
FROM {table}
WHERE dstport IN (22, 3389)
  AND NOT (srcaddr LIKE '10.%' OR srcaddr LIKE '192.168.%' OR regexp_matches(srcaddr, '^172\.(1[6-9]|2[0-9]|3[01])\.'))
GROUP BY ALL
ORDER BY flows DESC
LIMIT 50;`},
			{"Traffic by tag and next hop (version 11)", `SELECT coalesce(instance_tag, asg_tag, interface_tag) AS tag, next_hop_interface_type AS next_hop,
       sum(bytes) AS bytes, count(*) AS flows,
       sum(bytes) FILTER (WHERE az_id <> next_hop_az_id) AS bytes_to_another_az
FROM {table}
WHERE action = 'ACCEPT'
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 50;`},
			{"Traffic by Kubernetes namespace and app (version 12)", `SELECT eks_pod_namespace AS namespace, coalesce(eks_label_app, eks_label_app_kubernetes_io_name, eks_pod_name) AS app,
       count(DISTINCT eks_pod_name) AS pods, count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected, sum(bytes) AS bytes
FROM {table}
WHERE eks_pod_name IS NOT NULL
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 50;`},
			unparsedSample(),
		},
	}
	str := func(n string) string { return "{" + n + "}" }
	num := func(n, t string) string { return "TRY_CAST({" + n + "} AS " + t + ")" }
	cols := []col{
		{"version", num("version", "INTEGER"), "Flow log version"},
		{"account_id", str("account-id"), "AWS account of the interface"},
		{"interface_id", str("interface-id"), "Network interface ID"},
		{"srcaddr", str("srcaddr"), "Source address"},
		{"dstaddr", str("dstaddr"), "Destination address"},
		{"srcport", num("srcport", "INTEGER"), "Source port"},
		{"dstport", num("dstport", "INTEGER"), "Destination port"},
		{"protocol", num("protocol", "INTEGER"), "IANA protocol number (6 TCP, 17 UDP, 1 ICMP)"},
		{"packets", num("packets", "BIGINT"), "Packets in the flow"},
		{"bytes", num("bytes", "BIGINT"), "Bytes in the flow"},
		{"start", num("start", "BIGINT"), "Start of the window, in Unix seconds"},
		{"end", num("end", "BIGINT"), "End of the window, in Unix seconds"},
		{"action", str("action"), "ACCEPT or REJECT"},
		{"log_status", str("log-status"), "OK, NODATA or SKIPDATA"},
	}
	for _, n := range []string{"vpc-id", "subnet-id", "instance-id"} {
		cols = append(cols, col{strings.ReplaceAll(n, "-", "_"), str(n), strings.ToUpper(n[:1]) + strings.ReplaceAll(n[1:], "-", " ")})
	}
	cols = append(cols,
		col{"tcp_flags", num("tcp-flags", "INTEGER"), "TCP flags seen, OR-ed (SYN 2, ACK 16, FIN 1, RST 4)"},
		col{"type", str("type"), "IPv4, IPv6 or EFA"},
		col{"pkt_srcaddr", str("pkt-srcaddr"), "Packet-level source address"},
		col{"pkt_dstaddr", str("pkt-dstaddr"), "Packet-level destination address"},
		col{"region", str("region"), "Region of the interface"},
		col{"az_id", str("az-id"), "Availability Zone ID"},
		col{"sublocation_type", str("sublocation-type"), "wavelength, outpost or localzone"},
		col{"sublocation_id", str("sublocation-id"), "Sublocation ID"},
		col{"pkt_src_aws_service", str("pkt-src-aws-service"), "AWS service of the source, if any"},
		col{"pkt_dst_aws_service", str("pkt-dst-aws-service"), "AWS service of the destination, if any"},
		col{"flow_direction", str("flow-direction"), "ingress or egress"},
		col{"traffic_path", num("traffic-path", "INTEGER"), "Path egress traffic took (1-8)"},
	)
	for _, n := range []string{"ecs-cluster-arn", "ecs-cluster-name", "ecs-container-instance-arn", "ecs-container-instance-id",
		"ecs-container-id", "ecs-second-container-id", "ecs-service-name", "ecs-task-definition-arn", "ecs-task-arn", "ecs-task-id"} {
		cols = append(cols, col{strings.ReplaceAll(n, "-", "_"), str(n), "ECS: " + strings.ReplaceAll(n[4:], "-", " ")})
	}
	cols = append(cols,
		col{"reject_reason", str("reject-reason"), "Why traffic was rejected (BPA)"},
		col{"resource_id", str("resource-id"), "ID of the NAT gateway or other resource"},
		col{"encryption_status", num("encryption-status", "INTEGER"), "Whether the traffic was encrypted (0-3)"},
		// Version 11: where traffic goes next, and the tags of what sent or
		// got it.
		col{"interface_type", str("interface-type"), "What the interface is of, such as nat_gateway or network_load_balancer"},
		col{"next_hop_interface_id", str("next-hop-interface-id"), "Network interface the traffic goes to next (NULL: one outside a VPC, such as an internet gateway)"},
		col{"next_hop_interface_type", str("next-hop-interface-type"), "What that is, such as nat_gateway, transit_gateway or vpc_endpoint"},
		col{"next_hop_subnet_id", str("next-hop-subnet-id"), "Subnet of the next hop"},
		col{"next_hop_az_id", str("next-hop-az-id"), "Availability Zone ID of the next hop"},
		col{"next_hop_vpc_id", str("next-hop-vpc-id"), "VPC of the next hop"},
	)
	for _, n := range VPCTags {
		of, _, _ := strings.Cut(n, "-")
		what := map[string]string{"instance": "the EC2 instance", "interface": "the network interface", "asg": "the Auto Scaling group"}[of]
		which := "first"
		if strings.HasSuffix(n, "-2") {
			which = "second"
		}
		cols = append(cols, col{strings.ReplaceAll(n, "-", "_"), "url_decode(" + str(n) + ")", "Value of the " + which + " tag the flow log reads from " + what})
	}
	// Version 12: the pod in Amazon EKS that sent the traffic (egress) or got
	// it (ingress).
	cols = append(cols,
		col{"eks_cluster_arn", str("eks-cluster-arn"), "Amazon EKS cluster of the pod the flow is of: what sent it if it is egress, else what got it"},
		col{"eks_pod_name", str("eks-pod-name"), "Its name"},
		col{"eks_pod_uid", str("eks-pod-uid"), "Its unique ID"},
		col{"eks_pod_namespace", str("eks-pod-namespace"), "Its Kubernetes namespace"},
		col{"eks_node_name", str("eks-node-name"), "The node it runs on: an instance's private DNS name, or its ID"},
	)
	for _, n := range VPCPodLabels {
		what := "Another of its labels, as key=value"
		if key, ok := strings.CutPrefix(n, "eks-label-app"); ok {
			if key = strings.TrimPrefix(key, "-kubernetes-io-"); key == "" {
				key = "app"
			} else {
				key = "app.kubernetes.io/" + key
			}
			what = "Its label " + key + ", as " + key + "=value"
		}
		cols = append(cols, col{strings.ReplaceAll(n, "-", "_"), str(n), what})
	}
	cols = append(cols,
		col{"fields", "CASE WHEN len(rest_at) > 0 THEN map(list_transform(rest_at, lambda i: names[i]), list_transform(rest_at, lambda i: NULLIF(NULLIF(v[i], '-'), ''))) END",
			"Other fields the flow log has, by their own names: fields['a-newer-field']"},
		col{"time", "CAST(to_timestamp(" + num("start", "BIGINT") + ") AS TIMESTAMP)", "Start of the window (UTC)"},
		col{"end_time", "CAST(to_timestamp(" + num("end", "BIGINT") + ") AS TIMESTAMP)", "End of the window (UTC)"},
		col{"protocol_name", "CASE " + num("protocol", "INTEGER") + " WHEN 6 THEN 'TCP' WHEN 17 THEN 'UDP' WHEN 1 THEN 'ICMP' WHEN 58 THEN 'ICMPv6' ELSE " + str("protocol") + " END", "TCP, UDP, ICMP, ..."},
		col{"day", "CAST(CAST(to_timestamp(" + num("start", "BIGINT") + ") AS TIMESTAMP) AS DATE)", "Date the window started (UTC)"},
	)
	delimSpec{
		sep: "' '",
		// The header line names the fields: it has no digits, but for one at
		// the end of a name (instance-tag-2). Every entry has others.
		isHeader: `NOT regexp_matches(regexp_replace(trim(line), '\b([a-z]+(?:-[a-z]+)*)-[0-9]{1,2}( |$)', '\1\2', 'g'), '[0-9]')`,
		names:    "string_split(trim(line), ' ')",
		defaults: vpcFields,
		valid:    "len(v) = nf",
		cols:     cols,
		rest:     true,
	}.apply(f)
	return f
}()
