package logformat

import (
	"regexp"
	"strings"
)

// Transit Gateway flow logs: what went through a transit gateway, a line for
// each flow at each attachment, and how many packets it lost there and why.
// AWS writes them as it does a VPC's, under the same kind of file name, with
// a header line that names the fields.

// The default fields, in order: what a log group's events hold, which have
// no header.
var tgwFields = strings.Fields(`version resource-type account-id tgw-id tgw-attachment-id
tgw-src-vpc-account-id tgw-dst-vpc-account-id tgw-src-vpc-id tgw-dst-vpc-id tgw-src-subnet-id tgw-dst-subnet-id
tgw-src-eni tgw-dst-eni tgw-src-az-id tgw-dst-az-id tgw-pair-attachment-id
srcaddr dstaddr srcport dstport protocol packets bytes start end log-status type
packets-lost-no-route packets-lost-blackhole packets-lost-mtu-exceeded packets-lost-ttl-expired
tcp-flags region flow-direction pkt-src-aws-service pkt-dst-aws-service`)

// lostFields are the fields that count lost packets, and the reason each
// stands for.
var lostFields = []struct{ field, reason string }{
	{"packets-lost-no-route", "no route"},
	{"packets-lost-blackhole", "blackhole route"},
	{"packets-lost-mtu-exceeded", "MTU exceeded"},
	{"packets-lost-ttl-expired", "TTL expired"},
}

// lostPrefix starts the name of every field that counts lost packets, those
// AWS adds later too.
const lostPrefix = "packets-lost-"

// TransitGateway is the Transit Gateway flow log, in any field selection.
var TransitGateway = func() *Format {
	f := &Format{
		Name:  "tgw",
		Title: "Transit Gateway Flow Logs",
		Table: "tgw_flow_logs",
		// A header with a transit gateway's own fields, or a line of the
		// default format.
		byLines: anyLine(regexp.MustCompile(`^[a-z -]*\b(tgw-[a-z-]+|resource-type|packets-lost-[a-z-]+)\b[a-z -]*$|^\d+ TransitGateway \d{12} `)),
		Samples: []Sample{
			{"Where packets were lost", `SELECT loss_reason, tgw_attachment_id, tgw_src_vpc_id, dstaddr, count(*) AS flows,
       sum(packets_lost) AS packets_lost, max(time) AS last_seen
FROM {table}
WHERE packets_lost > 0
GROUP BY ALL
ORDER BY packets_lost DESC
LIMIT 25;`},
			{"Traffic between VPCs", `SELECT tgw_src_vpc_id, tgw_dst_vpc_id, sum(bytes) AS bytes, count(*) AS flows,
       count(*) FILTER (WHERE packets_lost > 0) AS flows_with_loss
FROM {table}
WHERE flow_direction IS DISTINCT FROM 'egress' -- a flow that got through is logged at both attachments
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 25;`},
			{"Traffic per attachment", `SELECT tgw_attachment_id, flow_direction, sum(bytes) AS bytes, sum(packets) AS packets, count(*) AS flows
FROM {table}
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 25;`},
			{"Top talkers", `SELECT srcaddr, dstaddr, sum(bytes) AS bytes, sum(packets) AS packets, count(*) AS flows
FROM {table}
WHERE flow_direction IS DISTINCT FROM 'egress'
GROUP BY ALL
ORDER BY bytes DESC
LIMIT 25;`},
			{"Bytes per hour", `SELECT date_trunc('hour', time) AS hour, sum(bytes) AS bytes, sum(packets_lost) AS packets_lost
FROM {table}
WHERE flow_direction IS DISTINCT FROM 'egress'
GROUP BY hour
ORDER BY hour;`},
			unparsedSample(),
		},
	}
	str := func(n string) string { return "{" + n + "}" }
	num := func(n, t string) string { return "TRY_CAST({" + n + "} AS " + t + ")" }
	cols := []col{
		{"version", num("version", "INTEGER"), "Flow log version"},
		{"resource_type", str("resource-type"), "TransitGateway"},
		{"account_id", str("account-id"), "AWS account of the transit gateway"},
		{"tgw_id", str("tgw-id"), "Transit gateway"},
		{"tgw_attachment_id", str("tgw-attachment-id"), "Attachment the flow was seen at"},
		{"tgw_pair_attachment_id", str("tgw-pair-attachment-id"), "Attachment at its other end; NULL when it got no further"},
		{"tgw_src_vpc_account_id", str("tgw-src-vpc-account-id"), "AWS account of the source VPC"},
		{"tgw_dst_vpc_account_id", str("tgw-dst-vpc-account-id"), "AWS account of the destination VPC"},
		{"tgw_src_vpc_id", str("tgw-src-vpc-id"), "Source VPC (NULL: a VPN, a Direct Connect gateway or a peer)"},
		{"tgw_dst_vpc_id", str("tgw-dst-vpc-id"), "Destination VPC"},
		{"tgw_src_subnet_id", str("tgw-src-subnet-id"), "Source subnet"},
		{"tgw_dst_subnet_id", str("tgw-dst-subnet-id"), "Destination subnet"},
		{"tgw_src_eni", str("tgw-src-eni"), "Network interface of the source attachment"},
		{"tgw_dst_eni", str("tgw-dst-eni"), "Network interface of the destination attachment"},
		{"tgw_src_az_id", str("tgw-src-az-id"), "Availability Zone ID of the source"},
		{"tgw_dst_az_id", str("tgw-dst-az-id"), "Availability Zone ID of the destination"},
		{"srcaddr", str("srcaddr"), "Source address"},
		{"dstaddr", str("dstaddr"), "Destination address"},
		{"srcport", num("srcport", "INTEGER"), "Source port"},
		{"dstport", num("dstport", "INTEGER"), "Destination port"},
		{"protocol", num("protocol", "INTEGER"), "IANA protocol number (6 TCP, 17 UDP, 1 ICMP)"},
		{"packets", num("packets", "BIGINT"), "Packets in the flow"},
		{"bytes", num("bytes", "BIGINT"), "Bytes in the flow"},
		{"start", num("start", "BIGINT"), "Start of the window, in Unix seconds"},
		{"end", num("end", "BIGINT"), "End of the window, in Unix seconds"},
		{"log_status", str("log-status"), "OK, NODATA or SKIPDATA"},
		{"type", str("type"), "IPv4 or IPv6"},
	}
	// Lost packets: each reason's, those of a reason AWS added since, and
	// all of them. NULL when the flow log has none of the fields.
	const restLost = "list_filter(rest_at, lambda i: starts_with(names[i], '" + lostPrefix + "'))"
	other := "CAST(list_sum(list_transform(" + restLost + ", lambda i: TRY_CAST(v[i] AS BIGINT))) AS BIGINT)"
	var all, sum []string
	why := "CASE"
	for _, l := range lostFields {
		n := num(l.field, "BIGINT")
		cols = append(cols, col{strings.ReplaceAll(l.field, "-", "_"), n, "Packets lost: " + l.reason})
		all, sum = append(all, n), append(sum, "coalesce("+n+", 0)")
		why += " WHEN " + n + " > 0 THEN " + SQLString(l.reason)
	}
	why += " ELSE replace(replace(names[list_filter(" + restLost + ", lambda i: TRY_CAST(v[i] AS BIGINT) > 0)[1]], '" + lostPrefix + "', ''), '-', ' ') END"
	all, sum = append(all, other), append(sum, "coalesce("+other+", 0)")
	cols = append(cols,
		col{"packets_lost", "CASE WHEN coalesce(" + strings.Join(all, ", ") + ") IS NOT NULL THEN " + strings.Join(sum, " + ") + " END", "Packets lost, for any reason"},
		col{"loss_reason", why, "Why packets were lost: no route, blackhole route, MTU exceeded, TTL expired, or the name of a newer reason; NULL if none were"},
		col{"tcp_flags", num("tcp-flags", "INTEGER"), "TCP flags seen, OR-ed (SYN 2, ACK 16, FIN 1, RST 4)"},
		col{"region", str("region"), "Region of the transit gateway"},
		col{"flow_direction", str("flow-direction"), "ingress (into the transit gateway) or egress (out of it)"},
		col{"pkt_src_aws_service", str("pkt-src-aws-service"), "AWS service of the source, if any"},
		col{"pkt_dst_aws_service", str("pkt-dst-aws-service"), "AWS service of the destination, if any"},
		col{"src_nat_addr", str("src-nat-addr"), "Source address after the transit gateway's NAT"},
		col{"dst_nat_addr", str("dst-nat-addr"), "Destination address after the transit gateway's NAT"},
		col{"fields", "CASE WHEN len(rest_at) > 0 THEN map(list_transform(rest_at, lambda i: names[i]), list_transform(rest_at, lambda i: NULLIF(NULLIF(v[i], '-'), ''))) END",
			"Other fields the flow log has, by name: fields['some-field']"},
		col{"time", "CAST(to_timestamp(" + num("start", "BIGINT") + ") AS TIMESTAMP)", "Start of the window (UTC)"},
		col{"end_time", "CAST(to_timestamp(" + num("end", "BIGINT") + ") AS TIMESTAMP)", "End of the window (UTC)"},
		col{"protocol_name", "CASE " + num("protocol", "INTEGER") + " WHEN 6 THEN 'TCP' WHEN 17 THEN 'UDP' WHEN 1 THEN 'ICMP' WHEN 58 THEN 'ICMPv6' ELSE " + str("protocol") + " END", "TCP, UDP, ICMP, ..."},
		col{"day", "CAST(CAST(to_timestamp(" + num("start", "BIGINT") + ") AS TIMESTAMP) AS DATE)", "Date the window started (UTC)"},
	)
	delimSpec{
		sep: "' '",
		// As a VPC's: the header names the fields and has no digits, every
		// entry does.
		isHeader: "NOT regexp_matches(line, '[0-9]')",
		names:    "string_split(trim(line), ' ')",
		defaults: tgwFields,
		valid:    "len(v) = nf",
		cols:     cols,
		rest:     true,
	}.apply(f)
	return f
}()

func init() {
	// AWS names both <account>_vpcflowlogs_<region>_<flow log>_….
	VPC.alike = []*Format{TransitGateway}
}
