package engine

import (
	"fmt"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of Transit Gateway flow logs: what went through a transit
// gateway, and above all what didn't: the packets it lost, where they were
// going and why. A flow that got through is logged twice, into the gateway
// at one attachment and out of it at the other, so traffic is counted by
// direction, and flows as the logs count them.

const (
	tgwLost    = "packets_lost > 0"
	tgwOutcome = "(CASE WHEN " + tgwLost + " THEN 'lost' ELSE 'passed' END)"
	tgwReason  = "(CASE WHEN " + tgwLost + " THEN coalesce(loss_reason, 'no reason logged') END)"
	// tgwOut is a flow leaving the gateway; one in a flow log without the
	// direction counts as going in.
	tgwOut = "coalesce(flow_direction = 'egress', false)"
	// tgwMB is what a pair, port or VPC moved, in megabytes: seen at both
	// attachments it counts once, and at one, whichever way it went.
	tgwMB = "round(greatest(coalesce(sum(bytes) FILTER (WHERE NOT " + tgwOut + "), 0), coalesce(sum(bytes) FILTER (WHERE " + tgwOut + "), 0)) / 1e6, 1)"
	// A VPN, a Direct Connect gateway or a peered transit gateway has no VPC.
	tgwSrcVPC = "coalesce(tgw_src_vpc_id, '-')"
	tgwDstVPC = "coalesce(tgw_dst_vpc_id, '-')"
)

var tgwQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS flows,
  count(*) FILTER (WHERE {cur} AND ` + tgwLost + `) AS lost,
  sum(packets_lost) FILTER (WHERE {cur}) AS packets_lost,
  sum(packets_lost_no_route) FILTER (WHERE {cur}) AS no_route,
  sum(packets_lost_blackhole) FILTER (WHERE {cur}) AS blackhole,
  sum(packets_lost_mtu_exceeded) FILTER (WHERE {cur}) AS mtu,
  count(DISTINCT dstaddr) FILTER (WHERE {cur} AND ` + tgwLost + `) AS lost_dests,
  count(DISTINCT srcaddr) FILTER (WHERE {cur} AND ` + tgwLost + `) AS lost_sources,
  sum(bytes) FILTER (WHERE {cur} AND NOT ` + tgwOut + `) AS bytes_in,
  sum(bytes) FILTER (WHERE {cur} AND ` + tgwOut + `) AS bytes_out,
  count(DISTINCT srcaddr) FILTER (WHERE {cur}) AS sources,
  count(DISTINCT tgw_attachment_id) FILTER (WHERE {cur}) AS attachments,
  count(packets_lost) FILTER (WHERE {cur}) AS counted,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_flows,
  count(*) FILTER (WHERE NOT ({cur}) AND ` + tgwLost + `) AS prev_lost,
  sum(packets_lost) FILTER (WHERE NOT ({cur})) AS prev_packets_lost,
  count(DISTINCT dstaddr) FILTER (WHERE NOT ({cur}) AND ` + tgwLost + `) AS prev_lost_dests,
  sum(bytes) FILTER (WHERE NOT ({cur}) AND NOT ` + tgwOut + `) AS prev_bytes_in,
  sum(bytes) FILTER (WHERE NOT ({cur}) AND ` + tgwOut + `) AS prev_bytes_out
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS flows,
         count(*) FILTER (WHERE ` + tgwLost + `) AS lost,
         sum(packets_lost) AS packets_lost,
         sum(bytes) FILTER (WHERE NOT ` + tgwOut + `) AS bytes_in,
         sum(bytes) FILTER (WHERE ` + tgwOut + `) AS bytes_out
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(flows, 0) AS flows, coalesce(flows - lost, 0) AS passed, coalesce(lost, 0) AS lost,
       coalesce(packets_lost, 0) AS packets_lost, coalesce(bytes_in, 0) AS bytes_in, coalesce(bytes_out, 0) AS bytes_out
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	// Each reason at each attachment: a missing or blackhole route is one
	// of the route table that attachment uses.
	"losses": `SELECT ` + tgwReason + ` AS error, tgw_attachment_id AS attachment, ` + tgwSrcVPC + ` AS source_vpc,
       count(*) AS flows, sum(packets_lost) AS packets_lost,
       count(DISTINCT srcaddr) AS sources, count(DISTINCT dstaddr) AS dests,
       mode(dstaddr ORDER BY dstaddr) AS dest, mode(dstport ORDER BY dstport) AS port,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND ` + tgwLost + `
GROUP BY 1, 2, 3
ORDER BY packets_lost DESC, flows DESC, error, attachment, source_vpc
LIMIT 15`,

	"lost_dests": `SELECT dstaddr AS dest, mode(` + tgwReason + ` ORDER BY ` + tgwReason + `) AS error,
       count(*) AS flows, sum(packets_lost) AS packets_lost,
       count(DISTINCT srcaddr) AS sources, mode(srcaddr ORDER BY srcaddr) AS top_source,
       string_agg(DISTINCT CAST(dstport AS VARCHAR), ', ' ORDER BY CAST(dstport AS VARCHAR)) AS ports,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND ` + tgwLost + `
GROUP BY 1
ORDER BY packets_lost DESC, flows DESC, dest
LIMIT 15`,

	"vpcs": `SELECT ` + tgwSrcVPC + ` AS source_vpc, ` + tgwDstVPC + ` AS dest_vpc,
       ` + tgwMB + ` AS mb, count(*) AS flows,
       count(*) FILTER (WHERE ` + tgwLost + `) AS lost,
       round(100.0 * count(*) FILTER (WHERE ` + tgwLost + `) / count(*), 1) AS "lost %",
       count(DISTINCT srcaddr) AS sources
FROM {t}
WHERE {where}
GROUP BY 1, 2
ORDER BY mb DESC, flows DESC, source_vpc, dest_vpc
LIMIT 15`,

	"attachments": `SELECT tgw_attachment_id AS attachment, count(*) AS flows,
       count(*) FILTER (WHERE ` + tgwLost + `) AS lost,
       round(100.0 * count(*) FILTER (WHERE ` + tgwLost + `) / count(*), 1) AS "lost %",
       mode(` + tgwReason + ` ORDER BY ` + tgwReason + `) AS error,
       round(coalesce(sum(bytes) FILTER (WHERE NOT ` + tgwOut + `), 0) / 1e6, 1) AS mb_in,
       round(coalesce(sum(bytes) FILTER (WHERE ` + tgwOut + `), 0) / 1e6, 1) AS mb_out,
       mode(CASE WHEN ` + tgwOut + ` THEN tgw_dst_vpc_id ELSE tgw_src_vpc_id END ORDER BY CASE WHEN ` + tgwOut + ` THEN tgw_dst_vpc_id ELSE tgw_src_vpc_id END) AS vpc
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY lost DESC, flows DESC, attachment
LIMIT 15`,

	"ports": `SELECT dstport AS port, coalesce(protocol_name, CAST(protocol AS VARCHAR)) AS protocol,
       count(*) AS flows,
       count(*) FILTER (WHERE ` + tgwLost + `) AS lost,
       ` + tgwMB + ` AS mb,
       count(DISTINCT srcaddr) AS sources
FROM {t}
WHERE {where}
GROUP BY ALL
ORDER BY flows DESC, port
LIMIT 15`,

	"talkers": `SELECT CAST(srcaddr AS VARCHAR) AS client_ip, dstaddr AS dest,
       ` + tgwMB + ` AS mb, count(*) AS flows,
       count(*) FILTER (WHERE ` + tgwLost + `) AS lost,
       string_agg(DISTINCT CAST(dstport AS VARCHAR), ', ' ORDER BY CAST(dstport AS VARCHAR)) AS ports,
       any_value(tgw_src_vpc_id) AS source_vpc, any_value(tgw_dst_vpc_id) AS dest_vpc
FROM {t}
WHERE {where}
GROUP BY 1, 2
ORDER BY mb DESC, flows DESC, client_ip, dest
LIMIT 15`,

	"requests": `SELECT time, ` + tgwOutcome + ` AS outcome, ` + tgwReason + ` AS error, CAST(srcaddr AS VARCHAR) AS client_ip, srcport,
       dstaddr AS dest, dstport AS port, coalesce(protocol_name, CAST(protocol AS VARCHAR)) AS protocol,
       packets, packets_lost, bytes, flow_direction AS direction, tgw_attachment_id AS attachment
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, srcport, dest, port, attachment
LIMIT 50`,
}

// tgwVPCWhere keeps to what a VPC sent or was sent.
func tgwVPCWhere(v string, lit func(string) string) string {
	return fmt.Sprintf("(%s = %s OR %s = %s)", tgwSrcVPC, lit(v), tgwDstVPC, lit(v))
}

func init() {
	const kind = "tgw"
	boards[kind] = &boardSpec{
		kind:   kind,
		client: "srcaddr",
		group:  "tgw_id",
		labels: logformat.DashLabels{Group: "Transit gateway", GroupAll: "All transit gateways"},
		// NODATA and SKIPDATA are no flow; a flow log may not have the field.
		base: "coalesce(log_status, 'OK') NOT IN ('NODATA', 'SKIPDATA')",
		filters: map[string]string{
			"action":     tgwOutcome, // passed or lost
			"error":      tgwReason,
			"dest":       "dstaddr",
			"port":       "dstport",
			"protocol":   "coalesce(protocol_name, CAST(protocol AS VARCHAR))",
			"attachment": "tgw_attachment_id",
			"vpc":        tgwSrcVPC, // or the destination: see tgwVPCWhere
		},
	}
	boardQueries[kind] = tgwQueries
	boardLatest[kind] = tgwLost
	boardBad[kind] = boardMeasure{tgwLost, "lost", "flows"}
	boardDims[kind] = []changeDim{
		{key: "action", label: "Outcome", expr: tgwOutcome, trivial: true},
		{key: "error", label: "Reason", expr: tgwReason},
		{key: "client_ip", label: "Source", expr: "CAST(srcaddr AS VARCHAR)", rates: true},
		{key: "dest", label: "Destination", expr: "CAST(dstaddr AS VARCHAR)", rates: true},
		{key: "port", label: "Port", expr: "CAST(dstport AS VARCHAR)", rates: true},
		{key: "protocol", label: "Protocol", expr: "coalesce(protocol_name, CAST(protocol AS VARCHAR))", rates: true},
		{key: "attachment", label: "Attachment", expr: "tgw_attachment_id", rates: true},
		{key: "group", label: "Transit gateway", expr: "{group}", rates: true},
	}
}
