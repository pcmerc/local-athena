package engine

// The boards of AWS Network Firewall and Route 53 Resolver query logs.

// parentZone is the zone a looked-up name is in: its last two labels, or
// three under a country's second level (example.co.uk).
const parentZone = `coalesce(NULLIF(regexp_extract(domain, '([^.]+\.(co|com|net|org|gov|ac|edu)\.[a-z]{2}|[^.]+\.[^.]+)$', 1), ''), domain)`

// The Network Firewall board's queries: alerts by what the rule did
// (allowed, blocked), and flows by bytes.
var netfwQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS events,
  count(*) FILTER (WHERE {cur} AND log_type = 'alert') AS alerts,
  count(*) FILTER (WHERE {cur} AND action = 'blocked') AS blocked,
  count(*) FILTER (WHERE {cur} AND log_type = 'flow') AS flows,
  sum(bytes) FILTER (WHERE {cur}) AS bytes,
  count(DISTINCT src_ip) FILTER (WHERE {cur}) AS sources,
  count(DISTINCT src_ip) FILTER (WHERE {cur} AND log_type = 'alert') AS alert_sources,
  count(DISTINCT signature_id) FILTER (WHERE {cur} AND log_type = 'alert') AS signatures,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_events,
  count(*) FILTER (WHERE NOT ({cur}) AND log_type = 'alert') AS prev_alerts,
  count(*) FILTER (WHERE NOT ({cur}) AND action = 'blocked') AS prev_blocked,
  count(*) FILTER (WHERE NOT ({cur}) AND log_type = 'flow') AS prev_flows,
  sum(bytes) FILTER (WHERE NOT ({cur})) AS prev_bytes,
  count(DISTINCT src_ip) FILTER (WHERE NOT ({cur}) AND log_type = 'alert') AS prev_alert_sources
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS events,
         count(*) FILTER (WHERE log_type = 'alert') AS alerts,
         count(*) FILTER (WHERE log_type = 'alert' AND coalesce(action, '') <> 'blocked') AS alerted,
         count(*) FILTER (WHERE action = 'blocked') AS blocked,
         count(*) FILTER (WHERE log_type = 'flow') AS flows,
         sum(bytes) AS bytes,
         count(DISTINCT src_ip) FILTER (WHERE log_type = 'alert') AS alert_sources
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(events, 0) AS events, coalesce(alerts, 0) AS alerts, coalesce(alerted, 0) AS alerted,
       coalesce(blocked, 0) AS blocked, coalesce(flows, 0) AS flows, coalesce(bytes, 0) AS bytes,
       coalesce(alert_sources, 0) AS alert_sources
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	"signatures": `SELECT signature, signature_id AS sid, string_agg(DISTINCT action, ', ' ORDER BY action) AS action,
       min(severity) AS severity, min(category) AS category,
       count(*) AS alerts, count(DISTINCT src_ip) AS sources,
       mode(coalesce(sni, http_host, CAST(dest_ip AS VARCHAR)) ORDER BY coalesce(sni, http_host, CAST(dest_ip AS VARCHAR))) AS top_dest,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND log_type = 'alert'
GROUP BY signature, signature_id
ORDER BY alerts DESC, sid
LIMIT 15`,

	"sources": `SELECT CAST(src_ip AS VARCHAR) AS client_ip,
       count(*) FILTER (WHERE log_type = 'alert') AS alerts,
       count(*) FILTER (WHERE action = 'blocked') AS blocked,
       count(DISTINCT signature_id) AS signatures,
       mode(signature ORDER BY signature) AS top_signature,
       count(*) FILTER (WHERE log_type = 'flow') AS flows,
       round(sum(bytes) / 1e6, 1) AS mb,
       count(DISTINCT dest_ip) AS dests
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY blocked DESC, alerts DESC, sum(bytes) DESC NULLS LAST, client_ip
LIMIT 15`,

	"dests": `SELECT CAST(dest_ip AS VARCHAR) AS dest, mode(coalesce(sni, http_host) ORDER BY coalesce(sni, http_host)) AS name,
       count(*) FILTER (WHERE log_type = 'alert') AS alerts,
       count(*) FILTER (WHERE action = 'blocked') AS blocked,
       count(*) FILTER (WHERE log_type = 'flow') AS flows,
       round(sum(bytes) / 1e6, 1) AS mb,
       count(DISTINCT src_ip) AS sources
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY alerts DESC, sum(bytes) DESC NULLS LAST, dest
LIMIT 15`,

	"names": `SELECT coalesce(sni, http_host) AS host, count(*) AS events,
       count(*) FILTER (WHERE log_type = 'alert') AS alerts,
       count(*) FILTER (WHERE action = 'blocked') AS blocked,
       count(DISTINCT src_ip) AS sources
FROM {t}
WHERE {where} AND coalesce(sni, http_host) IS NOT NULL
GROUP BY 1
ORDER BY alerts DESC, events DESC, host
LIMIT 15`,

	"ports": `SELECT dest_port AS port, proto AS protocol, count(*) AS events,
       count(*) FILTER (WHERE log_type = 'alert') AS alerts,
       count(*) FILTER (WHERE action = 'blocked') AS blocked,
       round(sum(bytes) / 1e6, 1) AS mb,
       count(DISTINCT src_ip) AS sources
FROM {t}
WHERE {where}
GROUP BY ALL
ORDER BY events DESC, port
LIMIT 15`,

	"requests": `SELECT time, action, signature, CAST(src_ip AS VARCHAR) AS client_ip, src_port,
       CAST(dest_ip AS VARCHAR) AS dest, dest_port AS port, proto AS protocol, app_proto,
       coalesce(sni, http_host) AS name
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, src_port, dest, port, signature
LIMIT 50`,
}

// The Resolver board's queries. A query DNS Firewall blocked counts as
// blocked whatever answer it got; the others by their response code.
var resolverQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS queries,
  count(*) FILTER (WHERE {cur} AND rcode = 'NXDOMAIN') AS nxdomain,
  count(*) FILTER (WHERE {cur} AND rcode = 'SERVFAIL') AS servfail,
  count(*) FILTER (WHERE {cur} AND rcode NOT IN ('NOERROR', 'NXDOMAIN', 'SERVFAIL')) AS other_failed,
  count(*) FILTER (WHERE {cur} AND firewall_rule_action = 'BLOCK') AS blocked,
  count(*) FILTER (WHERE {cur} AND firewall_rule_action = 'ALERT') AS alerted,
  count(DISTINCT srcaddr) FILTER (WHERE {cur}) AS clients,
  count(DISTINCT srcaddr) FILTER (WHERE {cur} AND rcode = 'NXDOMAIN') AS nxdomain_clients,
  count(DISTINCT domain) FILTER (WHERE {cur}) AS domains,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_queries,
  count(*) FILTER (WHERE NOT ({cur}) AND rcode = 'NXDOMAIN') AS prev_nxdomain,
  count(*) FILTER (WHERE NOT ({cur}) AND rcode = 'SERVFAIL') AS prev_servfail,
  count(*) FILTER (WHERE NOT ({cur}) AND firewall_rule_action = 'BLOCK') AS prev_blocked,
  count(DISTINCT srcaddr) FILTER (WHERE NOT ({cur}) AND rcode = 'NXDOMAIN') AS prev_nxdomain_clients,
  count(DISTINCT domain) FILTER (WHERE NOT ({cur})) AS prev_domains
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS queries,
         count(*) FILTER (WHERE NOT blocked AND rcode = 'NOERROR') AS answered,
         count(*) FILTER (WHERE NOT blocked AND rcode = 'NXDOMAIN') AS nxdomain,
         count(*) FILTER (WHERE NOT blocked AND rcode = 'SERVFAIL') AS servfail,
         count(*) FILTER (WHERE NOT blocked AND coalesce(rcode, '') NOT IN ('NOERROR', 'NXDOMAIN', 'SERVFAIL')) AS other,
         count(*) FILTER (WHERE blocked) AS blocked,
         count(DISTINCT srcaddr) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain_clients
  FROM (SELECT *, coalesce(firewall_rule_action = 'BLOCK', false) AS blocked FROM {t} WHERE {where})
  GROUP BY 1
)
SELECT bucket, coalesce(queries, 0) AS queries, coalesce(answered, 0) AS answered, coalesce(nxdomain, 0) AS nxdomain,
       coalesce(servfail, 0) AS servfail, coalesce(other, 0) AS other, coalesce(blocked, 0) AS blocked,
       coalesce(nxdomain_clients, 0) AS nxdomain_clients
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	"domains": `SELECT domain, count(*) AS queries, count(DISTINCT srcaddr) AS clients, mode(query_type ORDER BY query_type) AS usual_type,
       count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain,
       count(*) FILTER (WHERE rcode = 'SERVFAIL') AS servfail,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY queries DESC, domain
LIMIT 15`,

	// By zone: a flood of made-up names, each failing once, is one row.
	"failing": `SELECT zone AS domain, count(*) AS failed,
       count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain,
       count(*) FILTER (WHERE rcode = 'SERVFAIL') AS servfail,
       count(*) FILTER (WHERE rcode NOT IN ('NXDOMAIN', 'SERVFAIL')) AS other,
       count(DISTINCT name) AS names, mode(name ORDER BY name) AS top_name,
       count(DISTINCT srcaddr) AS clients,
       mode(CAST(srcaddr AS VARCHAR) ORDER BY CAST(srcaddr AS VARCHAR)) AS client_ip,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM (
  SELECT {zone} AS zone, domain AS name, rcode, srcaddr, time
  FROM {t}
  WHERE {where} AND rcode <> 'NOERROR'
)
GROUP BY zone
ORDER BY failed DESC, domain
LIMIT 15`,

	// Data sent out over DNS (and a malware's made-up names) shows as a zone
	// with a great many names under it, each long, random-looking and asked
	// for once. bits: the Shannon entropy of the part under the zone, per
	// character: about 2.5 to 3 for words, near 4 for hex and more for
	// base32 or base64.
	"tunneling": `WITH n AS (
  SELECT domain, {zone} AS zone, count(*) AS n, count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nx,
         mode(CAST(srcaddr AS VARCHAR) ORDER BY CAST(srcaddr AS VARCHAR)) AS client
  FROM {t}
  WHERE {where}
  GROUP BY 1, 2
), s AS (
  SELECT *, replace(left(domain, length(domain) - length(zone) - 1), '.', '') AS sub
  FROM n
  WHERE length(domain) > length(zone) + 1 AND zone NOT IN ('in-addr.arpa', 'ip6.arpa')
), scored AS (
  SELECT *, CASE WHEN length(sub) >= 12 THEN (
    SELECT -sum(c / length(sub) * log2(c / length(sub)))
    FROM (SELECT count(*) AS c FROM unnest(string_split(sub, '')) AS t(ch) GROUP BY ch)) END AS bits
  FROM s
), z AS (
  SELECT zone AS domain, count(*) AS names, sum(n) AS queries,
         round(avg(length(sub)), 1) AS avg_length, round(avg(bits), 2) AS bits,
         round(100.0 * sum(nx) / sum(n), 1) AS "nxdomain %",
         count(DISTINCT client) AS clients, mode(client ORDER BY client) AS client_ip,
         max_by(scored.domain, (length(scored.domain), scored.domain)) AS longest
  FROM scored
  GROUP BY 1
  HAVING count(*) >= 10 AND avg(length(sub)) >= 12
)
SELECT domain, names, queries, avg_length, bits, "nxdomain %", clients, client_ip,
       CASE WHEN ` + tunnelLooks + ` THEN 'data in DNS?' ELSE '' END AS looks_like,
       longest
FROM z
ORDER BY looks_like DESC, names * coalesce(bits, 0) DESC, domain
LIMIT 15`,

	"clients": `SELECT CAST(srcaddr AS VARCHAR) AS client_ip, mode(instance ORDER BY instance) AS instance, count(*) AS queries,
       count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain,
       count(*) FILTER (WHERE rcode = 'SERVFAIL') AS servfail,
       count(*) FILTER (WHERE firewall_rule_action = 'BLOCK') AS blocked,
       count(DISTINCT domain) AS names, mode(domain ORDER BY domain) AS top_domain
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY count(*) FILTER (WHERE rcode <> 'NOERROR' OR firewall_rule_action = 'BLOCK') DESC, queries DESC, client_ip
LIMIT 15`,

	"rcodes": `SELECT rcode, count(*) AS queries,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(DISTINCT srcaddr) AS clients, mode(domain ORDER BY domain) AS top_domain
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY queries DESC, rcode
LIMIT 15`,

	"types": `SELECT query_type AS type, count(*) AS queries,
       count(*) FILTER (WHERE rcode <> 'NOERROR') AS failed,
       count(DISTINCT srcaddr) AS clients
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY queries DESC, type
LIMIT 15`,

	"firewall": `SELECT domain, firewall_rule_action AS action, count(*) AS queries,
       count(DISTINCT srcaddr) AS clients, mode(CAST(srcaddr AS VARCHAR) ORDER BY CAST(srcaddr AS VARCHAR)) AS client_ip,
       min(firewall_rule_group_id) AS rule_group,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND firewall_rule_action IS NOT NULL
GROUP BY 1, 2
ORDER BY queries DESC, domain
LIMIT 15`,

	"requests": `SELECT time, CAST(srcaddr AS VARCHAR) AS client_ip, instance, domain, query_type AS type, rcode,
       firewall_rule_action AS firewall, answer_count AS answers
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, domain, type
LIMIT 50`,
}
