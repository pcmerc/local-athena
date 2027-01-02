package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Boards are the dashboard of logs that aren't HTTP responses: what AWS WAF
// decided about each request, which network flows a VPC accepted or
// rejected, what a transit gateway passed on or lost, what Network Firewall's rules alerted on, the DNS lookups Route
// 53 Resolver answered, the connections load balancers took, the API calls
// CloudTrail recorded and the events in CloudWatch Logs. They share the HTTP dashboard's time range, comparison,
// filters, links, events and pinned panels; their figures and panels are
// their own.

// boardLogs names the logs that have a board, for messages.
const boardLogs = "AWS WAF, VPC Flow Logs, Transit Gateway, Network Firewall, Route 53 Resolver, NLB, ALB connection, ALB health check, CloudTrail, GuardDuty, Security Hub and CloudWatch logs"

// boardSpec is what a board knows of its table.
type boardSpec struct {
	kind   string // the format's name: waf, vpc, netfw, resolver, …
	client string // the client's address; "" when the logs have none (CloudWatch)
	group  string // what the group picker lists
	labels logformat.DashLabels
	// base is a condition every row counted meets: VPC's NODATA and
	// SKIPDATA records, which are no flow, are left out.
	base string
	// filters are the board's own filters, by key, as the SQL a value is
	// compared with; the shared ones (group, client_ip, country, …) are
	// read in where.
	filters map[string]string
	path    string // the request path (WAF), for the path filter
	ua      string // the user agent (WAF)
	country string // a country column the logs have (WAF), else GeoIP's
	// tls is the TLS version as the HTTP logs name it (TLSv1.2), for the
	// TLS filter (NLB, ALB connections); "" when the logs have none.
	tls string
	// target is the target, for the target filter (ALB health checks); ""
	// when the logs have none.
	target string
	// clients is a list column with every address a row names, where there
	// can be several (GuardDuty, Security Hub), for the client filter; client is the first.
	clients string
	// each is what the rows that are of one thing share, a finding's ID:
	// they are counted once (countOf, onePer). "" when every row counts.
	each string
	// names are what filters are called here, where others mean something
	// else by them.
	names map[string]string
}

// wafCounted: the request matched a COUNT rule, in the web ACL or a rule
// group. The rules let it through; set to block, they wouldn't have.
const wafCounted = `(coalesce(list_contains(json_extract_string(nonterminatingmatchingrules, '$[*].action'), 'COUNT'), false)
    OR coalesce(list_contains(json_extract_string(rulegrouplist, '$[*].nonTerminatingMatchingRules[*].action'), 'COUNT'), false))`

var boards = map[string]*boardSpec{
	"waf": {
		kind:   "waf",
		client: "client_ip",
		group:  "NULLIF(regexp_extract(webaclid, '/webacl/([^/]+)/', 1), '')",
		labels: logformat.DashLabels{Group: "Web ACL", GroupAll: "All web ACLs"},
		filters: map[string]string{
			"action": "action",
			"host":   "host",
			// The rule that decided, or one in COUNT that matched.
			"rule":  "",
			"label": "",
			// Either of them: JA4, JA3.
			"fingerprint": "ja4fingerprint, ja3fingerprint",
		},
		path:    "uri",
		ua:      "user_agent",
		country: "country",
	},
	"vpc": {
		kind:   "vpc",
		client: "srcaddr",
		// The flow log, from the file's name: AWS names each after its ID.
		group:  "NULLIF(regexp_extract(source_file, '_vpcflowlogs_[^_/]+_(fl-[0-9A-Za-z]+)_', 1), '')",
		labels: logformat.DashLabels{Group: "Flow log", GroupAll: "All flow logs"},
		base:   "action IS NOT NULL",
		filters: map[string]string{
			"action":    "action",
			"dest":      "dstaddr",
			"port":      "dstport",
			"protocol":  "coalesce(protocol_name, CAST(protocol AS VARCHAR))",
			"interface": "interface_id",
			"tag":       vpcTags,    // any of the tags a flow has
			"next_hop":  vpcNextHop, // an interface, or what it is of
			"cluster":   vpcCluster,
			"namespace": "eks_pod_namespace",
			"pod":       "eks_pod_name",
			"label":     vpcLabels, // any of the labels its pod has
		},
	},
	"netfw": {
		kind:   "netfw",
		client: "src_ip",
		group:  "firewall_name",
		labels: logformat.DashLabels{Group: "Firewall", GroupAll: "All firewalls"},
		filters: map[string]string{
			"action":   "action",
			"rule":     "", // a signature, or its ID
			"host":     "coalesce(sni, http_host)",
			"dest":     "dest_ip",
			"port":     "dest_port",
			"protocol": "proto",
		},
	},
	"nlb": {
		kind:   "nlb",
		client: "client_ip",
		group:  "elb",
		labels: logformat.DashLabels{Group: "Load balancer", GroupAll: "All load balancers"},
		filters: map[string]string{
			"action":   nlbOutcome, // completed, failed or alert
			"host":     "coalesce(domain_name, '-')",
			"dest":     "coalesce(CAST(target_ip AS VARCHAR), '-')",
			"port":     "target_port",
			"listener": "listener_id",
		},
		tls: nlbTLS,
	},
	"resolver": {
		kind:   "resolver",
		client: "srcaddr",
		group:  "vpc_id",
		labels: logformat.DashLabels{Group: "VPC", GroupAll: "All VPCs"},
		filters: map[string]string{
			"action": "firewall_rule_action",
			"domain": "", // the name, and the names under it
			"rcode":  "rcode",
			"qtype":  "query_type",
		},
	},
}

// boardFilters are the filters only boards take, by key, with what they are
// for people.
var boardFilters = []struct{ key, what string }{
	{"action", "action"}, {"rule", "rule"}, {"label", "label"}, {"host", "host"},
	{"dest", "destination"}, {"port", "port"}, {"protocol", "protocol"}, {"interface", "network interface"},
	{"domain", "domain"}, {"rcode", "response code"}, {"qtype", "record type"}, {"listener", "listener"},
	{"service", "service"}, {"event", "API call"}, {"actor", "caller"}, {"region", "region"}, {"error", "error"},
	{"level", "level"}, {"function", "function"}, {"stream", "log stream"}, {"pattern", "message"}, {"request", "request ID"},
	{"target_group", "target group"}, {"node", "load balancer node"}, {"attachment", "attachment"}, {"vpc", "VPC"},
	{"tag", "tag"}, {"next_hop", "next hop"}, {"cluster", "cluster"}, {"namespace", "namespace"}, {"pod", "pod"},
	{"fingerprint", "TLS fingerprint"}, {"resource", "resource"}, {"kind", "kind"}, {"product", "product"},
}

// boardQueries are the boards' queries, by kind.
var boardQueries = map[string]map[string]string{
	"waf": wafQueries, "vpc": vpcQueries, "netfw": netfwQueries, "resolver": resolverQueries, "nlb": nlbQueries,
}

// boardOptional are the panels left out when they are empty, by kind: of
// fields few logs have, or the findings that are closed.
var boardOptional = map[string][]string{"vpc": {"tags", "next_hops", "namespaces", "pods", "pod_labels"}, "guardduty": {"closed"}, "securityhub": {"closed"}}

// boardLatest is what the latest panel keeps to, by kind: what was turned
// away or went wrong.
var boardLatest = map[string]string{
	"waf": "action <> 'ALLOW'", "vpc": "action = 'REJECT'", "netfw": "log_type = 'alert'",
	"resolver": "(rcode <> 'NOERROR' OR firewall_rule_action IS NOT NULL)",
	"nlb":      nlbOutcome + " <> 'completed'",
}

func (f DashboardFilter) boardValue(key string) string {
	switch key {
	case "action":
		return f.Action
	case "rule":
		return f.Rule
	case "label":
		return f.Label
	case "host":
		return f.Host
	case "dest":
		return f.Dest
	case "port":
		return f.Port
	case "protocol":
		return f.Protocol
	case "interface":
		return f.Interface
	case "domain":
		return f.Domain
	case "rcode":
		return f.Rcode
	case "qtype":
		return f.QType
	case "listener":
		return f.Listener
	case "service":
		return f.Service
	case "event":
		return f.Event
	case "actor":
		return f.Actor
	case "region":
		return f.Region
	case "error":
		return f.Error
	case "level":
		return f.Level
	case "function":
		return f.Function
	case "stream":
		return f.Stream
	case "pattern":
		return f.Pattern
	case "request":
		return f.Request
	case "target_group":
		return f.TargetGroup
	case "node":
		return f.Node
	case "attachment":
		return f.Attachment
	case "vpc":
		return f.VPC
	case "tag":
		return f.Tag
	case "next_hop":
		return f.NextHop
	case "cluster":
		return f.Cluster
	case "namespace":
		return f.Namespace
	case "pod":
		return f.Pod
	case "fingerprint":
		return f.Fingerprint
	case "resource":
		return f.Resource
	case "kind":
		return f.Kind
	case "product":
		return f.Product
	}
	return ""
}

// where is the board's filters as conditions on table. Every value goes
// into the SQL through lit (quote, or a sqlArgs' bind), each time it is
// named and in the order the SQL names it, or as a number read here.
func (b *boardSpec) where(f DashboardFilter, table string, geo, routed bool, lit func(string) string) ([]string, error) {
	var w []string
	if b.base != "" {
		w = append(w, b.base)
	}
	for _, hf := range []struct{ what, v string }{
		{"target", f.Target}, {"status", f.Status}, {"TLS", f.TLS}, {"response-time", f.Latency},
	} {
		if hf.v != "" && !(hf.what == "TLS" && b.tls != "") && !(hf.what == "target" && b.target != "") {
			return nil, fmt.Errorf("the %s filter is for HTTP logs, not %s", hf.what, table)
		}
	}
	if f.TLS != "" {
		cond, ok := tlsVersions[f.TLS]
		if !ok {
			return nil, fmt.Errorf("TLS filter %q: use SSLv3, TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 or none", f.TLS)
		}
		w = append(w, "("+b.tls+") "+cond)
	}
	if f.Group != "" {
		w = append(w, b.group+" = "+lit(f.Group))
	}
	if f.Target != "" {
		w = append(w, b.target+" = "+lit(f.Target))
	}
	if b.client == "" && (f.ClientIP != "" || f.Country != "" || f.ASN != "") {
		return nil, errors.New("these logs have no client address to filter by")
	}
	switch p, isNet := parseNetwork(f.ClientIP); {
	case f.ClientIP == "":
	case b.clients == "":
		w = append(w, clientWhere(f.valuesIn(table), b.client, f.ClientIP, lit))
	case isNet:
		w = append(w, "coalesce(len(list_filter("+b.clients+", lambda ip: coalesce(ip_in(ip, "+lit(p.String())+"), false))) > 0, false)")
	default:
		w = append(w, "coalesce(list_contains("+b.clients+", "+lit(f.ClientIP)+"), false)")
	}
	for _, x := range []struct{ what, v, col string }{{"path", f.Path, b.path}, {"user agent", f.UserAgent, b.ua}, {"kind-of-client", f.UAKind, b.ua}} {
		if x.v != "" && x.col == "" {
			return nil, fmt.Errorf("these logs have no %s to filter by", x.what)
		}
	}
	if f.Path != "" {
		w = append(w, groupPath(b.path, routed)+" = "+lit(f.Path))
	}
	if f.UserAgent != "" {
		w = append(w, "coalesce("+b.ua+", '') = "+lit(f.UserAgent))
	}
	if f.UAKind != "" {
		c, err := uaKindWhere(f.valuesIn(table), b.ua, f.UAKind, lit)
		if err != nil {
			return nil, err
		}
		w = append(w, c)
	}
	if f.Country != "" && b.country != "" {
		w = append(w, "coalesce("+b.country+", '-') = "+lit(f.Country))
	}
	for _, g := range []struct{ fn, v string }{{"geo_country", f.Country}, {"geo_asn", f.ASN}} {
		if g.v == "" || g.fn == "geo_country" && b.country != "" {
			continue
		}
		if !geo {
			return nil, ErrNoGeoIP
		}
		c, err := geoWhere(f.valuesIn(table), b.client, g.fn, g.v, lit)
		if err != nil {
			return nil, err
		}
		w = append(w, c)
	}
	for _, bf := range boardFilters {
		v := f.boardValue(bf.key)
		if v == "" {
			continue
		}
		col, ok := b.filters[bf.key]
		if !ok {
			return nil, fmt.Errorf("the %s filter is not for %s", bf.what, table)
		}
		switch bf.key {
		case "action", "protocol", "rcode", "qtype", "level":
			w = append(w, "upper("+col+") = "+lit(strings.ToUpper(strings.TrimSpace(v))))
		case "port":
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("port filter %q: give a port number, 0 to 65535", v)
			}
			w = append(w, col+" = "+strconv.Itoa(n))
		case "domain":
			// DNS names are case-blind, and the log's end in a dot.
			d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
			w = append(w, "(domain = "+lit(d)+" OR ends_with(domain, "+lit("."+d)+"))")
		case "rule":
			if b.kind == "netfw" {
				w = append(w, "(signature = "+lit(v)+" OR CAST(signature_id AS VARCHAR) = "+lit(strings.TrimSpace(v))+")")
				continue
			}
			// The value is named four times: bound, it is bound four times.
			w = append(w, fmt.Sprintf(`(terminatingruleid = %s
    OR coalesce(list_contains(json_extract_string(nonterminatingmatchingrules, '$[*].ruleId'), %s), false)
    OR coalesce(list_contains(json_extract_string(rulegrouplist, '$[*].nonTerminatingMatchingRules[*].ruleId'), %s), false)
    OR coalesce(list_contains(json_extract_string(rulegrouplist, '$[*].terminatingRule.ruleId'), %s), false))`, lit(v), lit(v), lit(v), lit(v)))
		case "vpc":
			w = append(w, tgwVPCWhere(v, lit))
		case "tag", "next_hop", "fingerprint":
			w = append(w, anyOf(v, col, lit))
		case "label":
			if col != "" { // the columns that hold a pod's
				w = append(w, anyOf(v, col, lit))
				continue
			}
			w = append(w, "coalesce(list_contains(list_transform(labels, lambda l: l.name), "+lit(v)+"), false)")
		default:
			w = append(w, col+" = "+lit(v))
		}
	}
	return w, nil
}

// anyOf is SQL for a row with v in one of cols.
func anyOf(v, cols string, lit func(string) string) string {
	return "coalesce(" + lit(v) + " IN (" + cols + "), false)"
}

// boardOnly refuses a board's filters on an HTTP dashboard. Some HTTP logs
// have fingerprints too: where sees to those.
func (f DashboardFilter) boardOnly() error {
	for _, bf := range boardFilters {
		if f.boardValue(bf.key) != "" && bf.key != "fingerprint" {
			return fmt.Errorf("the %s filter is for the boards of "+boardLogs, bf.what)
		}
	}
	return nil
}

// The WAF board's queries. {counted}: the request matched a COUNT rule.
var wafQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS requests,
  count(*) FILTER (WHERE {cur} AND action = 'BLOCK') AS blocked,
  count(*) FILTER (WHERE {cur} AND action IN ('CAPTCHA', 'CHALLENGE')) AS challenged,
  count(*) FILTER (WHERE {cur} AND action <> 'BLOCK' AND {counted}) AS counted,
  count(DISTINCT client_ip) FILTER (WHERE {cur}) AS clients,
  count(DISTINCT client_ip) FILTER (WHERE {cur} AND action = 'BLOCK') AS blocked_clients,
  count(DISTINCT terminatingruleid) FILTER (WHERE {cur} AND action = 'BLOCK') AS blocking_rules,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_requests,
  count(*) FILTER (WHERE NOT ({cur}) AND action = 'BLOCK') AS prev_blocked,
  count(*) FILTER (WHERE NOT ({cur}) AND action IN ('CAPTCHA', 'CHALLENGE')) AS prev_challenged,
  count(*) FILTER (WHERE NOT ({cur}) AND action <> 'BLOCK' AND {counted}) AS prev_counted,
  count(DISTINCT client_ip) FILTER (WHERE NOT ({cur})) AS prev_clients,
  count(DISTINCT client_ip) FILTER (WHERE NOT ({cur}) AND action = 'BLOCK') AS prev_blocked_clients
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS requests,
         count(*) FILTER (WHERE action = 'ALLOW' AND NOT {counted}) AS allowed,
         count(*) FILTER (WHERE action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE') AND {counted}) AS counted,
         count(*) FILTER (WHERE action IN ('CAPTCHA', 'CHALLENGE')) AS challenged,
         count(*) FILTER (WHERE action = 'BLOCK') AS blocked,
         count(DISTINCT client_ip) FILTER (WHERE action = 'BLOCK') AS blocked_clients
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(requests, 0) AS requests, coalesce(allowed, 0) AS allowed, coalesce(counted, 0) AS counted,
       coalesce(challenged, 0) AS challenged, coalesce(blocked, 0) AS blocked, coalesce(blocked_clients, 0) AS blocked_clients
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	"rules": `SELECT terminatingruleid AS rule, action, min(terminatingruletype) AS type,
       count(*) AS requests,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(DISTINCT client_ip) AS clients,
       mode({path} ORDER BY {path}) AS top_path,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where}
  AND action <> 'ALLOW'
GROUP BY terminatingruleid, action
ORDER BY requests DESC, rule
LIMIT 15`,

	"count_rules": `WITH m AS (
  SELECT client_ip, action, {path} AS path, '' AS rule_group,
         unnest(json_extract_string(nonterminatingmatchingrules, '$[*].ruleId')) AS rule,
         unnest(json_extract_string(nonterminatingmatchingrules, '$[*].action')) AS rule_action
  FROM {t}
  WHERE {where} AND json_array_length(nonterminatingmatchingrules) > 0
  UNION ALL
  SELECT client_ip, action, path, coalesce(g->>'ruleGroupId', ''),
         unnest(json_extract_string(g, '$.nonTerminatingMatchingRules[*].ruleId')),
         unnest(json_extract_string(g, '$.nonTerminatingMatchingRules[*].action'))
  FROM (
    SELECT client_ip, action, {path} AS path, unnest(CAST(rulegrouplist AS JSON[])) AS g
    FROM {t}
    WHERE {where} AND json_array_length(rulegrouplist) > 0
  )
)
SELECT rule, coalesce(string_agg(DISTINCT NULLIF(rule_group, ''), ', '), '') AS rule_group,
       count(*) AS requests,
       count(*) FILTER (WHERE action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')) AS let_through,
       count(DISTINCT client_ip) FILTER (WHERE action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')) AS clients,
       mode(path ORDER BY path) FILTER (WHERE action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')) AS top_path
FROM m
WHERE rule_action = 'COUNT'
GROUP BY rule
ORDER BY let_through DESC, requests DESC, rule
LIMIT 15`,

	"paths": `SELECT {path} AS path, count(*) AS requests,
       count(*) FILTER (WHERE action = 'BLOCK') AS blocked,
       round(100.0 * count(*) FILTER (WHERE action = 'BLOCK') / count(*), 1) AS "blocked %",
       mode(terminatingruleid ORDER BY terminatingruleid) FILTER (WHERE action <> 'ALLOW') AS top_rule
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY blocked DESC, requests DESC, path
LIMIT 15`,

	"clients": `SELECT client_ip, min(country) AS country, count(*) AS requests,
       count(*) FILTER (WHERE action = 'BLOCK') AS blocked,
       mode(terminatingruleid ORDER BY terminatingruleid) FILTER (WHERE action <> 'ALLOW') AS top_rule,
       mode({path} ORDER BY {path}) AS top_path,
       mode(user_agent ORDER BY user_agent) AS user_agent
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY blocked DESC, requests DESC, client_ip
LIMIT 15`,

	"countries": `SELECT coalesce(country, '-') AS country, count(*) AS requests,
       count(*) FILTER (WHERE action = 'BLOCK') AS blocked,
       round(100.0 * count(*) FILTER (WHERE action = 'BLOCK') / count(*), 1) AS "blocked %",
       count(DISTINCT client_ip) AS clients
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY requests DESC, country
LIMIT 15`,

	"labels": `SELECT label, count(*) AS requests,
       count(*) FILTER (WHERE action = 'BLOCK') AS blocked,
       count(DISTINCT client_ip) AS clients
FROM (
  SELECT action, client_ip, unnest(list_transform(labels, lambda l: l.name)) AS label
  FROM {t}
  WHERE {where} AND len(labels) > 0
)
GROUP BY 1
ORDER BY requests DESC, label
LIMIT 15`,

	"requests": `SELECT time, action, terminatingruleid AS rule, client_ip, country,
       httpmethod AS method, uri AS path, user_agent, httprequest.requestid AS requestid
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, requestid
LIMIT 50`,
}

// The VPC board's queries. Flows are as the logs count them: one record per
// interface, direction and aggregation interval.
// vpcTags are the columns of a VPC flow log that hold tags' values, and
// vpcTag is the one that names a flow best: its instance's first tag, else
// its Auto Scaling group's or its interface's. vpcNextHop is where a flow
// goes next: the interface, or what it is of (a NAT gateway). All of them are
// NULL in flow logs without version 11's fields.
var (
	vpcTags    = strings.ReplaceAll(strings.Join(logformat.VPCTags, ", "), "-", "_")
	vpcTag     = "coalesce(" + vpcTags + ")"
	vpcNextHop = "next_hop_interface_id, next_hop_interface_type"
	// vpcCluster is the name of the Amazon EKS cluster a flow's pod is in,
	// from its ARN; vpcLabels are the columns of the pod's labels, and
	// vpcLabel the one that names what it is of best. NULL in flow logs
	// without version 12's fields, and for traffic that isn't a pod's.
	vpcCluster = "NULLIF(regexp_extract(eks_cluster_arn, '[^/]+$'), '')"
	vpcLabels  = strings.ReplaceAll(strings.Join(logformat.VPCPodLabels, ", "), "-", "_")
	vpcLabel   = "coalesce(eks_label_app, eks_label_app_kubernetes_io_name, eks_label_app_kubernetes_io_instance, eks_label_app_kubernetes_io_component)"
)

// vpcByLabel counts the flows of each label of a pod in one pass, but for
// what manages it (managed-by=Helm), which is no part of a cluster. The
// labels with no field of their own come in alphabetical order, so the same
// one may be in several.
var vpcByLabel = func() string {
	var value, sets, cols string
	for _, f := range logformat.VPCPodLabels {
		if strings.HasSuffix(f, "-managed-by") {
			continue
		}
		c := strings.ReplaceAll(f, "-", "_")
		value += " WHEN grouping(" + c + ") = 0 THEN " + c
		sets += ", (" + c + ")"
		cols += ", " + c
	}
	return `SELECT label, CAST(sum(p) AS BIGINT) AS pods, CAST(sum(n) AS BIGINT) AS flows, CAST(sum(rej) AS BIGINT) AS rejected,
       round(sum(b) / 1e6, 1) AS mb, round(sum(sent) / 1e6, 1) AS mb_out
FROM (
  SELECT CASE` + value + ` END AS label, count(DISTINCT eks_pod_name) AS p, count(*) AS n,
         count(*) FILTER (WHERE action = 'REJECT') AS rej, sum(bytes) AS b, sum(bytes) FILTER (WHERE flow_direction = 'egress') AS sent
  FROM {t}
  WHERE {where} AND coalesce(` + cols[2:] + `) IS NOT NULL
  GROUP BY GROUPING SETS (` + sets[2:] + `)
)
WHERE label IS NOT NULL
GROUP BY label
ORDER BY sum(b) DESC, flows DESC, label
LIMIT 20`
}()

// vpcByTag counts the flows of each tag's value in one pass: a flow with
// two tags is in both rows.
var vpcByTag = func() string {
	var value, field, sets string
	for _, f := range logformat.VPCTags {
		c := strings.ReplaceAll(f, "-", "_")
		value += " WHEN grouping(" + c + ") = 0 THEN " + c
		field += " WHEN grouping(" + c + ") = 0 THEN '" + f + "'"
		sets += ", (" + c + ")"
	}
	return `SELECT CASE` + value + ` END AS tag,
       CASE` + field + ` END AS field,
       count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected,
       round(sum(bytes) / 1e6, 1) AS mb,
       round(sum(bytes) FILTER (WHERE flow_direction = 'egress') / 1e6, 1) AS mb_out,
       count(DISTINCT interface_id) AS interfaces
FROM {t}
WHERE {where} AND ` + vpcTag + ` IS NOT NULL
GROUP BY GROUPING SETS (` + sets[2:] + `)
HAVING tag IS NOT NULL
ORDER BY mb DESC, flows DESC, tag, field
LIMIT 20`
}()

var vpcQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS flows,
  count(*) FILTER (WHERE {cur} AND action = 'REJECT') AS rejected,
  sum(bytes) FILTER (WHERE {cur}) AS bytes,
  sum(bytes) FILTER (WHERE {cur} AND action = 'REJECT') AS rejected_bytes,
  count(DISTINCT srcaddr) FILTER (WHERE {cur}) AS sources,
  count(DISTINCT srcaddr) FILTER (WHERE {cur} AND action = 'REJECT') AS rejected_sources,
  count(DISTINCT dstport) FILTER (WHERE {cur} AND action = 'REJECT') AS rejected_ports,
  count(*) FILTER (WHERE {cur} AND next_hop_interface_type IS NOT NULL) AS next_hops,
  sum(bytes) FILTER (WHERE {cur} AND action = 'ACCEPT' AND next_hop_interface_type IN ('nat_gateway', 'regional_nat_gateway')) AS nat_bytes,
  sum(bytes) FILTER (WHERE NOT ({cur}) AND action = 'ACCEPT' AND next_hop_interface_type IN ('nat_gateway', 'regional_nat_gateway')) AS prev_nat_bytes,
  count(*) FILTER (WHERE {cur} AND eks_pod_name IS NOT NULL) AS pod_flows,
  count(DISTINCT eks_pod_name) FILTER (WHERE {cur}) AS pods,
  sum(bytes) FILTER (WHERE {cur} AND eks_pod_name IS NOT NULL AND action = 'ACCEPT') AS pod_bytes,
  sum(bytes) FILTER (WHERE NOT ({cur}) AND eks_pod_name IS NOT NULL AND action = 'ACCEPT') AS prev_pod_bytes,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_flows,
  count(*) FILTER (WHERE NOT ({cur}) AND action = 'REJECT') AS prev_rejected,
  sum(bytes) FILTER (WHERE NOT ({cur})) AS prev_bytes,
  count(DISTINCT srcaddr) FILTER (WHERE NOT ({cur})) AS prev_sources,
  count(DISTINCT srcaddr) FILTER (WHERE NOT ({cur}) AND action = 'REJECT') AS prev_rejected_sources
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS flows,
         count(*) FILTER (WHERE action = 'ACCEPT') AS accepted,
         count(*) FILTER (WHERE action = 'REJECT') AS rejected,
         sum(bytes) FILTER (WHERE action = 'ACCEPT') AS bytes,
         count(DISTINCT srcaddr) FILTER (WHERE action = 'REJECT') AS rejected_sources
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(flows, 0) AS flows, coalesce(accepted, 0) AS accepted, coalesce(rejected, 0) AS rejected,
       coalesce(bytes, 0) AS bytes, coalesce(rejected_sources, 0) AS rejected_sources
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	// The sources turned away most, and what they tried: many ports on a
	// few hosts is a port scan, one port on many hosts a sweep. Answers to
	// connections of yours come in on many ports too, and are neither.
	"rejected": `WITH r AS (
  SELECT CAST(srcaddr AS VARCHAR) AS src, dstaddr, dstport, time, {started} AS started
  FROM {t}
  WHERE {where} AND action = 'REJECT'
), top AS (
  SELECT src FROM r GROUP BY 1 ORDER BY count(*) DESC, src LIMIT 15
), p AS (
  SELECT src, dstport, count(*) AS n FROM r SEMI JOIN top USING (src) GROUP BY ALL
), tp AS (
  SELECT src, string_agg(CAST(dstport AS VARCHAR), ', ' ORDER BY n DESC, dstport) FILTER (WHERE rk <= 5) AS top_ports
  FROM (SELECT *, row_number() OVER (PARTITION BY src ORDER BY n DESC, dstport) AS rk FROM p)
  GROUP BY 1
)
SELECT r.src AS client_ip, count(*) AS flows,
       count(DISTINCT dstport) AS ports, min(tp.top_ports) AS top_ports,
       count(DISTINCT dstaddr) AS hosts,
       CASE WHEN count(DISTINCT dstport) FILTER (WHERE started) >= {many} THEN 'port scan'
            WHEN count(DISTINCT dstaddr) FILTER (WHERE started AND {swept}) >= {many} THEN 'address sweep'
            ELSE '' END AS looks_like,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM r JOIN tp USING (src)
GROUP BY r.src
ORDER BY flows DESC, client_ip`,

	"ports": `SELECT dstport AS port, coalesce(protocol_name, CAST(protocol AS VARCHAR)) AS protocol,
       count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected,
       round(sum(bytes) / 1e6, 1) AS mb,
       count(DISTINCT srcaddr) AS sources
FROM {t}
WHERE {where}
GROUP BY ALL
ORDER BY flows DESC, port
LIMIT 15`,

	"talkers": `SELECT CAST(srcaddr AS VARCHAR) AS client_ip, dstaddr AS dest,
       round(sum(bytes) / 1e6, 1) AS mb, sum(packets) AS packets, count(*) AS flows,
       string_agg(DISTINCT CAST(dstport AS VARCHAR), ', ' ORDER BY CAST(dstport AS VARCHAR)) AS ports
FROM {t}
WHERE {where} AND action = 'ACCEPT'
GROUP BY 1, 2
ORDER BY sum(bytes) DESC, client_ip, dest
LIMIT 15`,

	"tags": vpcByTag,

	// Where accepted traffic went next. mb_other_az: what crossed into
	// another Availability Zone to get there.
	"next_hops": `WITH h AS (
  SELECT coalesce(` + vpcNextHop + `) AS next_hop, next_hop_interface_type AS type, next_hop_vpc_id AS vpc,
         interface_id, ` + vpcTag + ` AS tag, count(*) AS n, sum(bytes) AS b,
         sum(bytes) FILTER (WHERE az_id <> next_hop_az_id) AS other
  FROM {t}
  WHERE {where} AND action = 'ACCEPT' AND coalesce(` + vpcNextHop + `) IS NOT NULL
  GROUP BY ALL
)
SELECT next_hop, type, vpc, sum(n) AS flows, round(sum(b) / 1e6, 1) AS mb, round(sum(other) / 1e6, 1) AS mb_other_az,
       count(DISTINCT interface_id) AS interfaces, arg_max(coalesce(tag, interface_id), (b, coalesce(tag, interface_id))) AS most_from
FROM h
GROUP BY ALL
ORDER BY sum(b) DESC, next_hop
LIMIT 15`,

	// The pods in Amazon EKS and their namespaces. A flow is of the pod at
	// the interface it was logged at, so one between two pods is in both.
	"namespaces": `SELECT eks_pod_namespace AS namespace, ` + vpcCluster + ` AS cluster, count(DISTINCT eks_pod_name) AS pods, count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected,
       round(sum(bytes) / 1e6, 1) AS mb,
       round(sum(bytes) FILTER (WHERE flow_direction = 'egress') / 1e6, 1) AS mb_out
FROM {t}
WHERE {where} AND eks_pod_namespace IS NOT NULL
GROUP BY ALL
ORDER BY sum(bytes) DESC, namespace, cluster
LIMIT 15`,

	"pods": `SELECT eks_pod_name AS pod, eks_pod_namespace AS namespace, ` + vpcCluster + ` AS cluster, min(` + vpcLabel + `) AS label, count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected,
       round(sum(bytes) / 1e6, 1) AS mb,
       round(sum(bytes) FILTER (WHERE flow_direction = 'egress') / 1e6, 1) AS mb_out,
       round(sum(bytes) FILTER (WHERE az_id <> next_hop_az_id) / 1e6, 1) AS mb_other_az
FROM {t}
WHERE {where} AND eks_pod_name IS NOT NULL
GROUP BY ALL
ORDER BY sum(bytes) DESC, pod, namespace, cluster
LIMIT 20`,

	"pod_labels": vpcByLabel,

	"interfaces": `SELECT interface_id AS interface, min(interface_type) AS type, min(` + vpcTag + `) AS tag, count(*) AS flows,
       count(*) FILTER (WHERE action = 'REJECT') AS rejected,
       round(sum(bytes) / 1e6, 1) AS mb,
       count(DISTINCT srcaddr) AS sources
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY flows DESC, interface
LIMIT 15`,

	"requests": `SELECT time, action, CAST(srcaddr AS VARCHAR) AS client_ip, srcport, dstaddr AS dest, dstport AS port,
       coalesce(protocol_name, CAST(protocol AS VARCHAR)) AS protocol, packets, bytes, interface_id AS interface,
       ` + vpcTag + ` AS tag, eks_pod_name AS pod, coalesce(next_hop_interface_type, next_hop_interface_id) AS next_hop
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, client_ip, srcport, dest, port, interface
LIMIT 50`,
}

// boardGeoQueries are the panels that need GeoIP, by kind.
var boardGeoQueries = map[string]map[string]string{
	"netfw": {
		"countries": `SELECT coalesce(geo_country(src), '-') AS country, sum(n) AS events, sum(a) AS alerts,
       sum(bl) AS blocked, count(*) AS sources
FROM (
  SELECT CAST(src_ip AS VARCHAR) AS src, count(*) AS n, count(*) FILTER (WHERE log_type = 'alert') AS a,
         count(*) FILTER (WHERE action = 'blocked') AS bl
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
GROUP BY 1
ORDER BY alerts DESC, events DESC, country
LIMIT 15`,
	},
	"vpc": {
		"countries": `SELECT coalesce(geo_country(src), '-') AS country, sum(n) AS flows, sum(rej) AS rejected,
       count(*) AS sources
FROM (
  SELECT CAST(srcaddr AS VARCHAR) AS src, count(*) AS n, count(*) FILTER (WHERE action = 'REJECT') AS rej
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
GROUP BY 1
ORDER BY flows DESC, country
LIMIT 15`,
	},
}

// board runs a board's queries for the scope's table and range.
func (e *Engine) board(ctx context.Context, sc *dashScope, req DashboardRequest, started time.Time) (*Dashboard, error) {
	b, t := sc.board, sc.tbl.name
	from, to := sc.from, sc.to
	span := to.Sub(from)
	bucket := bucketFor(span)
	geo := e.geoDB() != nil

	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	where := strings.Join(append([]string{inRange}, sc.conds...), "\n  AND ")
	cmpMode, cmpFrom, cmpNote, err := comparison(req.Compare, from, to)
	if err != nil {
		return nil, err
	}
	cmpTo := cmpFrom.Add(span)
	side, err := e.side(sc, req.Side, cmpFrom, cmpTo)
	if err != nil {
		return nil, err
	}
	both := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(cmpFrom), tsLiteral(to))
	if cmpTo != from {
		both = fmt.Sprintf("(%s OR (time >= %s AND time < %s))", inRange, tsLiteral(cmpFrom), tsLiteral(cmpTo))
	}
	prevWhere := strings.Join(append([]string{both}, sc.conds...), "\n  AND ")
	backWhere := strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from.Add(-travelBack)), tsLiteral(to))}, sc.conds...), "\n  AND ")
	// The latest panel shows what was turned away, unless an action is
	// picked, or something as narrow: one call, message or request.
	latest, cwFirst, cwOnly := "", "", ""
	if f := req.Filter; f.Action == "" && f.Rcode == "" && f.Event == "" && f.Level == "" && f.Pattern == "" && f.Request == "" {
		latest = "\n  AND " + boardLatest[b.kind]
		cwFirst, cwOnly = "("+boardLatest["cloudwatch"]+") DESC, ", "\nQUALIFY kind <> 'other' OR NOT bool_or(kind <> 'other') OVER ()"
	}
	// Two passes, so a filter value (filled last) is never read as a
	// placeholder.
	fields := strings.NewReplacer("{counted}", wafCounted, "{started}", flowLogs["vpc"].started(), "{swept}", sweptSQL("r.src", "CAST(dstaddr AS VARCHAR)", "dstport"), "{many}", strconv.Itoa(scanMany), "{latest}", latest, "{cw_first}", cwFirst, "{cw_only}", cwOnly, "{path}", e.pathSQL(b.path), "{zone}", parentZone,
		"{outcome}", nlbOutcome, "{nlb_tls}", nlbTLS, "{alert_name}", nlbAlertName, "{bytes}", nlbBytes,
		"{conn_outcome}", connOutcome, "{conn_error}", connError, "{conn_ms}", connMS,
		"{trail_outcome}", trailOutcome, "{trail_root}", trailRoot, "{trail_signin}", trailSignIn, "{trail_nomfa}", trailNoMFA,
		"{trail_finding}", trailFinding, "{trail_rank}", trailRank, "{trail_resource}", trailResource, "{trail_on_user}", trailOnUser,
		"{cw_kind}", cwKind, "{cw_pattern}", cwPattern, "{cw_report}", cwReport, "{cw_timeout}", cwTimeout, "{cw_crash}", cwCrash)
	// fillFor fills in the rows: the range's, or side by side's.
	fillFor := func(where, shift string) *strings.Replacer {
		return strings.NewReplacer(
			"{t}", t, "{where}", where, "{where_back}", backWhere, "{prev_where}", prevWhere, "{in_range}", inRange, "{prev_range}", both,
			"{cur}", "("+inRange+")",
			"{interval}", fmt.Sprintf("INTERVAL '%d seconds'", bucket),
			"{from}", tsLiteral(from), "{to}", tsLiteral(to),
			"{shift}", shift,
		)
	}
	fill := fillFor(where, "")
	q := func(s string) string { return fill.Replace(fields.Replace(s)) }
	src := boardQueries[b.kind]
	queries := make(map[string]string, len(src)+3)
	before := map[string]func(context.Context) string{} // what brings more than the logs up to date
	for k, s := range src {
		queries[k] = q(s)
	}
	// Side by side: the series for the other period or group, its times
	// moved onto the range's buckets.
	if side != nil {
		sideFill := fillFor(side.where, side.shift)
		queries["side_series"] = sideFill.Replace(fields.Replace(src["series"]))
	}
	if geo {
		for k, s := range boardGeoQueries[b.kind] {
			queries[k] = q(s)
		}
	}
	if e.knownBad() && slices.Contains(knownBadKinds, b.kind) {
		queries["known_bad"] = q(knownBadSQL(b.kind))
	}
	if _, ok := flowLogs[b.kind]; ok {
		queries["scans"] = q(e.scansPanel(b.kind))
	}
	if b.kind == "waf" {
		queries["fingerprints"] = q(e.fingerprintsPanel(printLogs["waf"]))
		queries["mistaken"] = q(e.mistakenPanel(mistakenBy["waf"]))
	}
	if hasFindings(b.kind) {
		queries["clients"] = q(e.guardSeen(src["clients"], inRange))
	}
	if b.kind == "cloudtrail" && e.placesNeed() == nil {
		queries["new_places"] = q(e.newPlaces() + newPlacesOrder + "\nLIMIT 15")
	}
	if b.kind == "cloudwatch" {
		queries["guessing"] = q(loginPanel(e.guessing(), guessingOrder))
		queries[anyLogin] = q("SELECT 1 AS n FROM {t} WHERE {where} AND login IS NOT NULL AND (client_ip IS NOT NULL OR username IS NOT NULL) LIMIT 1")
		if e.placesNeed() == nil {
			queries["travel"] = q(loginPanel(e.travel(travelSQL), travelOrder))
		}
		queries["new_logins"] = q(loginPanel(e.newLogins(newLoginsSQL, "true"), newLoginsOrder))
		if _, err := e.recordTables(""); err == nil && !e.opts.Lazy {
			end, err := e.openedEnd(ctx, sc.tbl, to)
			if err != nil {
				return nil, err
			}
			queries["many_records"] = q(manySQL(end, len(sc.conds) > 0) + manyOrder + "\nLIMIT 15")
			before["many_records"] = func(ctx context.Context) string { return e.openedNote(ctx, from, to) }
		}
	}
	queries["groups"] = q(strings.ReplaceAll(`SELECT {group} AS grp, count(*) AS requests
FROM {t}
WHERE {in_range} AND {group} IS NOT NULL
GROUP BY 1
ORDER BY requests DESC, grp
LIMIT 50`, "{group}", b.group))

	d := &Dashboard{
		Kind:          b.kind,
		Traceable:     sc.tbl.format.Trace != nil,
		GeoIP:         geo,
		Table:         t,
		Tables:        sc.charted,
		Format:        sc.tbl.format.Name,
		Labels:        b.labels,
		From:          from.Format(time.RFC3339),
		To:            to.Format(time.RFC3339),
		DataFrom:      sc.dataFrom.Format(time.RFC3339),
		DataTo:        sc.dataTo.Format(time.RFC3339),
		Compare:       cmpMode,
		CompareFrom:   cmpFrom.Format(time.RFC3339),
		CompareTo:     cmpTo.Format(time.RFC3339),
		CompareNote:   cmpNote,
		BucketSeconds: bucket,
		HeatSeconds:   heatBucketFor(span),
		LatencyEdges:  LatencyEdges,
		Filter:        req.Filter,
		Panels:        make(map[string]*DashboardPanel, len(queries)),
		Groups:        []string{},
		Phases:        []string{},
		Events:        e.Events(from, to, maxDashEvents),
	}
	if side != nil {
		d.Side = side.info
	}
	if d.Traceable && sc.tbl.format.Trace.IDName != "" {
		d.TraceIDColumn = sc.tbl.format.Trace.IDName
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       = e.newQueryGroup()
		mu       sync.Mutex
		firstErr error
	)
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	wg.Go(func() {
		cs, err := e.infraChanges(ctx, from, to)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			fail(fmt.Errorf("CloudTrail changes: %w", err))
			return
		}
		d.Changes = cs
	})
	if len(e.slosOf(sc.tbl)) > 0 {
		wg.Go(func() {
			out, err := e.SLOs(ctx, t)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				fail(fmt.Errorf("objectives: %w", err))
				return
			}
			d.SLOs = out
		})
	}
	for name, q := range queries {
		wg.GoQuery(q, func() {
			note := dashQuery{before: before[name]}.ready(ctx)
			res, err := e.Query(ctx, q, 10000, "")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				fail(fmt.Errorf("%s: %w", name, err))
				return
			}
			d.Panels[name] = &DashboardPanel{SQL: q + ";", Result: res, Note: note}
		})
	}
	wg.Wait()
	if firstErr != nil {
		if errors.Is(firstErr, ErrCancelled) {
			return nil, ErrCancelled
		}
		return nil, firstErr
	}
	for _, r := range d.Panels["groups"].Result.Rows {
		if s, ok := r[0].(string); ok {
			d.Groups = append(d.Groups, s)
		}
	}
	delete(d.Panels, "groups")
	// Most applications' logs name no users: nothing about those then.
	if p := d.Panels[anyLogin]; p != nil {
		if len(p.Result.Rows) == 0 {
			delete(d.Panels, "guessing")
			delete(d.Panels, "travel")
			delete(d.Panels, "new_logins")
			// One who was in before the range can open many in it.
			if p := d.Panels["many_records"]; p != nil && len(p.Result.Rows) == 0 && p.Note == "" {
				delete(d.Panels, "many_records")
			}
		}
		delete(d.Panels, anyLogin)
	}
	// Most flow logs have neither tags nor next hops: no empty lists then.
	for _, k := range boardOptional[b.kind] {
		if p := d.Panels[k]; p != nil && len(p.Result.Rows) == 0 {
			delete(d.Panels, k)
		}
	}
	if p := d.Panels["closed"]; p != nil {
		e.withClosings(p.Result)
	}
	if p := d.Panels["findings"]; p != nil && hasFindings(b.kind) && e.ClosedProblem() != "" {
		p.Note = "The file of the findings closed here can't be read: they may count as open, and none can be closed. Start local-athena again, and the terminal says why."
	}
	d.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return d, nil
}
