package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
)

// Explaining a stretch of a board (AWS WAF, VPC Flow Logs): as on the HTTP
// dashboard, the stretch against the rest of the range with the same
// filters, but by the board's own measure: what was turned away (blocked
// requests, rejected flows) in place of errors, and the board's own
// dimensions (rules, hosts, ports, interfaces…) in place of targets.

// boardMeasure is what a board counts as turned away, its name, and what
// the board counts.
type boardMeasure struct{ sql, name, unit string }

// boardBad is each board's measure.
var boardBad = map[string]boardMeasure{
	"waf":      {"action = 'BLOCK'", "blocked", "requests"},
	"vpc":      {"action = 'REJECT'", "rejected", "flows"},
	"netfw":    {"action = 'blocked'", "blocked", "events"},
	"resolver": {"(rcode <> 'NOERROR' OR firewall_rule_action = 'BLOCK')", "failed", "queries"},
	"nlb":      {nlbOutcome + " <> 'completed'", "failed or alerted", "connections"},
}

// boardDims are what a board's explanation looks at the change in. A dim
// with rates also has its turned-away rate compared; the rest (the action,
// the rule that decided) only change in number.
var boardDims = map[string][]changeDim{
	"waf": {
		{key: "action", label: "Action", expr: "action", trivial: true},
		{key: "rule", label: "Rule", expr: "terminatingruleid"},
		{key: "client_ip", label: "Client", expr: "CAST(client_ip AS VARCHAR)", rates: true},
		{key: "country", label: "Country", expr: "coalesce(country, '-')", rates: true},
		{key: "path", label: "Path", expr: "{path}", rates: true},
		{key: "host", label: "Host", expr: "host", rates: true},
		{key: "user_agent", label: "User agent", expr: "coalesce(user_agent, '')", rates: true},
		{key: "fingerprint", label: "TLS fingerprint", expr: fingerprintSQL, rates: true},
		{key: "group", label: "Web ACL", expr: "{group}", rates: true},
	},
	"vpc": {
		{key: "action", label: "Action", expr: "action", trivial: true},
		{key: "client_ip", label: "Source", expr: "CAST(srcaddr AS VARCHAR)", rates: true},
		{key: "dest", label: "Destination", expr: "CAST(dstaddr AS VARCHAR)", rates: true},
		{key: "port", label: "Port", expr: "CAST(dstport AS VARCHAR)", rates: true},
		{key: "protocol", label: "Protocol", expr: "coalesce(protocol_name, CAST(protocol AS VARCHAR))", rates: true},
		{key: "interface", label: "Network interface", expr: "interface_id", rates: true},
		{key: "tag", label: "Tag", expr: vpcTag, rates: true},
		{key: "next_hop", label: "Next hop", expr: "coalesce(" + vpcNextHop + ")"},
		{key: "namespace", label: "Namespace", expr: "eks_pod_namespace", rates: true},
		{key: "label", label: "Pod label", expr: vpcLabel, rates: true},
		{key: "pod", label: "Pod", expr: "eks_pod_name", rates: true},
		{key: "group", label: "Flow log", expr: "{group}", rates: true},
	},
	"netfw": {
		{key: "action", label: "Action", expr: "action", trivial: true},
		{key: "rule", label: "Signature", expr: "coalesce(signature, CAST(signature_id AS VARCHAR))"},
		{key: "client_ip", label: "Source", expr: "CAST(src_ip AS VARCHAR)", rates: true},
		{key: "dest", label: "Destination", expr: "CAST(dest_ip AS VARCHAR)", rates: true},
		{key: "port", label: "Port", expr: "CAST(dest_port AS VARCHAR)", rates: true},
		{key: "protocol", label: "Protocol", expr: "proto", rates: true},
		{key: "host", label: "Server name", expr: "coalesce(sni, http_host)", rates: true},
		{key: "group", label: "Firewall", expr: "{group}", rates: true},
	},
	// A domain is the zone a name is in, so that a flood of names asked
	// for once each (data sent out over DNS, a malware's random names)
	// shows as the one zone they are under.
	"resolver": {
		{key: "rcode", label: "Response code", expr: "rcode"},
		{key: "action", label: "DNS Firewall", expr: "firewall_rule_action"},
		{key: "domain", label: "Domain", expr: "{zone}", rates: true},
		{key: "client_ip", label: "Client", expr: "CAST(srcaddr AS VARCHAR)", rates: true},
		{key: "qtype", label: "Record type", expr: "query_type", rates: true},
		{key: "group", label: "VPC", expr: "{group}", rates: true},
	},
	"nlb": {
		{key: "action", label: "Outcome", expr: nlbOutcome, trivial: true},
		{key: "host", label: "Server name", expr: "coalesce(domain_name, '-')", rates: true},
		{key: "client_ip", label: "Client", expr: "CAST(client_ip AS VARCHAR)", rates: true},
		{key: "tls", label: "TLS version", expr: "coalesce(" + nlbTLS + ", 'none')", rates: true, unsaid: "none"},
		{key: "dest", label: "Target", expr: "coalesce(CAST(target_ip AS VARCHAR), '-')", rates: true},
		{key: "listener", label: "Listener", expr: "listener_id", rates: true},
		{key: "group", label: "Load balancer", expr: "{group}", rates: true},
	},
}

// boardFiltered says which of a board's dims f filters by already: every
// row has the same value of those.
func boardFiltered(f DashboardFilter) map[string]bool {
	return map[string]bool{
		"action": f.Action != "", "rule": f.Rule != "", "client_ip": f.ClientIP != "", "country": f.Country != "",
		"path": f.Path != "", "host": f.Host != "", "user_agent": f.UserAgent != "", "group": f.Group != "",
		"dest": f.Dest != "", "port": f.Port != "", "protocol": f.Protocol != "", "interface": f.Interface != "",
		"asn": f.ASN != "", "source": f.Source != "",
		"domain": f.Domain != "", "rcode": f.Rcode != "", "qtype": f.QType != "",
		"tls": f.TLS != "", "listener": f.Listener != "",
		"service": f.Service != "", "event": f.Event != "", "actor": f.Actor != "", "region": f.Region != "", "error": f.Error != "",
		"level": f.Level != "", "function": f.Function != "", "stream": f.Stream != "", "pattern": f.Pattern != "",
		"target": f.Target != "", "target_group": f.TargetGroup != "", "node": f.Node != "",
		"attachment": f.Attachment != "", "vpc": f.VPC != "", "tag": f.Tag != "", "next_hop": f.NextHop != "",
		"namespace": f.Namespace != "", "label": f.Label != "", "pod": f.Pod != "", "fingerprint": f.Fingerprint != "", "resource": f.Resource != "", "kind": f.Kind != "", "product": f.Product != "",
	}
}

// explainBoard compares the stretch [sf, st) of a board's range with the
// rest of it.
func (e *Engine) explainBoard(ctx context.Context, sc *dashScope, req ExplainRequest, sf, st, started time.Time) (*Explanation, error) {
	b, t := sc.board, sc.tbl.name
	bad := boardBad[b.kind]
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))
	sel := fmt.Sprintf("(time >= %s AND time < %s)", tsLiteral(sf), tsLiteral(st))
	// The list shows its SQL, to run again from the SQL view, so it quotes
	// the filters' values, as the board's panels do; the totals only run
	// here, so they bind them as parameters, as the HTTP explanation's do.
	where := strings.Join(append([]string{inRange}, sc.conds...), "\n  AND ")
	var args sqlArgs
	bound, err := e.filterConds(nil, b, t, sc.filter, args.bind)
	if err != nil {
		return nil, err
	}
	whereBound := strings.Join(append([]string{inRange}, bound...), "\n  AND ")
	fields := strings.NewReplacer("{path}", e.pathSQL(b.path), "{group}", b.group, "{bad}", bad.sql, "{zone}", parentZone)
	// Filled last, so a filter's value is never read as a placeholder.
	rows := onePer(b.kind, t, inRange, sel)
	fill := func(where string) *strings.Replacer {
		return strings.NewReplacer("{t}", rows, "{prev_where}", where, "{cur}", sel)
	}
	q := func(s string) string { return fill(where).Replace(fields.Replace(s)) }

	x := &Explanation{Kind: b.kind, Table: t, Unit: bad.unit, BadName: bad.name,
		From: FormatTime(sf, "TIMESTAMP"), To: FormatTime(st, "TIMESTAMP"),
		RangeFrom: FormatTime(sc.from, "TIMESTAMP"), RangeTo: FormatTime(sc.to, "TIMESTAMP")}
	var n, bn, nb, bnb int64
	err = e.db.QueryRowContext(ctx, fill(whereBound).Replace(fields.Replace(`SELECT
  count(*) FILTER (WHERE {cur}), count(*) FILTER (WHERE NOT {cur}),
  count(*) FILTER (WHERE {cur} AND {bad}), count(*) FILTER (WHERE NOT {cur} AND {bad})
FROM {t}
WHERE {prev_where}`)), args...).Scan(&n, &bn, &nb, &bnb)
	if err != nil {
		return nil, explainErr(ctx, err)
	}
	selMin := st.Sub(sf).Minutes()
	restMin := sc.to.Sub(sc.from).Minutes() - selMin
	x.Selected = boardFigures(n, nb, selMin)
	x.Rest = boardFigures(bn, bnb, restMin)

	geo, sources := e.geoDB() != nil && b.client != "", e.severalSources()
	if c := boardChangesSQL(b.kind, req.Filter, geo, sources); c != "" && n > 0 && bn > 0 {
		x.SQL = q(c)
		if x.Result, err = e.Query(ctx, x.SQL, 100, ""); err != nil {
			return nil, explainErr(ctx, err)
		}
	}
	if x.Few, err = e.explainFew(ctx, nb, bnb, bad.name+" "+unitOf(nb, bad.unit), bad.unit, bad.sql,
		boardDimsOf(b.kind, geo, sources), boardFiltered(req.Filter), q); err != nil {
		return nil, explainErr(ctx, err)
	}
	x.Elapsed = float64(time.Since(started).Microseconds()) / 1000
	return x, nil
}

// boardFigures are a period's requests (or flows), their rate per minute
// and the share of them turned away.
func boardFigures(n, bad int64, minutes float64) ExplainFigures {
	f := ExplainFigures{Requests: n}
	if minutes > 0 {
		f.PerMin = float64(n) / minutes
	}
	if n > 0 {
		r := 100 * float64(bad) / float64(n)
		f.Bad = &r
	}
	return f
}

// boardGeoCountry says whether a board's clients get GeoIP's country: WAF
// has one in its logs, and Resolver's are inside a VPC.
func boardGeoCountry(kind string) bool {
	return kind == "vpc" || kind == "netfw" || kind == "nlb" || kind == "alb-conn" || kind == "cloudtrail" || hasFindings(kind)
}

// boardDimsOf are the board's dims, with where its clients are and the
// source when there are several.
func boardDimsOf(kind string, geo, sources bool) []changeDim {
	dims := append([]changeDim(nil), boardDims[kind]...)
	if geo {
		if boardGeoCountry(kind) {
			dims = append(dims, changeDim{key: "country", label: "Country", rates: true})
		}
		dims = append(dims, changeDim{key: "asn", label: "Network", rates: true})
	}
	if sources {
		dims = append(dims, changeDim{key: "source", label: "Source", expr: "log_source(source_file)", rates: true})
	}
	return dims
}

// boardChangesSQL is the board's explanation query, with the placeholders
// of explainBoard: {cur} the stretch, {prev_where} the whole range, and
// {bad} what was turned away. Its columns are the what changed panel's.
func boardChangesSQL(kind string, f DashboardFilter, geo, sources bool) string {
	bad := boardBad[kind]
	dims := boardDimsOf(kind, geo, sources)
	geoCountry := boardGeoCountry(kind)
	set := boardFiltered(f)
	var cols, sets, keys, values, rates, labels []string
	for _, d := range dims {
		col := "d_" + d.key
		if d.expr != "" {
			cols = append(cols, d.expr+" AS "+col)
		}
		labels = append(labels, fmt.Sprintf("WHEN %s THEN %s", alb.SQLString(d.key), alb.SQLString(d.label)))
		if set[d.key] {
			continue
		}
		sets = append(sets, "("+col+")")
		keys = append(keys, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, alb.SQLString(d.key)))
		values = append(values, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, col))
		if d.rates {
			rates = append(rates, alb.SQLString(d.key))
		}
	}
	if len(sets) == 0 {
		return ""
	}
	rated := "false"
	if len(rates) > 0 {
		rated = "v.filter_key IN (" + strings.Join(rates, ", ") + ")"
	}
	// Each client's place, worked out once.
	lookups, join := "", ""
	if geo {
		country := ""
		if geoCountry {
			country = "coalesce(geo_country(ip), '-') AS d_country, "
		}
		lookups = `,
located AS (
  SELECT ip, ` + country + `coalesce('AS' || geo_asn(ip), '-') AS d_asn
  FROM (SELECT DISTINCT d_client_ip AS ip FROM logrows)
)`
		join = " LEFT JOIN located ON located.ip = logrows.d_client_ip"
	}
	minN := fmt.Sprint(minPrev)
	return `WITH logrows AS (
  SELECT {cur} AS cur, coalesce({bad}, false) AS bad,
         ` + strings.Join(cols, ",\n         ") + `
  FROM {t}
  WHERE {prev_where}
)` + lookups + `,
base AS (SELECT * FROM logrows` + join + `),
g AS MATERIALIZED (
  SELECT CASE ` + strings.Join(keys, " ") + ` END AS filter_key,
         CASE ` + strings.Join(values, " ") + ` END AS value,
         count(*) FILTER (WHERE cur) AS n,
         count(*) FILTER (WHERE NOT cur) AS pn,
         count(*) FILTER (WHERE cur AND bad) AS nb,
         count(*) FILTER (WHERE NOT cur AND bad) AS pnb
  FROM base
  GROUP BY GROUPING SETS (` + strings.Join(sets, ", ") + `, ())
),
whole AS (SELECT n, pn, nb, pnb FROM g WHERE filter_key IS NULL),
v AS (
  SELECT g.* FROM g, whole
  WHERE g.filter_key IS NOT NULL AND g.value IS NOT NULL AND whole.n > 0 AND whole.pn > 0
    AND NOT (g.n = whole.n AND g.pn = whole.pn)
),
-- How much each dimension grew as a rule, as on the HTTP dashboard (a
-- median of 0 goes by the whole).
growth AS (
  SELECT filter_key, median(n / pn) AS growth
  FROM v
  WHERE pn >= ` + minN + ` AND filter_key <> 'action'
  GROUP BY 1
  HAVING count(*) >= 3
),
-- Turned away beyond what the value's own rate in the rest of the range
-- (or the whole range's, for values seldom seen there) would explain, and
-- beyond everything's rate in the stretch.
rated AS (
  SELECT v.filter_key, v.value, v.nb AS x, v.pnb AS px, v.n, v.pn, whole.n AS wn, whole.nb AS wx,
         v.nb - v.n * greatest(CASE WHEN v.pn >= ` + minN + ` THEN v.pnb / v.pn ELSE whole.pnb / whole.pn END, whole.nb / whole.n) AS excess
  FROM v, whole
  WHERE ` + rated + `
),
changes AS (
  SELECT filter_key, value, ` + alb.SQLString(bad.name+" rate") + ` AS change,
         CASE WHEN pn = 0 THEN 'new' ELSE format('{:.1f}%', 100.0 * px / pn) END AS before,
         format('{:.1f}%', 100.0 * x / n) AS now,
         format(` + alb.SQLString("{:.0f}% of "+bad.name) + `, 100.0 * excess / wx) AS impact,
         excess / wx AS score
  FROM rated
  WHERE x >= 5 AND excess >= 5 AND x >= 1.5 * (x - excess) AND x * wn >= 2 * wx * n
  UNION ALL
  -- More or fewer than in the rest of the range, the usual growth aside,
  -- as shares: the two periods differ in length.
  SELECT filter_key, value, ` + alb.SQLString(bad.unit) + ` AS change,
         ` + countCol("v.pn", "whole.pn", true) + ` AS before,
         ` + countCol("v.n", "whole.n", true) + ` AS now,
         CASE WHEN v.pn = 0 THEN 'new'
              WHEN v.n = 0 THEN 'stopped'
              WHEN v.n > e.expected THEN format('{:.1f}× as many', v.n / e.expected)
              ELSE format('{:.0f}% fewer', 100 - 100.0 * v.n / e.expected) END AS impact,
         abs(v.n - e.expected) / whole.n AS score
  FROM v CROSS JOIN whole LEFT JOIN growth USING (filter_key),
       LATERAL (SELECT v.pn * coalesce(NULLIF(growth.growth, 0), whole.n / whole.pn) AS expected) AS e
  WHERE abs(v.n - e.expected) >= greatest(20, 0.01 * whole.n)
    AND (v.n >= 2 * e.expected OR (v.n <= 0.5 * e.expected AND v.pn >= ` + minN + `))
)
SELECT CASE filter_key ` + strings.Join(labels, " ") + ` END AS what,
       value, change, before, now, impact, filter_key
FROM changes, whole
WHERE whole.n > 0 AND whole.pn > 0 AND score >= 0.05
-- A fingerprint leads only where nothing plainer says about as much.
ORDER BY score - CASE WHEN filter_key = 'fingerprint' THEN 0.05 ELSE 0 END DESC, what, value
LIMIT 15`
}
