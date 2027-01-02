package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The boards of findings: what Amazon GuardDuty, and what AWS Security Hub
// and the tools that send it theirs, found in the account, by how serious it
// is. A finding is written again each time it is seen again or changes, so
// everything here counts it once, as its newest row in what is looked at has
// it. One that is closed, in AWS or here (closing.go), counts nowhere but in
// the list of those and in the chart, which says what was found when.

const (
	// guardEach is what tells one finding from another.
	guardEach = "id"
	// guardResource is what a finding is about: for an access key, whose.
	guardResource = "coalesce(resource_id, actor)"
	// findingOpen: nobody has dealt with it, as a row has it. What it was
	// closed as here, it stays until it is seen after that or is worse.
	findingOpen = "(NOT coalesce(archived, false) AND NOT " + closedFunc + "(id, coalesce(severity_level, ''), coalesce(last_seen, time)))"
	// findingRank puts how serious findings are in order, in whole levels: a
	// GuardDuty finding goes from 5 to 5.5 without being more serious.
	findingRank = "coalesce(list_position(['informational', 'low', 'medium', 'high', 'critical'], severity_level), 0)"
	// findingOnce picks each finding's newest row.
	findingOnce = "QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1"
)

// findingTold is what a rule for new findings, the digest and a
// before-and-after comparison tell of, by kind. GuardDuty's low ones are
// mostly the internet knocking. How things are set up, and which known
// vulnerabilities they have, is a list to work through and no news, unless
// it is serious.
var findingTold = map[string]string{
	"guardduty": "severity >= 4",
	"securityhub": "severity >= CASE WHEN kind IN (" + logformat.SQLString(logformat.HubVulnerability) + ", " + logformat.SQLString(logformat.HubPosture) + ", " +
		logformat.SQLString(logformat.HubOther) + ") THEN 7 ELSE 4 END",
}

// hasFindings says whether a kind's rows are of findings.
func hasFindings(kind string) bool {
	b := boards[kind]
	return b != nil && b.each != ""
}

// onePer is a board's rows with each finding there once, its newest of
// those that meet where (and once for each value of part, if given), without
// the closed ones; a table whose rows are of one thing each as it is.
func onePer(kind, t, where, part string) string {
	if !hasFindings(kind) {
		return t
	}
	if part != "" {
		part = ", " + part
	}
	return "(SELECT * FROM (SELECT * FROM " + t + " WHERE " + where + " QUALIFY row_number() OVER (PARTITION BY " + boards[kind].each + part + " ORDER BY time DESC, events DESC) = 1) WHERE " + findingOpen + ")"
}

// countOf is how a kind's rows are counted: as many as there are, or each
// finding once.
func countOf(kind string) string {
	if hasFindings(kind) {
		return "count(DISTINCT " + boards[kind].each + ")"
	}
	return "count(*)"
}

// guardAll is the start of a panel's query: n, the findings in the range,
// each as its newest row there has it, and a, those of them that the filters
// are for. {json} are the columns with a finding whole, which take long to
// carry along.
const guardAll = `WITH n AS (
  SELECT * EXCLUDE ({json})
  FROM {t}
  WHERE {in_range}
  ` + findingOnce + `
), a AS (
  SELECT *, ` + findingOpen + ` AS open
  FROM n
  WHERE {where}
)`

// guardLatest is guardAll with f, the open ones.
const guardLatest = guardAll + `, f AS (SELECT * FROM a WHERE open)`

// guardWorst is the most serious level of several findings.
const guardWorst = "arg_max(severity_level, severity)"

// findingQueries are the panels both boards of findings have.
var findingQueries = map[string]string{
	"totals": `WITH n AS (
  SELECT * EXCLUDE ({json}), {cur} AS cur
  FROM {t}
  WHERE {prev_range}
  QUALIFY row_number() OVER (PARTITION BY id, {cur} ORDER BY time DESC, events DESC) = 1
), a AS (
  SELECT *, ` + findingOpen + ` AS open
  FROM n
  WHERE {prev_where}
), f AS (SELECT * FROM a WHERE open)
SELECT
  count(*) FILTER (WHERE cur) AS findings,
  count(*) FILTER (WHERE cur AND created >= {from}) AS new_findings,
  count(*) FILTER (WHERE cur AND severity_level = 'critical') AS critical,
  count(*) FILTER (WHERE cur AND severity_level = 'high') AS high,
  count(*) FILTER (WHERE cur AND severity_level = 'medium') AS medium,
  count(*) FILTER (WHERE cur AND severity_level = 'low') AS low,
  count(DISTINCT type) FILTER (WHERE cur) AS types,
  count(DISTINCT ` + guardResource + `) FILTER (WHERE cur) AS resources,
  count(DISTINCT ` + guardResource + `) FILTER (WHERE cur AND severity >= 7) AS serious_resources,
  count(*) FILTER (WHERE cur AND sample) AS samples,
  (SELECT count(*) FROM a WHERE cur AND NOT open) AS closed,
  count(*) FILTER (WHERE NOT cur) AS prev_findings,
  count(*) FILTER (WHERE NOT cur AND severity >= 7) AS prev_serious,
  count(*) FILTER (WHERE NOT cur AND severity_level = 'medium') AS prev_medium,
  count(*) FILTER (WHERE NOT cur AND severity_level = 'low') AS prev_low,
  count(DISTINCT ` + guardResource + `) FILTER (WHERE NOT cur) AS prev_resources{more_totals}
FROM f`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), f AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket, severity_level
  FROM {t}
  WHERE {where}
  QUALIFY row_number() OVER (PARTITION BY id, bucket ORDER BY time DESC, events DESC) = 1
), agg AS (
  SELECT bucket, count(*) AS findings,
         count(*) FILTER (WHERE severity_level = 'critical') AS critical,
         count(*) FILTER (WHERE severity_level = 'high') AS high,
         count(*) FILTER (WHERE severity_level = 'medium') AS medium,
         count(*) FILTER (WHERE severity_level = 'low') AS low
  FROM f
  GROUP BY bucket
), first AS (
  SELECT time_bucket({interval}, made{shift}) AS bucket, count(*) AS new_findings
  FROM (SELECT id, min(created) AS made FROM {t} WHERE {where} GROUP BY id)
  GROUP BY 1
)
SELECT bucket, coalesce(findings, 0) AS findings, coalesce(critical, 0) AS critical, coalesce(high, 0) AS high,
       coalesce(medium, 0) AS medium, coalesce(low, 0) AS low, coalesce(new_findings, 0) AS new_findings
FROM buckets LEFT JOIN agg USING (bucket) LEFT JOIN first USING (bucket)
ORDER BY bucket`,

	"types": guardLatest + `
SELECT type AS event, {about}` + guardWorst + ` AS level, count(*) AS findings,
       count(DISTINCT ` + guardResource + `) AS resources,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
GROUP BY type
ORDER BY max(severity) DESC, findings DESC, event
LIMIT 15`,

	"resources": guardLatest + `
SELECT resource_id AS resource, min(resource_type) AS service, ` + guardWorst + ` AS level, count(*) AS findings,
       mode(type ORDER BY type) AS top_event,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
WHERE resource_id IS NOT NULL
GROUP BY resource_id
ORDER BY max(severity) DESC, findings DESC, resource
LIMIT 15`,

	"clients": guardLatest + `, x AS (
  SELECT unnest(remote_ips) AS client_ip, id, remote_ip, remote_country, remote_org, severity, severity_level, type, last_seen
  FROM f
)
SELECT client_ip, min(remote_country) FILTER (WHERE client_ip = remote_ip) AS country_name,
       min(remote_org) FILTER (WHERE client_ip = remote_ip) AS network,
       ` + guardWorst + ` AS level, count(DISTINCT id) AS findings, mode(type ORDER BY type) AS top_event,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM x
GROUP BY client_ip
ORDER BY max(severity) DESC, findings DESC, client_ip
LIMIT 15`,

	"levels": guardLatest + `
SELECT severity_level AS level, count(*) AS findings,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(DISTINCT ` + guardResource + `) AS resources
FROM f
GROUP BY severity_level
ORDER BY max(severity) DESC`,

	"services": guardLatest + `
SELECT resource_type AS service, ` + guardWorst + ` AS level, count(*) AS findings,
       count(DISTINCT ` + guardResource + `) AS resources
FROM f
WHERE resource_type IS NOT NULL
GROUP BY resource_type
ORDER BY findings DESC, service
LIMIT 15`,

	"regions": guardLatest + `
SELECT region, ` + guardWorst + ` AS level, count(*) AS findings
FROM f
WHERE region IS NOT NULL
GROUP BY region
ORDER BY findings DESC, region
LIMIT 15`,

	// The ones that are closed, here before in AWS: by whom and why is in
	// Dashboard.Closed.
	"closed": guardAll + `
SELECT severity_level AS level, type AS event, title, resource_type AS service, resource_id AS resource, remote_ip AS client_ip,
       strftime(last_seen, '%b %d %H:%M') AS last_seen,
       {closed_as} AS closed_as, {key} AS id
FROM a
WHERE NOT open
ORDER BY coalesce(archived, false), a.last_seen DESC, type, id
LIMIT 50`,
}

// guardOwn are GuardDuty's panels that Security Hub's board has otherwise,
// or not at all.
var guardOwn = map[string]string{
	"findings": guardLatest + `
SELECT severity_level AS level, type AS event, title, resource_type AS service, resource_id AS resource, actor,
       remote_ip AS client_ip, events AS times,
       strftime(first_seen, '%b %d %H:%M') AS first_seen,
       strftime(last_seen, '%b %d %H:%M') AS last_seen,
       CASE WHEN sample THEN 'a sample' END AS note, id
FROM f
ORDER BY severity DESC, f.last_seen DESC, type, id
LIMIT 25`,

	"actors": guardLatest + `
SELECT actor, ` + guardWorst + ` AS level, count(*) AS findings, mode(type ORDER BY type) AS top_event,
       count(DISTINCT remote_ip) AS sources, mode(remote_ip ORDER BY remote_ip) AS top_source,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
WHERE actor IS NOT NULL
GROUP BY actor
ORDER BY max(severity) DESC, findings DESC, actor
LIMIT 15`,

	// Every update, so that what happened when can be told.
	"requests": `SELECT time, severity_level AS level, type AS event, resource_type AS service, resource_id AS resource, actor,
       remote_ip AS client_ip, action_type AS action, events AS times, region
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, severity DESC, id
LIMIT 50`,
}

// findingsBoard is the queries of a board of findings: what both have, with
// what they call by names of their own filled in, and its own.
func findingsBoard(own map[string]string, names ...string) map[string]string {
	fill := strings.NewReplacer(names...)
	out := make(map[string]string, len(findingQueries)+len(own))
	for _, qs := range []map[string]string{findingQueries, own} {
		for k, q := range qs {
			out[k] = fill.Replace(q)
		}
	}
	return out
}

func init() {
	boards["guardduty"] = &boardSpec{
		kind:    "guardduty",
		client:  "remote_ip",
		clients: "remote_ips",
		group:   "accountid",
		each:    guardEach,
		labels:  logformat.DashLabels{Group: "Account", GroupAll: "All accounts"},
		filters: map[string]string{
			"level":    "severity_level",
			"event":    "type",
			"service":  "resource_type",
			"resource": "resource_id",
			"actor":    "actor",
			"action":   "action_type",
			"region":   "region",
			"domain":   "",
		},
		names: map[string]string{"event": "finding type", "service": "resource type", "level": "severity"},
	}
	boardQueries["guardduty"] = findingsBoard(guardOwn, "{json}", "resource, service, description", "{about}", "", "{more_totals}", "",
		"{closed_as}", "CASE WHEN archived THEN 'archived' ELSE 'closed here' END", "{key}", "id")
	boardLatest["guardduty"] = "severity >= 4"
	boardBad["guardduty"] = boardMeasure{"severity >= 7", "high or critical", "findings"}
	boardDims["guardduty"] = []changeDim{
		{key: "level", label: "Severity", expr: "severity_level", trivial: true},
		{key: "event", label: "Type", expr: "type"},
		{key: "resource", label: "Resource", expr: "resource_id", rates: true},
		{key: "service", label: "Resource type", expr: "resource_type", rates: true},
		{key: "actor", label: "Who", expr: "actor", rates: true},
		{key: "client_ip", label: "Address", expr: "remote_ip", rates: true},
		{key: "region", label: "Region", expr: "region", rates: true},
		{key: "group", label: "Account", expr: "{group}", rates: true},
	}
}

// newFindingsSQL is findingsSQL for findings: those that are new in {where},
// that got more serious there, or that are open again there after they were
// closed, each at the time a row first says so, unless it is closed by now.
// The other columns are CloudTrail's findings': what kind, the type, whose,
// how often, from where, on what.
func newFindingsSQL(kind, t, where, cols, group string) string {
	what := "' severity'"
	if kind == "securityhub" {
		what = "' severity ' || CASE kind WHEN " + logformat.SQLString(logformat.HubPosture) + " THEN 'failed check' WHEN " + logformat.SQLString(logformat.HubOther) + " THEN 'finding' ELSE kind END"
	}
	return strings.NewReplacer("{t}", t, "{where}", where, "{cols}", cols, "{group}", group, "{what}", what, "{open}", findingOpen,
		"{rank}", findingRank, "{told}", findingTold[kind]).Replace(`WITH o AS (
  SELECT *, {open} AS open, {rank} AS rank
  FROM {t}
), f AS (
  SELECT *, max(events) OVER (PARTITION BY id, rank) AS seen,
         coalesce(lag(open) OVER w, false) AS was_open,
         coalesce(bool_or(open) OVER before, false) AS ever_open,
         coalesce(max(rank) OVER before, -1) AS was_rank,
         first_value(open) OVER (PARTITION BY id ORDER BY time DESC, events DESC) AS still_open
  FROM o
  WINDOW w AS (PARTITION BY id ORDER BY time, events), before AS (PARTITION BY id ORDER BY time, events ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
)
SELECT {cols}severity_level || {what} || CASE WHEN sample THEN ' (a sample)' ELSE '' END || CASE WHEN ever_open AND NOT was_open THEN ', open again' ELSE '' END,
       type, coalesce(actor, ''), coalesce(seen, 1), coalesce(remote_ip, ''), coalesce(resource_id, ''), '', id, coalesce(resource_role = 'ACTOR', false)
FROM f
WHERE {where} AND open AND still_open AND {told} AND (NOT was_open OR rank > was_rank)
ORDER BY {group}severity DESC, time, id`)
}

// freshKinds are the kinds a rule for new things is for: cloudtrail,
// guardduty and securityhub.
func freshKinds(name string) string {
	var out []string
	for k, b := range boardRules {
		if b.fresh == name {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	if n := len(out); n > 2 {
		out = []string{strings.Join(out[:n-1], ", "), out[n-1]}
	}
	return strings.Join(out, " and ")
}

// guardSeen adds to the addresses' panel how many requests each made in the
// HTTP logs loaded, over the same time: whether the one AWS warns of was
// here too.
func (e *Engine) guardSeen(sql, inRange string) string {
	var parts []string
	for _, t := range e.tablesNow() {
		if d := t.format.Dash; d != nil && d.Client != "" {
			parts = append(parts, fmt.Sprintf("SELECT CAST(%s AS VARCHAR) AS ip, count(*) AS n FROM %s WHERE %s AND ip IN (SELECT client_ip FROM p) GROUP BY 1", d.Client, t.name, inRange))
		}
	}
	if len(parts) == 0 {
		return sql
	}
	return "WITH p AS (\n" + sql + "\n), seen AS (\n  SELECT ip, sum(n) AS n FROM (\n    " + strings.Join(parts, "\n    UNION ALL\n    ") + `
  )
  GROUP BY ip
)
SELECT p.*, coalesce(CAST(seen.n AS BIGINT), 0) AS requests_here
FROM p LEFT JOIN seen ON seen.ip = p.client_ip
ORDER BY list_position(['critical', 'high', 'medium', 'low'], level), findings DESC, client_ip`
}
