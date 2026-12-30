package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of Amazon GuardDuty's findings: what AWS itself found in the
// account, by how serious it is. GuardDuty writes a finding again each time
// it is seen again, so everything here counts a finding once, as its newest
// row in what is looked at has it.

const (
	// guardEach is what tells one finding from another.
	guardEach = "id"
	// guardResource is what a finding is about: for an access key, whose.
	guardResource = "coalesce(resource_id, actor)"
	// guardTold: a rule for new findings, the digest and a before-and-after
	// comparison tell of these. Low ones are mostly the internet knocking,
	// and archived ones are those someone has dealt with.
	guardTold = "severity >= 4 AND NOT coalesce(archived, false)"
)

// onePer is a board's rows with each finding there once, its newest of
// those that meet where (and once for each value of part, if given); a
// table whose rows are of one thing each as it is.
func onePer(kind, t, where, part string) string {
	b := boards[kind]
	if b == nil || b.each == "" {
		return t
	}
	if part != "" {
		part = ", " + part
	}
	return "(SELECT * FROM " + t + " WHERE " + where + " QUALIFY row_number() OVER (PARTITION BY " + b.each + part + " ORDER BY time DESC, events DESC) = 1)"
}

// countOf is how a kind's rows are counted: as many as there are, or each
// finding once.
func countOf(kind string) string {
	if b := boards[kind]; b != nil && b.each != "" {
		return "count(DISTINCT " + b.each + ")"
	}
	return "count(*)"
}

// guardLatest is the start of a panel's query: f, the findings in {where},
// each as its newest row there has it.
const guardLatest = `WITH f AS (
  SELECT *
  FROM {t}
  WHERE {where}
  QUALIFY row_number() OVER (PARTITION BY id ORDER BY time DESC, events DESC) = 1
)`

// guardWorst is the most serious level of several findings.
const guardWorst = "arg_max(severity_level, severity)"

var guardQueries = map[string]string{
	"totals": `WITH f AS (
  SELECT *, {cur} AS cur
  FROM {t}
  WHERE {prev_where}
  QUALIFY row_number() OVER (PARTITION BY id, {cur} ORDER BY time DESC, events DESC) = 1
)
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
  count(*) FILTER (WHERE NOT cur) AS prev_findings,
  count(*) FILTER (WHERE NOT cur AND severity >= 7) AS prev_serious,
  count(*) FILTER (WHERE NOT cur AND severity_level = 'medium') AS prev_medium,
  count(*) FILTER (WHERE NOT cur AND severity_level = 'low') AS prev_low,
  count(DISTINCT ` + guardResource + `) FILTER (WHERE NOT cur) AS prev_resources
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

	"findings": guardLatest + `
SELECT severity_level AS level, type AS event, title, resource_type AS service, resource_id AS resource, actor,
       remote_ip AS client_ip, events AS times,
       strftime(first_seen, '%b %d %H:%M') AS first_seen,
       strftime(last_seen, '%b %d %H:%M') AS last_seen,
       CASE WHEN sample THEN 'a sample' WHEN archived THEN 'archived' END AS note
FROM f
ORDER BY coalesce(archived, false), severity DESC, f.last_seen DESC, type, id
LIMIT 25`,

	"types": guardLatest + `
SELECT type AS event, ` + guardWorst + ` AS level, count(*) AS findings,
       count(DISTINCT ` + guardResource + `) AS resources,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
GROUP BY type
ORDER BY max(severity) DESC, findings DESC, event
LIMIT 15`,

	"resources": guardLatest + `
SELECT resource_id AS resource, any_value(resource_type) AS service, ` + guardWorst + ` AS level, count(*) AS findings,
       mode(type) AS top_event,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
WHERE resource_id IS NOT NULL
GROUP BY resource_id
ORDER BY max(severity) DESC, findings DESC, resource
LIMIT 15`,

	"clients": guardLatest + `, a AS (
  SELECT unnest(remote_ips) AS client_ip, id, remote_ip, remote_country, remote_org, severity, severity_level, type, last_seen
  FROM f
)
SELECT client_ip, any_value(remote_country) FILTER (WHERE client_ip = remote_ip) AS country_name,
       any_value(remote_org) FILTER (WHERE client_ip = remote_ip) AS network,
       ` + guardWorst + ` AS level, count(DISTINCT id) AS findings, mode(type) AS top_event,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM a
GROUP BY client_ip
ORDER BY max(severity) DESC, findings DESC, client_ip
LIMIT 15`,

	"actors": guardLatest + `
SELECT actor, ` + guardWorst + ` AS level, count(*) AS findings, mode(type) AS top_event,
       count(DISTINCT remote_ip) AS sources, mode(remote_ip) AS top_source,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
WHERE actor IS NOT NULL
GROUP BY actor
ORDER BY max(severity) DESC, findings DESC, actor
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

	// Every update, so that what happened when can be told.
	"requests": `SELECT time, severity_level AS level, type AS event, resource_type AS service, resource_id AS resource, actor,
       remote_ip AS client_ip, action_type AS action, events AS times, region
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, severity DESC, id
LIMIT 50`,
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
	boardQueries["guardduty"] = guardQueries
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

// guardFindingsSQL is findingsSQL for GuardDuty: the findings that are new
// in {where}, or were found to be more serious there, each at the time it
// was first written at its level. The other columns are CloudTrail's
// findings': what kind, the type, whose, how often, from where, on what.
func guardFindingsSQL(t, where, cols, group string) string {
	return strings.NewReplacer("{t}", t, "{where}", where, "{cols}", cols, "{group}", group).Replace(`WITH f AS (
  SELECT *, max(events) OVER (PARTITION BY id, severity_level) AS seen
  FROM {t}
  QUALIFY row_number() OVER (PARTITION BY id, severity_level ORDER BY time, events) = 1
)
SELECT {cols}severity_level || CASE WHEN sample THEN ' severity (a sample)' ELSE ' severity' END, type, coalesce(actor, ''),
       coalesce(seen, 1), coalesce(remote_ip, ''), coalesce(resource_id, ''), '', id, coalesce(resource_role = 'ACTOR', false)
FROM f
WHERE {where} AND ` + guardTold + `
ORDER BY {group}severity DESC, time, id`)
}

// freshKinds are the kinds a rule for new things is for: cloudtrail and
// guardduty.
func freshKinds(name string) string {
	var out []string
	for k, b := range boardRules {
		if b.fresh == name {
			out = append(out, k)
		}
	}
	slices.Sort(out)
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
