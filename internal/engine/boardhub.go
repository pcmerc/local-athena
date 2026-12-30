package engine

import (
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of AWS Security Hub's findings (see boardguard.go for what it
// shares with GuardDuty's). They are of several kinds, from several tools:
// GuardDuty's threats, the files with personal data in them Macie found,
// Inspector's known vulnerabilities, Security Hub's own checks of how things
// are set up, and what it makes of all those together, its exposures.

// hubOf is the condition for findings of a kind.
func hubOf(kind string) string { return "kind = " + logformat.SQLString(kind) }

// hubOrder is the order of the kinds of findings that are as serious: what
// happened comes before how things are set up, which is checked again all the
// time and so always looks newest.
var hubOrder = "CASE kind WHEN '" + logformat.HubThreat + "' THEN 0 WHEN '" + logformat.HubSensitive + "' THEN 1 WHEN '" + logformat.HubExposure +
	"' THEN 2 WHEN '" + logformat.HubVulnerability + "' THEN 3 ELSE 4 END"

var hubOwn = map[string]string{
	"findings": guardLatest + `
SELECT severity_level AS level, kind, type AS event, title, product, resource_type AS service, resource_id AS resource,
       remote_ip AS client_ip,
       strftime(first_seen, '%b %d %H:%M') AS first_seen,
       strftime(last_seen, '%b %d %H:%M') AS last_seen,
       CASE WHEN sample THEN 'a sample' WHEN status IN ('notified', 'in progress') THEN status END AS note, {key} AS id
FROM f
ORDER BY ` + findingRank + ` DESC, ` + hubOrder + `, severity DESC, f.last_seen DESC, type, id
LIMIT 50`,

	"sensitive": guardLatest + `
SELECT resource_id AS resource, object_key, array_to_string(data_types, ', ') AS data_types, data_count AS found, public_object AS public,
       severity_level AS level, strftime(last_seen, '%b %d %H:%M') AS last_seen, {key} AS id
FROM f
WHERE ` + hubOf(logformat.HubSensitive) + `
ORDER BY public_object DESC NULLS LAST, severity DESC, data_count DESC NULLS LAST, resource, object_key, id
LIMIT 50`,

	"vulns": guardLatest + `
SELECT type AS event, any_value(package) AS package, ` + guardWorst + ` AS level, count(DISTINCT ` + guardResource + `) AS resources,
       bool_or(exploit_available) AS exploit_known, bool_or(fix_available) AS has_fix
FROM f
WHERE ` + hubOf(logformat.HubVulnerability) + `
GROUP BY type
ORDER BY exploit_known DESC NULLS LAST, max(severity) DESC, resources DESC, event
LIMIT 15`,

	"kinds": guardLatest + `
SELECT kind, ` + guardWorst + ` AS level, count(*) AS findings,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(DISTINCT ` + guardResource + `) AS resources
FROM f
GROUP BY kind
ORDER BY findings DESC, kind`,

	"products": guardLatest + `
SELECT product, ` + guardWorst + ` AS level, count(*) AS findings, count(*) FILTER (WHERE severity >= 7) AS serious,
       strftime(max(last_seen), '%b %d %H:%M') AS last_seen
FROM f
WHERE product IS NOT NULL
GROUP BY product
ORDER BY findings DESC, product
LIMIT 15`,

	"requests": `SELECT time, severity_level AS level, kind, type AS event, product, status, resource_type AS service, resource_id AS resource,
       remote_ip AS client_ip, region
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, severity DESC, id
LIMIT 50`,
}

// hubFile tells one file from another. Those whose names are hidden all have
// the same, so each finding of one counts as a file.
const hubFile = "CASE WHEN object_key IS NULL OR contains(object_key, '" + hidepaths.Hidden + "') THEN id ELSE coalesce(resource_id, '') || '/' || object_key END"

const hubTotals = `,
  count(*) FILTER (WHERE cur AND kind = 'threat') AS threats,
  count(*) FILTER (WHERE NOT cur AND kind = 'threat') AS prev_threats,
  count(*) FILTER (WHERE cur AND kind = 'sensitive data') AS sensitive,
  count(DISTINCT ` + hubFile + `) FILTER (WHERE cur AND kind = 'sensitive data') AS sensitive_objects,
  count(DISTINCT ` + hubFile + `) FILTER (WHERE NOT cur AND kind = 'sensitive data') AS prev_sensitive_objects,
  count(DISTINCT ` + hubFile + `) FILTER (WHERE cur AND kind = 'sensitive data' AND public_object) AS public_objects,
  count(*) FILTER (WHERE cur AND kind = 'exposure') AS exposures,
  count(*) FILTER (WHERE cur AND kind = 'vulnerability') AS vulnerabilities,
  count(*) FILTER (WHERE NOT cur AND kind = 'vulnerability') AS prev_vulnerabilities,
  count(*) FILTER (WHERE cur AND kind = 'vulnerability' AND exploit_available) AS exploitable,
  count(*) FILTER (WHERE cur AND kind = 'posture') AS failed_checks,
  count(*) FILTER (WHERE NOT cur AND kind = 'posture') AS prev_failed_checks,
  count(DISTINCT type) FILTER (WHERE cur AND kind = 'posture') AS failed_controls`

func init() {
	boards["securityhub"] = &boardSpec{
		kind:    "securityhub",
		client:  "remote_ip",
		clients: "remote_ips",
		group:   "accountid",
		each:    guardEach,
		labels:  logformat.DashLabels{Group: "Account", GroupAll: "All accounts"},
		filters: map[string]string{
			"level":    "severity_level",
			"kind":     "kind",
			"product":  "product",
			"event":    "type",
			"service":  "resource_type",
			"resource": "resource_id",
			"actor":    "actor",
			"region":   "region",
			"domain":   "",
		},
		names: map[string]string{"event": "finding type", "service": "resource type", "level": "severity", "kind": "kind of finding"},
	}
	boardQueries["securityhub"] = findingsBoard(hubOwn, "{json}", "finding, description, remediation, remediation_url",
		"{about}", "any_value(kind) AS kind, any_value(title) FILTER (WHERE control IS NOT NULL) AS title, ", "{more_totals}", hubTotals,
		"{closed_as}", "CASE WHEN archived THEN status ELSE 'closed here' END", "{key}", "coalesce(guardduty_id, id)")
	boardLatest["securityhub"] = "severity >= 4 AND NOT coalesce(archived, false)"
	boardBad["securityhub"] = boardMeasure{"severity >= 7", "high or critical", "findings"}
	boardDims["securityhub"] = []changeDim{
		{key: "level", label: "Severity", expr: "severity_level", trivial: true},
		{key: "kind", label: "Kind", expr: "kind"},
		{key: "event", label: "Type", expr: "type"},
		{key: "product", label: "Product", expr: "product", rates: true},
		{key: "resource", label: "Resource", expr: "resource_id", rates: true},
		{key: "service", label: "Resource type", expr: "resource_type", rates: true},
		{key: "client_ip", label: "Address", expr: "remote_ip", rates: true},
		{key: "region", label: "Region", expr: "region", rates: true},
		{key: "group", label: "Account", expr: "{group}", rates: true},
	}
}

// findingsOnce is a table's findings as the alerts, the digest and a
// comparison read them: Security Hub's without those that GuardDuty's own
// table has too, which are told of there.
func (e *Engine) findingsOnce(kind, t string) string {
	if kind != "securityhub" {
		return t
	}
	g := e.findingTable("guardduty")
	if g == "" {
		return t
	}
	return "(SELECT * FROM " + t + " WHERE coalesce(guardduty_id, '') NOT IN (SELECT id FROM " + g + "))"
}
