package engine

import (
	"fmt"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
)

// The "suspicious clients" panel lists clients by what they did in the time
// range, not by how much: probing for admin pages and secrets, a scanning
// tool's user agent, mostly 4xx answers, a burst far above the usual
// client's, or requests the WAF blocked.

// probePaths matches paths that scanners try and sites seldom serve:
// secrets and version control left in the web root, admin consoles of
// software the site likely doesn't run, editors' and backups' leftovers
// (.bak, .swp), and path traversal. Matched
// against the lower-cased path.
const probePaths = `(^|/)(\.env|\.git(/|$)|\.svn/|\.hg/|\.aws/|\.ssh/|\.htpasswd|\.htaccess|\.ds_store|\.vscode/|` +
	`wp-admin|wp-login\.php|wp-content/plugins|wp-includes|xmlrpc\.php|wlwmanifest\.xml|phpmyadmin|pma/|adminer|phpinfo|` +
	`cgi-bin/|boaform|hnap1|actuator(/|$)|server-status|solr/admin|vendor/phpunit|eval-stdin\.php|etc/passwd|win\.ini|` +
	`web\.config|id_rsa|backup\.(zip|tar|tgz|gz|sql)|dump\.sql|shell\.php|cmd\.php)|\.(bak|old|orig|swp)$|\.\./|%2e%2e`

// scannerAgents matches the user agents of scanning tools; the first group
// is the tool. Matched against the lower-cased user agent.
const scannerAgents = `(sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb/|wpscan|acunetix|nessus|openvas|` +
	`ffuf|feroxbuster|whatweb|jaeles|arachni|w3af|zmeu|censysinspect|internet-measurement|expanse|l9explore|l9tcpid)`

const (
	minProbes     = 3   // probe paths asked for
	minErrorShare = 0.5 // of a client's requests answered 4xx...
	minErrorReqs  = 20  // ...out of at least this many
	minBurst      = 60  // requests in a minute, and...
	burstFactor   = 10  // ...this many times the usual client's busiest minute
)

// suspectsSQL is the panel's query, with the dashboard's placeholders.
// waf is the WAF table to count blocks in ("" for none). The panel lists
// 15; a blocklist (export) up to limit, with when each was first and last
// seen.
func suspectsSQL(geo bool, waf string, export bool, limit int) string {
	wafCTE, wafJoin, wafCol, wafWhy := "", "", "", ""
	if waf != "" {
		wafCTE = `,
blocked AS (
  SELECT CAST(client_ip AS VARCHAR) AS client_ip, count(*) AS blocks
  FROM ` + waf + `
  WHERE time >= {from} AND time < {to} AND action = 'BLOCK'
  GROUP BY 1
)`
		wafJoin = "\n  LEFT JOIN blocked USING (client_ip)"
		wafCol = ",\n       coalesce(blocks, 0) AS waf_blocks"
		wafWhy = `,
         CASE WHEN blocks > 0 THEN format('{} blocked by the WAF', blocks) END`
	}
	blocks := "0"
	if waf != "" {
		blocks = "coalesce(blocks, 0)"
	}
	geoCols := ""
	if geo {
		geoCols = ",\n       geo_country(client_ip) AS country, geo_org(client_ip) AS network"
	}
	if export {
		geoCols += ",\n       first_seen, last_seen"
	}
	return fmt.Sprintf(`WITH c AS (
  SELECT CAST({client} AS VARCHAR) AS client_ip,
         count(*) AS requests,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE probe) AS probes,
         list(DISTINCT path) FILTER (WHERE probe) AS probed,
         max(tool) AS tool,
         min(time) AS first_seen,
         max(time) AS last_seen
  FROM (
    SELECT {client}, {status}, time,
           regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), %[1]s) AS probe,
           CAST({raw_path} AS VARCHAR) AS path,
           nullif(regexp_extract(lower(coalesce({ua}, '')), %[2]s, 1), '') AS tool
    FROM {t}
    WHERE {where}
  )
  GROUP BY 1
),
-- each client's busiest minute, and the usual client's
minutes AS (
  SELECT client_ip, max(n) AS peak
  FROM (
    SELECT CAST({client} AS VARCHAR) AS client_ip, time_bucket(INTERVAL '1 minute', time) AS minute, count(*) AS n
    FROM {t}
    WHERE {where}
    GROUP BY 1, 2
  )
  GROUP BY 1
),
usual AS (SELECT median(peak) AS usual_peak FROM minutes)%[3]s,
flagged AS (
  SELECT *,
         probes >= %[4]d AS probing,
         requests >= %[5]d AND n4 >= %[6]g * requests AS failing,
         peak >= greatest(%[7]d, %[8]d * usual_peak) AS burst,
         %[9]s AS waf
  FROM c JOIN minutes USING (client_ip) CROSS JOIN usual%[10]s
)
SELECT client_ip,
       concat_ws(' · ',
         CASE WHEN tool IS NOT NULL THEN format('{} user agent', tool) END,
         CASE WHEN probing THEN format('{} probes, such as {}', probes,
           array_to_string(list_slice(list_sort(probed), 1, 3), ', ')) END%[13]s,
         CASE WHEN failing THEN format('{:.0f}%% answered 4xx', 100.0 * n4 / requests) END,
         CASE WHEN burst THEN format('{} requests in a minute', peak) END) AS why,
       requests,
       peak AS "peak/min",
       round(100.0 * n4 / requests, 1) AS "4xx %%"%[11]s%[12]s
FROM flagged
WHERE tool IS NOT NULL OR probing OR failing OR burst OR waf > 0
ORDER BY 3 * (tool IS NOT NULL)::INT + 3 * probing::INT + 2 * (waf > 0)::INT + 2 * failing::INT + 2 * burst::INT DESC,
         requests DESC, client_ip
LIMIT %[14]d`,
		alb.SQLString(probePaths), alb.SQLString(scannerAgents), wafCTE,
		minProbes, minErrorReqs, minErrorShare, minBurst, burstFactor, blocks, wafJoin,
		wafCol, geoCols, wafWhy, limit)
}

// wafTable is the WAF table loaded alongside, if there is one.
func (e *Engine) wafTable() string {
	for _, t := range e.tablesNow() {
		if strings.EqualFold(t.format.Name, "waf") {
			return t.name
		}
	}
	return ""
}
