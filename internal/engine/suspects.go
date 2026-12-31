package engine

import (
	"fmt"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/ipranges"
)

// The "suspicious clients" panel lists clients by what they did in the time
// range, not by how much: probing for admin pages and secrets, a scanning
// tool's user agent, attacks, mostly 4xx answers, a burst far above the
// usual client's, or requests the WAF blocked; by what they took or got
// into (taking.go, gotin.go, traps.go, steady.go, smuggling.go): record
// after record, far more than the others, a login after many that failed, a
// trap path, page after page at an even pace, requests that could smuggle
// another; and by where they are from: an address on a known-bad list, or in
// a finding of GuardDuty's or Security Hub's (guardclient.go).
//
// Each gets a risk score, 0 to 100, which the list is in the order of: what
// it did, whether any of it worked, and on how many other days it was
// flagged (offenders.go).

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
	minAttacks    = 1   // requests with an attack in them (attacks.Find)
)

// The parts of the risk score, added up and at most 100.
const (
	riskSerious = 30 // each thing hardly anyone does by accident
	riskLesser  = 15 // each that a busy or broken client can do too
	riskGot     = 20 // something it tried was answered 2xx, or its login worked
	riskDay     = 5  // each other day it was flagged on (offenders.go), and
	riskDays    = 30 // ...at most this for all of them
	riskMax     = 100
)

// suspectOpts say what the suspicious clients query can use: GeoIP, the
// WAF table to count blocks in ("" for none), the crawler and cloud lists,
// and the known-bad and Tor lists (bad, listed: SQL over client_ip, or "").
// The panel lists 15; a blocklist (export) up to limit, with when each was
// first and last seen. parts adds what each was flagged for as columns of
// their own (tool, probes, attacks, fake_of, known_bad, failing, burst), for text made
// without the paths a scanner picked; scan also keeps only scanners,
// probers, attackers and fake crawlers, what the suspects alert rule tells
// of. allow is the
// allowlist, whose requests are left out; with show, they count, and an
// allowlisted column says how many of each client's it covers.
type suspectOpts struct {
	geo, crawlers, clouds bool
	bad, listed           string
	waf                   string
	export, parts, scan   bool
	limit                 int
	allow                 *allowlist.List
	show                  bool
	// walks, bulk and guessed are the queries for the clients that walk
	// through records, take far more than the others, and logged in after
	// many failed logins; "" to leave those out.
	walks, bulk, guessed string
	// trap is SQL for whether a request is for a trap path, "" without
	// any; steady, the query for the clients that keep an even pace.
	trap, steady string
	// smuggle is SQL for whether a request could smuggle another, "" where
	// the log doesn't say.
	smuggle string
	// past: the record of the days clients were flagged on is there to
	// look in. record makes the query what that record keeps of a day.
	past, record bool
	// guard is who GuardDuty and Security Hub blame (guardSQL), "" without
	// their findings.
	guard string
}

// taking adds what a client of t took or got into to what the suspicious
// clients are flagged for.
func (o *suspectOpts) taking(e *Engine, t *tableSet) {
	allow := o.allow
	if o.show {
		allow = nil
	}
	to := e.takingOpts(t, allow)
	o.walks, o.bulk, o.guessed = walksSQL(to), bulkSQL(to), guessedSQL(e.loginSQL(t), to)
	o.steady = steadySQL(to)
	o.trap = e.trapSQL()
	o.smuggle = smuggleSQL(t.format.Dash)
}

// suspectOpts are the options for the data and lists in use. An allowlist
// with a problem is left out: then nobody is.
func (e *Engine) suspectOpts(export bool, limit int) suspectOpts {
	allow, _ := e.allowList()
	o := suspectOpts{geo: e.geoDB() != nil, crawlers: e.crawlers(), clouds: e.clouds(), waf: e.wafTable(),
		export: export, limit: limit, allow: allow, listed: e.listedSQL("client_ip"), past: !e.opts.Lazy,
		guard: e.guardSQL()}
	if e.knownBad() {
		o.bad = "ip_known_bad(client_ip)"
	}
	return o
}

// suspectsSQL is the panel's query, with the dashboard's placeholders.
func suspectsSQL(o suspectOpts) string {
	geo, waf, export, limit := o.geo, o.waf, o.export, o.limit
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
	// A crawler a client says it is, but whose company doesn't list its
	// address: looked up once per client that names one.
	fake, fakeWhy := "CAST(NULL AS VARCHAR)", ""
	if o.crawlers {
		fake = "CASE WHEN claim IS NOT NULL THEN fake_bot(claim, client_ip) END"
		fakeWhy = `,
         CASE WHEN fake IS NOT NULL THEN format('says it is {} but isn''t', fake) END`
		if o.clouds {
			fakeWhy = `,
         CASE WHEN fake IS NOT NULL THEN format('says it is {} but isn''t{}', fake, coalesce(' (from ' || ip_cloud(client_ip) || ')', '')) END`
		}
	}
	if o.clouds {
		geoCols += ",\n       ip_cloud(client_ip) AS cloud"
	}
	if o.listed != "" {
		geoCols += ",\n       " + o.listed + " AS listed"
	}
	bad := o.bad
	if bad == "" {
		bad = "CAST(NULL AS VARCHAR)"
	}
	if export {
		geoCols += ",\n       first_seen, last_seen"
	}
	flaggedIf := "tool IS NOT NULL OR probing OR attacking OR bad IS NOT NULL OR failing OR burst OR waf > 0 OR fake IS NOT NULL"
	if o.scan {
		flaggedIf = "tool IS NOT NULL OR probing OR attacking OR bad IS NOT NULL OR fake IS NOT NULL"
	}
	if o.parts || o.scan {
		geoCols += ",\n       tool, probes, probes_ok, fake AS fake_of, failing, burst, attacks, attacks_ok, array_to_string(attack_kinds, ', ') AS attack_kinds, bad AS known_bad"
	}
	take := o.takingSQL()
	if take.cte != "" {
		flaggedIf += " OR walked IS NOT NULL OR more IS NOT NULL OR guesses IS NOT NULL OR paced IS NOT NULL"
		if o.parts {
			geoCols += ",\n       walked, walk_opened, guesses, more, mb, files, paced, pace_every, pace_hours"
		}
	}
	// The allowlist: its clients' verdicts first, then each row's. It
	// leaves their requests out, or with show marks them.
	allowCTE, allowJoin, allowWhere, allowRow, allowAgg := "", "", "", "", ""
	if o.allow != nil {
		cte, join, row := allowSQL(o.allow)
		if cte != "" {
			allowCTE = cte + ",\n"
		}
		allowJoin = join
		if o.show {
			allowRow = ",\n           " + row + " AS known_row"
			allowAgg = ",\n         count(*) FILTER (WHERE known_row) AS allowlisted"
			geoCols += ",\n       allowlisted"
		} else {
			allowWhere = "\n      AND NOT " + row
		}
	}
	if o.trap != "" {
		allowRow += ",\n           " + o.trap + " AS trap"
		allowAgg += ",\n         count(*) FILTER (WHERE trap) AS traps, mode(path ORDER BY path) FILTER (WHERE trap) AS trap_path"
		flaggedIf += " OR traps > 0"
		take.serious += " + (traps > 0)::INT"
		take.kinds += ",\n         CASE WHEN traps > 0 THEN 'trap path' END"
		take.why = `,
         CASE WHEN traps > 0 THEN format('asked for a trap path, {}', trap_path) || CASE WHEN traps > 1 THEN format(' ({} times)', traps) ELSE '' END END` + take.why
		if o.parts {
			geoCols += ",\n       traps"
		}
	}
	if o.smuggle != "" {
		allowRow += ",\n           " + o.smuggle + " AS smuggle"
		allowAgg += ",\n         count(*) FILTER (WHERE smuggle) AS smuggles"
		flaggedIf += " OR smuggles > 0"
		take.serious += " + (smuggles > 0)::INT"
		take.kinds += ",\n         CASE WHEN smuggles > 0 THEN 'smuggling' END"
		take.why = `,
         CASE WHEN smuggles > 0 THEN format('{} {} that could smuggle another', smuggles, CASE WHEN smuggles = 1 THEN 'request' ELSE 'requests' END) END` + take.why
		if o.parts {
			geoCols += ",\n       smuggles"
		}
	}
	if o.guard != "" {
		cte, join, why, kinds, serious, lesser := o.guardParts()
		take.cte, take.join, take.why, take.kinds = cte+take.cte, join+take.join, why+take.why, kinds+take.kinds
		take.serious, take.lesser = take.serious+serious, take.lesser+lesser
		if o.scan {
			flaggedIf += fmt.Sprintf(" OR guard_severity >= %d", guardSerious)
		} else {
			flaggedIf += " OR guard_severity IS NOT NULL"
		}
		if o.parts {
			geoCols += ",\n       guard_type, guard_level, guard_by"
		}
	}
	// The score, and what the record adds to it.
	score := fmt.Sprintf(`%d * ((tool IS NOT NULL)::INT + (fake IS NOT NULL)::INT + probing::INT + attacking::INT + (bad IS NOT NULL)::INT%s)
         + %d * ((waf > 0)::INT + failing::INT + burst::INT%s)
         + %d * (attacks_ok > 0 OR probing AND probes_ok > 0%s)::INT`, riskSerious, take.serious, riskLesser, take.lesser, riskGot, take.got)
	pastCTE, pastJoin, days, risk := "", "", "", fmt.Sprintf("least(%d, score)", riskMax)
	if o.past && !o.record {
		pastCTE = `,
past AS (` + pastSQL + `
)`
		pastJoin = "\n  LEFT JOIN past USING (client_ip)"
		others := "len(list_filter(coalesce(past_days, []), lambda d: d <> CAST(last_seen AS DATE)))"
		score += fmt.Sprintf("\n         + least(%d, %d * %s)", riskDays, riskDay, others)
		days = ",\n         " + others + " AS other_days"
		risk += " AS risk,\n       1 + other_days AS days"
	} else {
		risk += " AS risk"
	}
	kinds := ""
	if o.record {
		kinds = `
       concat_ws(', ', CASE WHEN bad IS NOT NULL THEN 'known-bad list' END, CASE WHEN tool IS NOT NULL THEN 'scanning tool' END,
         CASE WHEN fake IS NOT NULL THEN 'fake crawler' END, CASE WHEN attacking THEN 'attacks' END, CASE WHEN probing THEN 'probes' END` + take.kinds + `,
         CASE WHEN waf > 0 THEN 'blocked by the WAF' END, CASE WHEN failing THEN 'mostly 4xx' END, CASE WHEN burst THEN 'bursts' END) AS kinds,`
	}
	return fmt.Sprintf(`WITH %[19]sc AS (
  SELECT CAST({client} AS VARCHAR) AS client_ip,
         count(*) AS requests,
         count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE probe) AS probes,
         count(*) FILTER (WHERE probe AND {status} BETWEEN 200 AND 299) AS probes_ok,
         count(*) FILTER (WHERE attack IS NOT NULL AND {status} BETWEEN 200 AND 299) AS attacks_ok,
         list(DISTINCT path) FILTER (WHERE probe) AS probed,
         count(*) FILTER (WHERE attack IS NOT NULL) AS attacks,
         list_sort(list_distinct(flatten(list(string_split(attack, ', ')) FILTER (WHERE attack IS NOT NULL)))) AS attack_kinds,
         max(tool) AS tool,
         max(claim) AS claim,
         min(time) AS first_seen,
         max(time) AS last_seen%[23]s
  FROM (
    SELECT {client}, {status}, time,
           regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), %[1]s) AS probe,
           CAST({raw_path} AS VARCHAR) AS path,
           nullif(regexp_extract(lower(coalesce({ua}, '')), %[2]s, 1), '') AS tool,
           nullif(regexp_extract(lower(coalesce({ua}, '')), %[15]s, 1), '') AS claim,
           %[24]s AS attack%[22]s
    FROM {t}%[20]s
    WHERE {where}%[21]s
  )
  GROUP BY 1
),
-- each client's busiest minute, and the usual client's
minutes AS (
  SELECT client_ip, max(n) AS peak
  FROM (
    SELECT CAST({client} AS VARCHAR) AS client_ip, time_bucket(INTERVAL '1 minute', time) AS minute, count(*) AS n
    FROM {t}%[20]s
    WHERE {where}%[21]s
    GROUP BY 1, 2
  )
  GROUP BY 1
),
usual AS (SELECT median(peak) AS usual_peak FROM minutes)%[3]s%[27]s%[30]s,
flagged AS (
  SELECT *,
         probes >= %[4]d AS probing,
         attacks >= %[25]d AS attacking,
         requests >= %[5]d AND n4 >= %[6]g * requests AS failing,
         peak >= greatest(%[7]d, %[8]d * usual_peak) AS burst,
         %[9]s AS waf,
         %[16]s AS fake,
         %[26]s AS bad
  FROM c JOIN minutes USING (client_ip) CROSS JOIN usual%[10]s%[28]s%[31]s
),
scored AS (
  SELECT *%[32]s,
         %[33]s AS score
  FROM flagged
  WHERE %[18]s
)
SELECT client_ip,
       %[34]s,%[35]s
       concat_ws(' · ',
         CASE WHEN bad IS NOT NULL THEN format('on a known-bad list: {}', bad) END%[29]s,
         CASE WHEN tool IS NOT NULL THEN format('{} user agent', tool) END%[17]s,
         CASE WHEN attacking THEN format('{} attack {} ({})', attacks, CASE WHEN attacks = 1 THEN 'attempt' ELSE 'attempts' END,
           array_to_string(attack_kinds, ', ')) || CASE WHEN attacks_ok > 0 THEN format(', {} answered 2xx', attacks_ok) ELSE '' END END,
         CASE WHEN probing THEN format('{} probes, such as {}', probes,
           array_to_string(list_slice(list_sort(probed), 1, 3), ', ')) || CASE WHEN probes_ok > 0 THEN format(', {} answered 2xx', probes_ok) ELSE '' END END%[13]s,
         CASE WHEN failing THEN format('{:.0f}%% answered 4xx', 100.0 * n4 / requests) END,
         CASE WHEN burst THEN format('{} requests in a minute', peak) END) AS why,
       requests,
       peak AS "peak/min",
       round(100.0 * n4 / requests, 1) AS "4xx %%"%[11]s%[12]s
FROM scored
ORDER BY score DESC, requests DESC, client_ip
LIMIT %[14]d`,
		alb.SQLString(probePaths), alb.SQLString(scannerAgents), wafCTE,
		minProbes, minErrorReqs, minErrorShare, minBurst, burstFactor, blocks, wafJoin,
		wafCol, geoCols, wafWhy, limit, alb.SQLString(ipranges.ClaimPattern), fake, fakeWhy, flaggedIf,
		allowCTE, allowJoin, allowWhere, allowRow, allowAgg, attackRowSQL, minAttacks, bad,
		take.cte, take.join, take.why, pastCTE, pastJoin, days, score, risk, kinds)
}

// takingParts are what a client took or got into, in the suspicious
// clients' query: CTEs, their joins, the reasons, in short too (kinds), and
// what they add to the score: the serious ones, the lesser, and those that
// got something.
type takingParts struct{ cte, join, why, kinds, serious, lesser, got string }

func (o suspectOpts) takingSQL() takingParts {
	if o.walks == "" {
		return takingParts{}
	}
	return takingParts{
		cte: `,
walked AS (
  SELECT client_ip, sum(records) AS walked, sum(opened) AS walk_opened, arg_max(path, (records, path)) AS walk_path
  FROM (` + o.walks + `)
  GROUP BY client_ip
),
took AS (
  SELECT client_ip, more, mb, "busy client mb" AS busy_mb, files, "busy client files" AS busy_files
  FROM (` + o.bulk + `)
),
guessed AS (
  SELECT value AS client_ip, failed AS guesses
  FROM (` + o.guessed + `)
  WHERE filter_key = 'client_ip'
),
paces AS (
  SELECT client_ip, pages AS paced, "every s" AS pace_every, hours AS pace_hours
  FROM (` + o.steady + `)
)`,
		join: "\n  LEFT JOIN walked USING (client_ip) LEFT JOIN took USING (client_ip) LEFT JOIN guessed USING (client_ip) LEFT JOIN paces USING (client_ip)",
		why: `,
         CASE WHEN guesses IS NOT NULL THEN format('logged in after {} failed logins', guesses) END,
         CASE WHEN walked IS NOT NULL THEN format('asked for {} different records, such as in {}, and opened {}', walked, walk_path, walk_opened) END,
         CASE WHEN contains(more, 'data') THEN format('took {:.0f} MB, a busy client {}', mb, CASE WHEN busy_mb < 1 THEN 'under 1 MB' ELSE format('{:.0f} MB', busy_mb) END) END,
         CASE WHEN contains(more, 'files') THEN format('opened {} different files or pages, a busy client {}', files, busy_files) END,
         CASE WHEN paced IS NOT NULL THEN format('opened a new page every {:.0f} s for {:g} hours', pace_every, pace_hours) END`,
		kinds: `,
         CASE WHEN guesses IS NOT NULL THEN 'guessed login' END, CASE WHEN walked IS NOT NULL THEN 'record walking' END,
         CASE WHEN more IS NOT NULL THEN 'bulk download' END, CASE WHEN paced IS NOT NULL THEN 'steady pace' END`,
		serious: " + (guesses IS NOT NULL)::INT + (walked IS NOT NULL)::INT + (more IS NOT NULL)::INT",
		lesser:  " + (paced IS NOT NULL)::INT",
		got:     " OR guesses IS NOT NULL",
	}
}

// securityFields fills in the fields, for t's format, of the queries that
// look for what clients did wrong: the suspects', and those of taking.go and
// gotin.go.
func (e *Engine) securityFields(t *tableSet) *strings.Replacer {
	spec := t.format.Dash
	return strings.NewReplacer("{client}", spec.Client, "{status}", spec.Status,
		"{raw_path}", spec.Path, "{ua}", spec.UserAgent, "{url}", urlSQL(t.format.Trace, spec),
		"{bytes}", spec.Bytes, "{path}", e.pathSQL(spec.Path), "{shown}", e.notHidden(spec.Path))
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
