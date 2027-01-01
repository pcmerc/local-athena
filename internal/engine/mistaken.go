package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Visitors a WAF may turn away by mistake: a rule stopped some of what they
// asked for, and everything else about them is as real visitors are. A form
// or a file somebody sends can look like an attack to a rule, or be larger
// than it lets in, and they only see that it doesn't work.
//
// It is about an address in the whole range, whatever the filters are, that:
//
//   - was let in more often than it was stopped, by far;
//   - went on after it was stopped: one that a block list or a country rule
//     caught halfway is stopped from then on;
//   - says it is a browser and opened several pages, or is an app that is
//     hardly ever stopped;
//   - asked for nothing that a scanner does, sent no attack that the logs
//     show, and is no crawler and on no list of bad addresses.
//
// Rate limits don't count, as they are for clients that do nothing else
// wrong, nor do CAPTCHA and challenges, which a visitor can pass. What a body
// held isn't logged, so this can't tell a report from an attack in one.
//
// AWS WAF's logs tell which rule stopped a request (waf mistaken), and so do
// Cloudflare's (mistaken), of its rules.
const (
	mistakenLet   = 5   // requests let in, and at least...
	mistakenTimes = 2   // ...this many for each one stopped, of...
	mistakenPages = 2   // ...this many addresses of pages, by a browser
	mistakenStops = 3   // from this many stopped on, some must be let in after
	mistakenApp   = 50  // requests let in to anything else, of which...
	mistakenShare = .05 // ...at most this share was stopped
)

// Somebody is stopped by mistake every day, so the alert and the digest tell
// of a rule only when it turned away, in the time they look at:
const (
	mistakenRule  = 6 * time.Hour // the alert's window, unless it says another
	mistakenMany  = 3             // this many visitors, or
	mistakenOften = 5             // this many of their requests: many people can share an address
)

// wafURL is SQL for what a request asked for, with its query.
const wafURL = "(coalesce(uri, '') || coalesce('?' || args, ''))"

// mistakenLog is how a log tells of a rule: SQL over its columns.
type mistakenLog struct {
	stopped string // a request it turned away, and...
	counts  string // ...those of them that can be by mistake
	let     string // one that was let in
	rule    string // the rule
	in      string // the one inside a group of rules, or an ID: a column named...
	inName  string // ...so
	product string // what of Cloudflare's it belongs to, "" for no such column
	path    string // the address, without its query, and
	url     string // ...with it
}

var mistakenBy = map[string]*mistakenLog{
	"waf": {stopped: "action = 'BLOCK'", counts: "coalesce(terminatingruletype, '') <> 'RATE_BASED'", let: "action NOT IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')",
		rule: "terminatingruleid", in: "list_filter(json_extract_string(rulegrouplist, '$[*].terminatingRule.ruleId'), lambda r: r IS NOT NULL)[1]", inName: "in_group", path: "uri", url: wafURL},
	blockCloudflare: {stopped: "coalesce(security_action IN ('block', 'connectionClose'), false)", counts: "coalesce(status, 0) <> 429 AND " + cloudflareSource + " <> 'rateLimit'", let: cloudflareLet,
		rule: "coalesce(nullif(security_rule_description, ''), nullif(security_rule_id, ''), " + cloudflareProduct + ")", in: "security_rule_id", inName: "rule_id", product: cloudflareProduct, path: "path", url: "coalesce(url, path, '')"},
}

// Cloudflare logs every product of its that matched a request, and the rule
// of each in the same order, in lists the jobs of older days name otherwise.
// Of them, the one whose rule turned it away: the last, if none is named.
var cloudflareSource = strings.NewReplacer("{sources}", cloudflareNames("SecuritySources", "FirewallMatchesSources"), "{ids}", cloudflareNames("SecurityRuleIDs", "FirewallMatchesRuleIDs")).Replace(
	"coalesce({sources}[coalesce(nullif(list_position({ids}, security_rule_id), 0), len({sources}))], '')")

func cloudflareNames(keys ...string) string {
	var out []string
	for _, k := range keys {
		out = append(out, "nullif(json_extract_string(record, '$."+k+"[*]'), [])")
	}
	return "coalesce(" + strings.Join(out, ", ") + ")"
}

// cloudflareProduct is its name for people, where it isn't one already.
var cloudflareProduct = "CASE " + cloudflareSource + ` WHEN 'firewallManaged' THEN 'managed rules' WHEN 'waf' THEN 'managed rules' WHEN 'firewallCustom' THEN 'custom rules' WHEN 'firewallRules' THEN 'custom rules'
       WHEN 'botFight' THEN 'Bot Fight Mode' WHEN 'botManagement' THEN 'bot management' WHEN 'bic' THEN 'Browser Integrity Check' WHEN 'l7ddos' THEN 'DDoS protection' WHEN 'hot' THEN 'Hotlink Protection'
       WHEN 'uaBlock' THEN 'user agent blocking' WHEN 'zoneLockdown' THEN 'Zone Lockdown' WHEN 'securityLevel' THEN 'Security Level' WHEN 'ip' THEN 'IP access rules' WHEN 'ipRange' THEN 'IP access rules'
       WHEN 'asn' THEN 'IP access rules' WHEN 'country' THEN 'IP access rules' WHEN '' THEN 'not named' ELSE ` + cloudflareSource + " END"

func mistakenLogOf(t *tableSet) *mistakenLog {
	return mistakenBy[strings.ToLower(t.format.Name)]
}

func init() {
	caughtRules["mistaken"] = &caughtRule{kinds: []string{"waf"}, window: mistakenRule, one: "WAF rule that may block real visitors", many: "WAF rules that may block real visitors", who: "WAF rule",
		found: "that may block real visitors", none: "no WAF rule turned away many who look like real visitors",
		part: (*Engine).mistakenIn,
		windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			l := mistakenLogOf(b.t)
			return b.boardWindows(ctx, about, start, w, fmt.Sprintf(`WITH stops AS (
  SELECT {k} AS k, client_ip, {rule} AS rule, count(*) AS n
  FROM {t}
  WHERE {where} AND {stopped} AND {counts}
  GROUP BY ALL
), let AS (
  SELECT {k} AS k, client_ip
  FROM {t}
  WHERE time >= {from} AND time < {to} AND {let} AND client_ip IN (SELECT client_ip FROM stops)
  GROUP BY ALL
  HAVING count(*) >= %d
)
SELECT DISTINCT k
FROM (SELECT k, rule, count(*) AS visitors, sum(n) AS n FROM stops JOIN let USING (k, client_ip) GROUP BY ALL)
WHERE visitors >= %d OR n >= %d`, mistakenLet, mistakenMany, mistakenOften), strings.NewReplacer("{rule}", l.rule, "{stopped}", l.stopped, "{counts}", l.counts, "{let}", l.let))
		}}
}

// mistakenIn lists the rules that turned away enough such visitors in [from,
// to): each rule of a group on its own, as that is what can be changed.
func (e *Engine) mistakenIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	l := mistakenLogOf(t)
	q := fmt.Sprintf("SELECT * FROM (\n%s\n)\nWHERE visitors >= %d OR turned_away >= %d%s\nLIMIT %d",
		strings.NewReplacer("{path}", e.pathSQL(l.path), "{in_range}", "time >= {from} AND time < {to}").Replace(e.mistakenSQL(l)), mistakenMany, mistakenOften, l.order(), caughtLimit)
	err = e.boardRows(ctx, t, about, from, to, q, func(text func(string) string, num func(string) int64) {
		rule, in := text("rule"), text(l.inName)
		name := "`" + plainPath(rule) + "`"
		switch {
		case l.product != "":
			name += " of the " + plainPath(text("product"))
		case in != "":
			name = "`" + plainPath(in) + "` of " + name
		}
		out = append(out, newItem{key: rule + "\n" + in, text: fmt.Sprintf("%s (turned away %s %s, most at `%s`)",
			name, plural(num("visitors"), "visitor"), counted(num("turned_away"), "time", "times"), plainPath(text("top_path")))})
	})
	return out, err
}

func (l *mistakenLog) order() string {
	return "\nORDER BY visitors DESC, turned_away DESC, rule, " + l.inName
}

// mistakenPanel is the panel's query, with the dashboard's placeholders.
func (e *Engine) mistakenPanel(l *mistakenLog) string {
	return e.mistakenSQL(l) + l.order() + "\nLIMIT 15"
}

// mistakenSQL lists each rule that stopped such visitors, and where it did
// most of them.
func (e *Engine) mistakenSQL(l *mistakenLog) string {
	clean := ""
	if e.knownBad() {
		clean += " AND ip_known_bad(client_ip) IS NULL"
	}
	if e.crawlers() {
		clean += " AND ip_crawler(client_ip) IS NULL"
	}
	attack := strings.NewReplacer("{url}", l.url, "{ua}", "user_agent")
	product, of := "", ""
	if l.product != "" {
		product, of = ", "+l.product+" AS product", " any_value(product) AS product,"
	}
	return strings.NewReplacer("{clean}", clean, "{probe}", strings.ReplaceAll(probeSQL, "{raw_path}", l.path), "{maybe}", attack.Replace(attackPrefilter), "{attack}", attack.Replace(attackRowSQL),
		"{name}", uaName("ua"), "{let}", strconv.Itoa(mistakenLet), "{times}", strconv.Itoa(mistakenTimes), "{pages}", strconv.Itoa(mistakenPages),
		"{stops}", strconv.Itoa(mistakenStops), "{app}", strconv.Itoa(mistakenApp), "{share}", strconv.FormatFloat(mistakenShare, 'g', -1, 64),
		"{stopped}", l.stopped, "{counts}", l.counts, "{is_let}", l.let, "{rule}", l.rule, "{in}", l.in, "{in_name}", l.inName, "{page}", l.path, "{product}", product, "{of}", of,
	).Replace(`WITH stops AS MATERIALIZED (
  SELECT client_ip, rule, path, coalesce(in_name, '') AS {in_name},{of} count(*) AS n, max(time) AS last
  FROM (
    SELECT client_ip, {rule} AS rule, {path} AS path, time, {in} AS in_name{product}
    FROM {t}
    WHERE {where} AND {stopped} AND {counts}
  )
  GROUP BY client_ip, rule, path, in_name
), per AS MATERIALIZED (
  SELECT client_ip, mode(coalesce(user_agent, '') ORDER BY coalesce(user_agent, '')) AS ua,
         count(*) FILTER (WHERE {is_let}) AS let,
         count(DISTINCT {page}) FILTER (WHERE {is_let}) AS pages,
         max(time) FILTER (WHERE {is_let}) AS last_let,
         count(*) FILTER (WHERE {stopped}) AS stopped, min(time) FILTER (WHERE {stopped}) AS first_stop
  FROM {t}
  WHERE {in_range} AND client_ip IN (SELECT client_ip FROM stops){clean}
  GROUP BY client_ip
  HAVING let >= {let} AND let >= {times} * stopped AND (stopped < {stops} OR last_let > first_stop) AND NOT bool_or({probe})
), attackers AS (
  SELECT client_ip
  FROM (
    SELECT client_ip, {attack} AS attack
    FROM {t}
    WHERE {in_range} AND client_ip IN (SELECT client_ip FROM per) AND {maybe}
  )
  WHERE attack IS NOT NULL
), visitors AS (
  SELECT client_ip, let, {name} AS software
  FROM per
  WHERE client_ip NOT IN (SELECT client_ip FROM attackers)
    AND (ua_kind(ua) IN ('browser', 'mobile') AND pages >= {pages}
         OR ua_kind(ua) <> 'bot' AND let >= {app} AND stopped <= {share} * (let + stopped))
), who AS (
  SELECT rule, {in_name}, client_ip,{of} sum(n) AS n, max(last) AS last, any_value(let) AS let, any_value(software) AS software
  FROM stops JOIN visitors USING (client_ip)
  GROUP BY rule, {in_name}, client_ip
), places AS (
  -- the paths they were stopped at, and all that were stopped there
  SELECT rule, {in_name}, path, count(DISTINCT client_ip) FILTER (WHERE let IS NOT NULL) AS visitors, sum(n) AS n
  FROM stops LEFT JOIN visitors USING (client_ip)
  GROUP BY ALL
  HAVING visitors > 0
), spots AS (
  SELECT rule, {in_name}, sum(n) AS n, count(*) AS paths, arg_max(path, (visitors, n, path)) AS top_path
  FROM places
  GROUP BY ALL
)
SELECT rule, {in_name},{of} count(*) AS visitors, CAST(sum(who.n) AS BIGINT) AS turned_away, round(100.0 * sum(who.n) / any_value(spots.n), 1) AS "of all %",
       any_value(paths) AS paths, any_value(top_path) AS top_path, CAST(sum(let) AS BIGINT) AS let_through,
       coalesce(mode(software ORDER BY software), '') AS software, arg_max(client_ip, (who.n, client_ip)) AS client_ip, strftime(max(last), '%b %d %H:%M') AS last_seen
FROM who JOIN spots USING (rule, {in_name})
GROUP BY rule, {in_name}`)
}
