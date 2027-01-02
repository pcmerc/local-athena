package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TLS fingerprints: AWS WAF logs a hash of how each client opened its
// connection, JA4 and JA3, which is the same for everyone with the same
// software and stays so when a bot changes address; so does Cloudflare, for
// zones with Bot Management. Their dashboards list them, first those that
// look like one bot at many addresses:
//
//   - changes address: turned away, or probing, at several addresses, and
//     let through from others;
//   - claims several browsers: many addresses with a request or two each,
//     nearly all for one page, that say they are different makers' browsers,
//     which don't open a connection alike.
//
// One fingerprint with many browsers' names is no sign by itself: a company
// that reads its own TLS traffic, or a virus scanner that does, gives all
// of them its own. And most people share theirs with everyone who has the
// same browser, so none of this names anybody.

const (
	rotateFrom    = 5   // addresses, and at...
	rotateBad     = 3   // ...this many of them turned away or probing, for...
	rotateShare   = 0.2 // ...this share of them and of its requests, and...
	rotateFactor  = 3   // ...this many times the usual fingerprint's
	rotateLet     = 10  // requests let through: else there is nothing to do
	spreadFrom    = 20  // addresses with, on average,...
	spreadEach    = 3   // ...at most this many requests each,...
	spreadPath    = 2.0 / 3
	spreadMakers  = 2   // ...by browsers of this many makers,...
	spreadMaker   = 0.1 // ...each this share of them
	rotatingRule  = time.Hour
	fingerprintUA = 100 // user agents read of each: a bot can make them up
)

// fingerprintSQL is SQL for a request's fingerprint: its JA4, or the JA3 of
// logs from before there was one. Chrome's JA3 is different each time.
const fingerprintSQL = "coalesce(NULLIF(ja4fingerprint, ''), NULLIF(ja3fingerprint, ''))"

// wafProbe is probeSQL over the WAF's logs.
var wafProbe = strings.ReplaceAll(probeSQL, "{raw_path}", "uri")

// printLog is how a log that has fingerprints tells of a request: SQL over
// its columns.
type printLog struct {
	blocked string // one it blocked
	stopped string // one it turned away: blocked, or asked to prove itself
	path    string // the address, without its query
}

var printLogs = map[string]*printLog{
	"waf":           {blocked: "action = 'BLOCK'", stopped: "action IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')", path: "uri"},
	blockCloudflare: {blocked: "coalesce(security_action IN ('block', 'connectionClose'), false)", stopped: "NOT " + cloudflareLet, path: "path"},
}

func printLogOf(t *tableSet) *printLog { return printLogs[strings.ToLower(t.format.Name)] }

// bad is SQL for a request that was blocked, or asks for what only a scanner
// does.
func (l *printLog) bad() string {
	return l.blocked + " OR " + strings.ReplaceAll(probeSQL, "{raw_path}", l.path)
}

// browserMaker is SQL for whose browser user agent ua says it is, by how it
// opens a connection: every browser on an iPhone is Safari there, and Edge,
// Opera and Samsung's are Chrome. NULL for anything else.
func browserMaker(ua string) string {
	return strings.ReplaceAll(`CASE WHEN ua_kind({ua}) NOT IN ('browser', 'mobile') THEN NULL
         WHEN ua_os({ua}) = 'iOS' OR contains(ua_family({ua}), 'Safari') THEN 'Safari'
         WHEN starts_with(ua_family({ua}), 'Firefox') THEN 'Firefox'
         WHEN contains(ua_family({ua}), 'Chrom') OR regexp_matches(ua_family({ua}), '^(Edge|Opera|Samsung)') THEN 'Chrome' END`, "{ua}", ua)
}

// fingerprintsSQL lists l's fingerprints, with the dashboard's placeholders:
// those that look like a bot that changes address, and with all the busiest
// too. known is SQL, true for an address that counts. Those an address is
// flagged by are compared with the usual fingerprint's: a WAF that blocks
// whole countries turns away some of everybody.
func (l *printLog) fingerprintsSQL(known string, all bool) string {
	more := ""
	if all {
		more = "\n  UNION\n  (SELECT fp FROM fps ORDER BY requests DESC, fp LIMIT 15)"
	}
	return strings.NewReplacer("{known}", known, "{more}", more, "{fp}", fingerprintSQL, "{maker}", browserMaker("ua"), "{name}", uaName("ua"),
		"{bad}", l.bad(), "{stopped}", l.stopped,
		"{from}", strconv.Itoa(rotateFrom), "{let}", strconv.Itoa(rotateLet), "{spread}", strconv.Itoa(spreadFrom), "{uas}", strconv.Itoa(fingerprintUA),
		"{share}", strconv.FormatFloat(rotateShare, 'g', -1, 64),
	).Replace(fmt.Sprintf(`WITH per AS (
  SELECT {fp} AS fp, CAST(client_ip AS VARCHAR) AS client_ip, count(*) AS n,
         count(*) FILTER (WHERE {bad}) AS bad,
         count(*) FILTER (WHERE {stopped}) AS stopped, min(time) AS first, max(time) AS last
  FROM {t}
  WHERE {where} AND {fp} IS NOT NULL
  GROUP BY 1, 2
), fps AS MATERIALIZED (
  SELECT fp, count(*) AS addresses, count(*) FILTER (WHERE bad > 0) AS bad_at, CAST(sum(n) AS BIGINT) AS requests,
         CAST(sum(bad) AS BIGINT) AS bad, CAST(sum(stopped) AS BIGINT) AS stopped, min(first) AS first, max(last) AS last
  FROM per
  WHERE {known}
  GROUP BY fp
), shares AS (
  SELECT fp, bad / requests AS share FROM fps WHERE addresses >= {from}
), rotating AS (
  -- those turned away far more often than the usual one of the others
  SELECT fps.fp
  FROM fps LEFT JOIN shares o ON o.fp <> fps.fp
  WHERE addresses >= {from} AND bad_at >= %d AND requests - stopped >= {let} AND bad >= {share} * requests
    -- of a library that many use, a few being blocked a lot says nothing
    AND bad_at >= {share} * addresses
  GROUP BY fps.fp, bad, requests
  HAVING bad >= %d * coalesce(quantile_disc(o.share, 0.5), 0) * requests
), few AS (
  SELECT fp FROM fps WHERE addresses >= {spread} AND requests <= %d * addresses AND requests - stopped >= {let}
), listed AS (
  SELECT fp FROM rotating UNION SELECT fp FROM few{more}
), did AS MATERIALIZED (
  SELECT {fp} AS fp, {path} AS path, coalesce(user_agent, '') AS ua, count(*) AS n
  FROM {t}
  WHERE {where} AND {fp} IN (SELECT fp FROM listed)
  GROUP BY 1, 2, 3
), paths AS (
  SELECT fp, arg_max(path, (n, path)) AS path, max(n) / sum(n) AS share
  FROM (SELECT fp, path, sum(n) AS n FROM did GROUP BY 1, 2)
  GROUP BY fp
), agents AS (
  -- each user agent read once
  SELECT fp, n, coalesce({name}, 'no user agent') AS name, {maker} AS maker
  FROM (
    SELECT fp, ua, sum(n) AS n FROM did GROUP BY 1, 2
    QUALIFY row_number() OVER (PARTITION BY fp ORDER BY sum(n) DESC, ua) <= {uas}
  )
), says AS (
  SELECT fp, string_agg(name, ', ' ORDER BY n DESC, name) FILTER (WHERE place <= 4) || CASE WHEN count(*) > 4 THEN ' and ' || (count(*) - 4) || ' more' ELSE '' END AS says
  FROM (SELECT fp, name, sum(n) AS n, row_number() OVER (PARTITION BY fp ORDER BY sum(n) DESC, name) AS place FROM agents GROUP BY 1, 2)
  GROUP BY fp
), makers AS (
  SELECT fp, string_agg(maker, ', ' ORDER BY maker) AS makers
  FROM (SELECT fp, maker FROM agents JOIN fps USING (fp) WHERE maker IS NOT NULL GROUP BY fp, maker, requests HAVING sum(n) >= %g * requests)
  GROUP BY fp
  HAVING count(*) >= %d
), looks AS (
  SELECT fp, CASE WHEN fp IN (SELECT fp FROM rotating) THEN 'changes address'
                  WHEN fp IN (SELECT fp FROM few) AND makers IS NOT NULL AND paths.share >= %g THEN 'claims several browsers' ELSE '' END AS looks_like
  FROM paths LEFT JOIN makers USING (fp)
)
SELECT fp AS fingerprint, looks_like, addresses, bad_at AS turned_away_at, requests, stopped AS turned_away, requests - stopped AS let_through,
       coalesce(says, '') AS says_it_is, path AS top_path, strftime(first, '%%b %%d %%H:%%M') AS first_seen, strftime(last, '%%b %%d %%H:%%M') AS last_seen,
       coalesce(makers, '') AS makers
FROM fps JOIN looks USING (fp) JOIN paths USING (fp) LEFT JOIN says USING (fp) LEFT JOIN makers USING (fp)`,
		rotateBad, rotateFactor, spreadEach, spreadMaker, spreadMakers, spreadPath))
}

const fingerprintsOrder = "\nORDER BY looks_like = '', let_through DESC, fingerprint"

// fingerprintsPanel is the panel's query.
func (e *Engine) fingerprintsPanel(l *printLog) string {
	return "SELECT * EXCLUDE (makers)\nFROM (" + l.fingerprintsSQL(e.fingerprinted(), true) + "\n)" + fingerprintsOrder + "\nLIMIT 15"
}

// fingerprinted is SQL, true for an address whose requests tell something of
// their fingerprint: not one the allowlist covers, nor a known crawler's,
// which has many.
func (e *Engine) fingerprinted() string {
	s := e.notAllowed("client_ip")
	if e.crawlers() {
		s += " AND ip_crawler(client_ip) IS NULL"
	}
	return s
}

func init() {
	caughtRules["rotating"] = &caughtRule{kinds: []string{"waf"}, window: rotatingRule, one: "bot that changes address", many: "bots that change address", who: "TLS fingerprint",
		found: "of a bot that changes address", none: "no bot changed address",
		part: (*Engine).rotatingIn,
		windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			l := printLogOf(b.t)
			return b.boardWindows(ctx, about, start, w, fmt.Sprintf(`SELECT DISTINCT k
FROM (
  SELECT k, fp, count(*) AS addresses, sum(n) AS requests, sum(bad) AS bad
  FROM (
    SELECT {k} AS k, {fp} AS fp, CAST(client_ip AS VARCHAR) AS client_ip, count(*) AS n, count(*) FILTER (WHERE {bad}) AS bad
    FROM {t}
    WHERE {where} AND {fp} IS NOT NULL
    GROUP BY 1, 2, 3
  )
  WHERE {known}
  GROUP BY 1, 2
)
WHERE addresses >= %d AND bad >= %g * requests OR addresses >= %d AND requests <= %d * addresses`, rotateFrom, rotateShare, spreadFrom, spreadEach),
				strings.NewReplacer("{fp}", fingerprintSQL, "{bad}", l.bad(), "{known}", b.e.fingerprinted()))
		}}
}

// printsSQL is l's fingerprintsSQL for boardRows, which fills in no path.
func (e *Engine) printsSQL(l *printLog, all bool) string {
	return strings.ReplaceAll(l.fingerprintsSQL(e.fingerprinted(), all), "{path}", e.pathSQL(l.path))
}

// rotatingIn lists the fingerprints in [from, to) that look like a bot that
// changes address. Its user agents are what the bot says, so only the
// browsers' own names are told.
func (e *Engine) rotatingIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	q := "SELECT * FROM (" + e.printsSQL(printLogOf(t), false) + "\n)\nWHERE looks_like <> ''" +
		fingerprintsOrder + "\nLIMIT " + strconv.Itoa(caughtLimit)
	err = e.boardRows(ctx, t, about, from, to, q, func(text func(string) string, num func(string) int64) {
		fp := text("fingerprint")
		s := fmt.Sprintf("turned away or probing at %d of %s, %s let through", num("turned_away_at"), counted(num("addresses"), "address", "addresses"), plural(num("let_through"), "request"))
		if text("looks_like") != "changes address" {
			s = fmt.Sprintf("%s with %s in all, says it is %s", counted(num("addresses"), "address", "addresses"), plural(num("requests"), "request"), listAnd(strings.Split(text("makers"), ", ")))
		}
		out = append(out, newItem{key: fp, text: fmt.Sprintf("`%s` (%s, most for `%s`)", plainPath(fp), s, plainPath(text("top_path")))})
	})
	return out, err
}
