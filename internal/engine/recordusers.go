package engine

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Whose each request for a record may be, for all of a log at once. Who
// opened a record (recordopens.go) asks that of the few requests for one;
// what a user opened (useropens.go) and how many they did on a day
// (manyrecords.go) ask it of every request for any. Both go by the same: the
// user the application's log named last at the request's address, with its
// browser, or else with any, in the hours before.

// The functions that read an address and a browser as the application's log
// has them (registerLogFuncs).
const (
	addressFunc = "_log_address"
	browserFunc = "_agent_browser"
)

// recordsAsked says which requests for records of t to look at.
type recordsAsked struct {
	t, log   *tableSet // log is the application's, if there is one
	from, to time.Time
	// got: only those that were given it, and for none that changed it.
	got bool
	// user narrows it to the addresses of a user, whose name it puts in.
	user func() string
	// more are columns of t to have as well, such as {method} AS method.
	more string
	// sure adds a column of that name: whether it is likely that user, as
	// recordGroup.how has it, and not just the last of several.
	sure bool
}

// sureWithin is how long before a request a line must be to say whose it is
// where several have the same browser: most likely the line is of the same
// request, if nobody else was named in between.
const sureWithin = 3 * time.Second

// addressSQL is an address as another log may have it, as one text.
func addressSQL(col string) string {
	c := "CAST(" + col + " AS VARCHAR)"
	return "CASE WHEN contains(" + c + ", ':') THEN " + addressFunc + "(" + c + ") ELSE lower(trim(" + c + ")) END"
}

// askersSQL is the start of a query, up to its CTE whose: a row for each
// request, with who (the user's name in small letters, NULL for nobody), its
// record: p, its path, and q, the parameter that says which it is, or code,
// where that is hidden; and its shape, as walksSQL has it. A log that says
// itself who asked is taken at its word.
func (e *Engine) askersSQL(a recordsAsked) string {
	o := e.takingOpts(a.t, nil)
	o.files = true
	if !a.got {
		o.method = ""
	}
	signed := "CAST(NULL AS VARCHAR)"
	if col := namedIn[a.t.format.Name]; col != "" {
		signed = "CASE WHEN lower(CAST(" + col + " AS VARCHAR)) NOT IN (" + sqlStrings(slices.Sorted(maps.Keys(unsigned))) + ") THEN CAST(" + col + " AS VARCHAR) END"
	}
	got, theirs, more := "", "", ""
	if a.got {
		got = "\n    AND (TRY_CAST({status} AS INTEGER) BETWEEN 200 AND 299 OR TRY_CAST({status} AS INTEGER) = 304)"
	}
	if a.user != nil {
		theirs = "\n  WHERE ip IN (SELECT ip FROM named WHERE who = lower(" + a.user() + ")) OR lower(signed) = lower(" + a.user() + ")"
	}
	if a.more != "" {
		more = ", " + a.more
	}
	agent := "CAST({ua} AS VARCHAR)"
	if a.t.format.Dash.UserAgent == "" {
		agent = "CAST(NULL AS VARCHAR)"
	}
	// As elsewhere, and a document or a long ID whatever it is.
	shape := "regexp_replace(regexp_replace(" + groupPath("p", o.routed) + ", " + alb.SQLString(`(?i)[^/{}]+`+documentFiles+`$`) + `, '{file}'), '/[0-9a-fA-F]{24,}(/|$)', '/{id}\1', 'g')`
	named := `SELECT ` + addressSQL("client_ip") + ` AS ip, coalesce(browser, '') AS browser, lower(username) AS who, time
  FROM {log}
  WHERE time >= {before} AND time <= {after} AND login IS NOT NULL AND login <> 'failed' AND username IS NOT NULL AND client_ip IS NOT NULL`
	if a.log == nil {
		named = `SELECT CAST(NULL AS VARCHAR) AS ip, '' AS browser, CAST(NULL AS VARCHAR) AS who, TIMESTAMP '1970-01-01' AS time WHERE false`
	} else {
		named = strings.ReplaceAll(named, "{log}", a.log.name)
	}
	// Who is the only one that may have been there, with this browser or at
	// all, from the hours before to the end of the range; or the only one
	// named just before.
	only, just, windows, from, sure := "", "", "", "told", ""
	if a.sure {
		only = `, alone AS (
  SELECT ip, browser, min(who) AS one FROM named GROUP BY ip, browser HAVING min(who) = max(who)
), vague AS (
  SELECT ip, min(who) AS a, max(who) AS b FROM named WHERE browser = '' GROUP BY ip
), single AS (
  SELECT ip, max(browser) = '' AS plain FROM named GROUP BY ip HAVING min(who) = max(who)
)`
		just = `,
         min(named) OVER just_alike = max(named) OVER just_alike AS just_like, min(named) OVER just_there = max(named) OVER just_there AS just_one, last_value(CASE WHEN NOT asks THEN browser END IGNORE NULLS) OVER there AS there_browser`
		windows = `,
         just_alike AS (PARTITION BY ip, browser ORDER BY moment RANGE BETWEEN {just} PRECEDING AND CURRENT ROW), just_there AS (PARTITION BY ip ORDER BY moment RANGE BETWEEN {just} PRECEDING AND CURRENT ROW)`
		from = "told LEFT JOIN alone USING (ip, browser) LEFT JOIN vague USING (ip) LEFT JOIN single USING (ip)"
		sure = `
         coalesce(signed IS NOT NULL OR CASE WHEN browser <> '' AND like_at >= moment - {most}
           THEN one IS NOT NULL AND (a IS NULL OR a = one AND b = one) OR just_like
           ELSE there_at >= moment - {most} AND (plain IS NOT NULL AND (browser = '' OR plain) OR (browser = '' OR there_browser = '') AND just_one) END, false) AS sure,`
	}
	q := `WITH named AS MATERIALIZED (
  -- whom the application's log says was in, from where, and with what
  ` + named + `
), asked AS MATERIALIZED (
  SELECT *
  FROM (
    SELECT time, CAST({client} AS VARCHAR) AS client, ` + addressSQL("{client}") + ` AS ip, coalesce(` + agent + `, '-') AS agent, TRY_CAST({status} AS INTEGER) AS status, ` + signed + ` AS signed,
           ` + bareSQL + ` AS p, CASE WHEN contains(CAST({url} AS VARCHAR), '=') THEN trim(` + paramSQL + `, '?&') END AS q, ` + o.code + ` AS code` + more + `
    FROM {t}
    WHERE time >= {from} AND time < {to} AND ` + o.mayBeRecord() + got + `
  )` + theirs + `
), browsers AS MATERIALIZED (
  SELECT agent, CASE WHEN agent <> '-' THEN ` + browserFunc + `(agent) END AS browser FROM (SELECT DISTINCT agent FROM asked)
), both_logs AS (
  SELECT a.*, coalesce(b.browser, '') AS browser, a.time + {slack} AS moment, true AS asks, CAST(NULL AS VARCHAR) AS named
  FROM asked a LEFT JOIN browsers b ON b.agent = a.agent
  UNION ALL BY NAME
  SELECT ip, browser, time AS moment, false AS asks, who AS named
  FROM named SEMI JOIN asked USING (ip)
)` + only + `, told AS (
  SELECT *, last_value(named IGNORE NULLS) OVER alike AS like_who, last_value(CASE WHEN NOT asks THEN moment END IGNORE NULLS) OVER alike AS like_at,
         last_value(named IGNORE NULLS) OVER there AS there_who, last_value(CASE WHEN NOT asks THEN moment END IGNORE NULLS) OVER there AS there_at` + just + `
  FROM both_logs
  WINDOW alike AS (PARTITION BY ip, browser ORDER BY moment, asks, named ROWS UNBOUNDED PRECEDING), there AS (PARTITION BY ip ORDER BY moment, asks, named ROWS UNBOUNDED PRECEDING)` + windows + `
), whose AS (
  SELECT told.* EXCLUDE (like_who, like_at, there_who, there_at, asks, named),` + sure + `
         coalesce(lower(signed), CASE WHEN browser <> '' AND like_at >= moment - {most} THEN like_who WHEN there_at >= moment - {most} THEN there_who END) AS who,
         ` + shape + ` || coalesce('?' || split_part(q, '=', 1) || '={n}', '') AS shape
  FROM ` + from + `
  WHERE asks
)`
	return strings.NewReplacer("{t}", a.t.name, "{from}", tsLiteral(a.from), "{to}", tsLiteral(a.to),
		"{before}", tsLiteral(a.from.Add(-whoBefore)), "{after}", tsLiteral(a.to.Add(whoSlack)),
		"{slack}", fmt.Sprintf("INTERVAL %d MILLISECOND", whoSlack.Milliseconds()), "{most}", fmt.Sprintf("INTERVAL %d MILLISECOND", (whoBefore+whoSlack).Milliseconds()),
		"{just}", fmt.Sprintf("INTERVAL %d MILLISECOND", (sureWithin+whoSlack).Milliseconds())).
		Replace(e.securityFields(a.t).Replace(q))
}

// oneRecord is the condition for a row of askersSQL's whose to be for one
// record: a document, or a page with a number or an ID in its path that isn't
// one of a list.
var oneRecord = `(code IS NOT NULL OR contains(shape, '{') AND NOT contains(shape, ` + alb.SQLString(hidepaths.Hidden) + `) AND NOT regexp_matches(shape, ` + alb.SQLString(pagedShape) + `))`
