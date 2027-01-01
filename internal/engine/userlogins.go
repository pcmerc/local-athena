package engine

import (
	"context"
	"database/sql/driver"
	"fmt"
	"strconv"
	"strings"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geodist"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logwho"
	"github.com/pcmerc/local-athena/internal/redact"
)

// What an application's log tells of the logins of its users: someone who
// guesses passwords, at one address or for one user from many, and whether
// they got in; and a user who was in two places too far apart for the time
// between. The panels of requests (logins.go, gotin.go) go by paths and
// statuses, which say neither whom a login was for nor, where a wrong
// password is answered 200, that it failed. Two panels of the CloudWatch
// board, and three rules:
//
//	cloudwatch guessing  many logins that failed
//	cloudwatch guessed   a login that worked after them
//	cloudwatch travel    a user in two distant places

// anyLogin is the board's query for whether its logs tell of users at all.
const anyLogin = "any_login"

const (
	// minTargetClients is how many addresses one user's failed logins must
	// come from for the user to be who is attacked. A phone with an old
	// password fails from several too, as it moves about.
	minTargetClients = 5
	// workAfter: a program can name a user at work, then say that their
	// login failed. Nothing of the kind for so long, and they are in.
	workAfter = 10 * time.Second
	// flying is faster than an airliner, in km an hour.
	flying = 1000
	// travelBack is how long before a range someone's last place counts: no
	// two are further apart than this.
	travelBack = 24 * time.Hour
)

// seenCTE are the lines of from, a table, that tell of a login or of a user
// at work, by what log_seen makes of each.
func seenCTE(name, from, where string) string {
	return name + ` AS MATERIALIZED (
  SELECT time, split_part(s, chr(31), 1) AS did, split_part(s, chr(31), 2) AS ip, split_part(s, chr(31), 3) AS name, lower(split_part(s, chr(31), 3)) AS who
  FROM (SELECT time, log_seen(message) AS s FROM ` + from + ` WHERE ` + where + `)
  WHERE s IS NOT NULL
)`
}

// fewTexts are quicker looked for in every line as text, than every line is
// read for whom it is about.
const fewTexts = 20

// aboutCTE are the lines that can be about one of whom, a list of addresses
// or of users in lower case: those with it in them, and every line when there
// are many.
func aboutCTE(whom string) string {
	return `texts AS MATERIALIZED (
  SELECT DISTINCT CASE WHEN count(*) OVER () > ` + strconv.Itoa(fewTexts) + ` THEN '' ELSE whom END AS whom
  FROM (` + whom + `)
), ` + seenCTE("seen", "{t} SEMI JOIN texts ON contains(lower(message), whom)", "{rows}")
}

// addrText is what a line has in it, in lower case, if its address is ip. One
// of IPv6 can be written in more ways than one, but for its start, and that
// too when it is short.
func addrText(ip string) string {
	switch i := strings.IndexByte(ip, ':'); i {
	case -1:
		return ip
	case 4:
		return ip[:5]
	}
	return ""
}

// addrTextSQL is addrText of a column.
func addrTextSQL(ip string) string {
	return "CASE WHEN NOT contains(" + ip + ", ':') THEN " + ip + " WHEN strpos(" + ip + ", ':') = 5 THEN left(" + ip + ", 5) ELSE '' END"
}

// triedCTE are the logins that failed, of the lines in from: one for each
// user, or none named, at an address in a second, since programs write
// several lines about one.
func triedCTE(from string) string {
	return `tried AS MATERIALIZED (
  SELECT ip, who, max(name) AS name, date_trunc('second', time) AS sec
  FROM ` + from + `
  WHERE did = 'failed'
  GROUP BY ip, who, sec
)`
}

// inSQL is who was in, of the lines rows picks from seen: those that say
// so, and those of a user at work that no failed login of theirs follows at
// once.
func inSQL(rows string) string {
	return `SELECT s.ip, s.who, s.name, s.time, s.did
  FROM (SELECT * FROM seen WHERE did <> 'failed' AND (` + rows + `)) s
  ASOF LEFT JOIN tried f ON f.ip = s.ip AND f.who = s.who AND f.sec >= date_trunc('second', s.time)
  WHERE s.did = 'worked' OR (f.sec IS NULL OR f.sec > s.time + {settle}) AND s.time <= (SELECT max(time) FROM {t} WHERE {lines}) - {settle}`
}

// guessingSQL lists who guesses passwords, with the board's placeholders:
// an address many logins failed at, and a user many failed for from many
// addresses, or from none the log names. got_in is how many users got in
// after that: at the address, of those tried there before, or any where many
// were; and the one user, where logins had failed before, theirs or others'.
// Who was in from there before it began, and then got their own password
// wrong, is not it. client_ip is where they got in, or the most logins failed.
//
// It reads only lines that may tell of a login that failed, and then those
// that may be about who it found.
var guessingSQL = `WITH ` + seenCTE("failing", "{t}", "{rows} AND regexp_matches(message, {mayfail})") + `, ` + triedCTE("failing") + `, counted AS MATERIALIZED (
  SELECT *, row_number() OVER (PARTITION BY ip ORDER BY sec, who) AS ip_nth, count(*) OVER (PARTITION BY ip, date_trunc('hour', sec)) AS ip_busy,
         row_number() OVER (PARTITION BY who ORDER BY sec, ip) AS who_nth, count(*) OVER (PARTITION BY who, date_trunc('hour', sec)) AS who_busy
  FROM tried
  WHERE {allowed}
), by_ip AS MATERIALIZED (
  SELECT ip, count(*) AS failed, count(DISTINCT who) FILTER (WHERE who <> '') AS users, count(*) FILTER (WHERE who = '') AS unnamed,
         bool_or(contains(who, {hidden})) AS hidden, arg_max(name, sec) FILTER (WHERE who <> '') AS name,
         min(sec) AS first, max(sec) AS last, min(sec) FILTER (WHERE ip_nth = {many}) AS many
  FROM counted
  WHERE ip <> ''
  GROUP BY ip
  HAVING count(*) >= {many} AND (max(ip_busy) >= {many} OR count(DISTINCT who) >= {many})
), by_who AS MATERIALIZED (
  SELECT who, count(*) AS failed, count(DISTINCT ip) FILTER (WHERE ip <> '') AS clients, mode(ip ORDER BY ip) FILTER (WHERE ip <> '') AS ip,
         arg_max(name, sec) AS name, min(sec) AS first, max(sec) AS last, min(sec) FILTER (WHERE who_nth = {many}) AS many
  FROM counted
  WHERE who <> '' AND NOT contains(who, {hidden})
  GROUP BY who
  HAVING max(who_busy) >= {many} AND (count(DISTINCT ip) FILTER (WHERE ip <> '') >= {clients} OR count(*) FILTER (WHERE ip <> '') = 0)
), ` + aboutCTE("SELECT "+addrTextSQL("ip")+" AS whom FROM by_ip UNION SELECT who FROM by_who") + `, was_in AS MATERIALIZED (
  ` + inSQL(`ip IN (SELECT ip FROM by_ip) OR who IN (SELECT who FROM by_who)`) + `
), pairs AS MATERIALIZED (
  SELECT ip, who, min(sec) AS since FROM tried GROUP BY ip, who
), been AS MATERIALIZED (
  SELECT ip, who, min(time) AS since FROM was_in GROUP BY ip, who
), fine AS (
  SELECT ip, greatest(count(DISTINCT (who, date_trunc('second', time))) FILTER (WHERE did = 'worked'), count(DISTINCT who)) AS n
  FROM was_in
  GROUP BY ip
), ip_in AS (
  SELECT b.ip, count(DISTINCT i.who) AS users, arg_min(i.name, i.time) AS name
  FROM by_ip b JOIN was_in i ON i.ip = b.ip AND i.time > b.many JOIN been h ON h.ip = i.ip AND h.who = i.who
  LEFT JOIN pairs p ON p.ip = i.ip AND p.who = i.who AND p.since <= i.time
  WHERE (p.who IS NOT NULL OR b.users >= {many} OR b.unnamed >= {many}) AND (b.users <> 1 OR h.since >= b.first)
  GROUP BY b.ip
), who_fine AS (
  SELECT who, count(DISTINCT (ip, date_trunc('second', time))) FILTER (WHERE did = 'worked') AS n
  FROM was_in
  GROUP BY who
), who_in AS (
  SELECT b.who, arg_min(i.ip, i.time) AS ip
  FROM by_who b JOIN was_in i ON i.who = b.who AND i.time > b.many JOIN been h ON h.ip = i.ip AND h.who = i.who
  LEFT JOIN (SELECT ip, min(since) AS since FROM pairs GROUP BY ip) p ON p.ip = i.ip AND p.since <= i.time
  WHERE p.ip IS NOT NULL AND h.since >= b.first OR b.clients = 0
  GROUP BY b.who
)
SELECT CASE WHEN b.users > 1 THEN 'one address, several users' WHEN b.users = 1 AND NOT b.hidden THEN 'one address, one user' ELSE 'one address' END AS what,
       b.ip AS client_ip, CASE WHEN b.users = 1 AND NOT b.hidden THEN b.name END AS username,
       CASE WHEN b.users > 0 AND NOT b.hidden THEN b.users END AS users, 1 AS clients, b.failed,
       coalesce(i.users, 0) AS got_in, NULLIF(i.name, '') AS got_in_as, b.first, b.last
FROM by_ip b LEFT JOIN fine USING (ip) LEFT JOIN ip_in i USING (ip)
WHERE b.failed >= coalesce(fine.n, 0)
UNION ALL
SELECT CASE WHEN b.clients = 0 THEN 'one user' ELSE 'one user, many addresses' END, coalesce(NULLIF(i.ip, ''), b.ip), b.name, 1, NULLIF(b.clients, 0), b.failed,
       CASE WHEN i.who IS NULL THEN 0 ELSE 1 END, CASE WHEN i.who IS NOT NULL THEN b.name END, b.first, b.last
FROM by_who b LEFT JOIN who_fine USING (who) LEFT JOIN who_in i USING (who)
WHERE b.failed >= coalesce(who_fine.n, 0)`

const guessingOrder = "\nORDER BY (got_in > 0) DESC, failed DESC, client_ip, username"

// hopsCTE are the users' moves from one country to another that were
// faster than flying, over the range and the day before it. Where an
// address the allowlist covers whole is, such as the VPN's, tells nothing.
//
// It reads every line for who was where how often, and then again those that
// may be about a user who was in more than one country.
var hopsCTE = `WITH at_work AS MATERIALIZED (
  SELECT lower(split_part(s, chr(31), 3)) AS who, split_part(s, chr(31), 2) AS ip, sum(times) AS n
  FROM (SELECT s, count(*) AS times FROM (SELECT log_seen(message) AS s FROM {t} WHERE {rows}) GROUP BY s)
  WHERE NOT starts_with(s, 'failed') AND ip <> '' AND who <> '' AND NOT contains(who, {hidden})
  GROUP BY ALL
), places AS MATERIALIZED (
  SELECT ip, geo_country(ip) AS country, geo_org(ip) AS network
  FROM (SELECT DISTINCT ip FROM at_work)
  WHERE {allowed}
), usual AS MATERIALIZED (
  SELECT who, arg_max(country, (n, country)) AS usual
  FROM (SELECT who, country, sum(n) AS n FROM at_work JOIN places USING (ip) WHERE country IS NOT NULL GROUP BY who, country)
  GROUP BY who
  HAVING count(*) > 1
), ` + aboutCTE("SELECT who AS whom FROM usual") + `, ` + triedCTE("seen") + `, steps AS (
  SELECT who, name, time, ip, country, lag(time) OVER w AS was_time, lag(ip) OVER w AS was_ip, lag(country) OVER w AS was
  FROM (` + inSQL(`who IN (SELECT who FROM usual)`) + `) JOIN places USING (ip)
  WHERE country IS NOT NULL
  WINDOW w AS (PARTITION BY who ORDER BY time, ip)
), hops AS MATERIALIZED (
  SELECT who, name, time, country <> usual AS there, CASE WHEN there THEN country ELSE was END AS country, CASE WHEN there THEN ip ELSE was_ip END AS ip,
         CASE WHEN there THEN was ELSE country END AS usual, CASE WHEN there THEN was_ip ELSE ip END AS usual_ip,
         geo_km(was, country) AS km, epoch(time - was_time) AS seconds
  FROM (SELECT * FROM steps WHERE was <> country AND time >= {from} AND time < {to}) JOIN usual USING (who)
  WHERE geo_km(was, country) * 3600.0 / {flying} > epoch(time - was_time)
)`

// travelSQL lists who was in two places too far apart: country and usual,
// where most of what they did in that time was.
var travelSQL = hopsCTE + `
SELECT arg_max(name, time) AS username, country, arg_min(ip, (seconds, ip)) AS client_ip, any_value(network) AS network,
       usual, arg_min(usual_ip, (seconds, ip)) AS usual_ip, CAST(round(min(seconds) / 60) AS BIGINT) AS minutes_apart, max(km) AS km_apart,
       count(*) AS times, min(time) AS first, max(time) AS last
FROM hops LEFT JOIN places USING (ip, country)
GROUP BY who, hops.country, usual`

const travelOrder = "\nORDER BY km_apart DESC, minutes_apart, username, country"

// loginFill fills in what is the same for every use of these queries.
func (e *Engine) loginFill() *strings.Replacer {
	return strings.NewReplacer("{many}", strconv.Itoa(minLoginFails), "{clients}", strconv.Itoa(minTargetClients), "{hidden}", alb.SQLString(hidepaths.Hidden),
		"{settle}", fmt.Sprintf("INTERVAL %d SECOND", int(workAfter.Seconds())), "{flying}", strconv.Itoa(flying), "{mayfail}", alb.SQLString(logwho.MayFail), "{allowed}", e.notAllowed("ip"))
}

// guessing and travel are the queries over the rows {where} picks, and for
// travel the day before those.
func (e *Engine) guessing() string {
	return strings.NewReplacer("{rows}", "{where}", "{lines}", "{where}").Replace(e.loginFill().Replace(guessingSQL))
}

func (e *Engine) travel(q string) string {
	return strings.NewReplacer("{rows}", "{where_back}", "{lines}", "{where_back}").Replace(e.loginFill().Replace(q))
}

// loginPanel is a panel's query of one of these: the times as people read
// them.
func loginPanel(q, order string) string {
	return "SELECT * REPLACE (strftime(first_seen, '%b %d %H:%M') AS first_seen, strftime(last_seen, '%b %d %H:%M') AS last_seen)\nFROM (SELECT * RENAME (first AS first_seen, last AS last_seen) FROM (" +
		q + "\n))" + order + "\nLIMIT 15"
}

// kmFunc is geo_km.
type kmFunc struct{}

func (kmFunc) Config() duckdb.ScalarFuncConfig {
	in, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_BIGINT)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{in, in}, ResultTypeInfo: out}
}

func (kmFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		a, _ := v[0].(string)
		b, _ := v[1].(string)
		if km, ok := geodist.Apart(a, b); ok {
			return int64(km), nil
		}
		return nil, nil
	}}
}

func init() {
	guess := func(in bool) *caughtRule {
		c := &caughtRule{kinds: []string{"cloudwatch"}, window: time.Hour, one: "attacker guessing passwords", many: "attackers guessing passwords", who: "attacker",
			found: "guessing passwords", none: "nobody guessed passwords",
			part: func(e *Engine, ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) ([]newItem, error) {
				return e.guessersIn(ctx, t, about, from, to, in)
			},
			windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
				return b.boardWindows(ctx, about, start, w, `SELECT k
FROM (SELECT {k} AS k, log_login(message) AS did FROM {t} WHERE {where} AND regexp_matches(message, {mayfail}))
WHERE did = 'failed'
GROUP BY k
HAVING count(*) >= `+strconv.Itoa(minLoginFails), b.e.loginFill())
			}}
		return c
	}
	caughtRules["guessing"] = guess(false)
	// guessed is a rule of requests too, and the same in words.
	in := guess(true)
	r := caughtRules["guessed"]
	r.kinds, r.part, r.windows = in.kinds, in.part, in.windows
	caughtRules["travel"] = &caughtRule{kinds: []string{"cloudwatch"}, window: time.Hour, since: true, one: "user in two distant places", many: "users in two distant places", who: "user",
		found: "in two places too far apart for the time between", none: "no user was in two places too far apart for the time between",
		needs: (*Engine).placesNeed, part: (*Engine).travellersIn,
		windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.boardWindows(ctx, about, start, w, b.e.travel(hopsCTE)+"\nSELECT DISTINCT {k} AS k FROM hops", strings.NewReplacer())
		}}
}

// userText is a user of an application as an alert or a digest can name
// them: by the label redacted copies have for them, which the user page here
// turns back into the name. Alerts go to places the names must not.
func (e *Engine) userText(ctx context.Context, name string) string {
	switch {
	case name == "" || strings.Contains(name, hidepaths.Hidden):
		return "a user"
	case redactorIn(ctx) != nil: // it is one already
		return clientText(name)
	case e.opts.Redactor == nil:
		return "a user"
	}
	return clientText(e.opts.Redactor.Value(redact.Person, name))
}

// guessersIn lists who guessed passwords in [from, to): in, those who got in.
func (e *Engine) guessersIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time, in bool) (out []newItem, err error) {
	q := "SELECT * FROM (" + e.guessing() + "\n)"
	if in {
		q += "\nWHERE got_in > 0"
	}
	err = e.boardRows(ctx, t, about, from, to, q+guessingOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		c, failed := clientText(text("client_ip")), plural(num("failed"), "failed login")
		who, key, s := c, "ip "+text("client_ip"), failed
		if what := text("what"); strings.HasPrefix(what, "one user") {
			who, key = e.userText(ctx, text("username")), "user "+strings.ToLower(text("username"))
			if n := num("clients"); n > 0 {
				s += " from " + counted(n, "address", "addresses")
			}
			switch at := num("clients") > 0; {
			case num("got_in") > 0 && at:
				s += ", then one worked from " + c
			case num("got_in") > 0:
				s += ", then one worked"
			case at:
				s += ", most from " + c
			}
		} else {
			if n := num("users"); n > 1 {
				s += " for " + plural(n, "user")
			} else if n == 1 {
				s += " for " + e.userText(ctx, text("username"))
			}
			switch n := num("got_in"); {
			case n == 1:
				s += ", then got in as " + e.userText(ctx, text("got_in_as"))
			case n > 1:
				s += fmt.Sprintf(", then got in as %s and %s more", e.userText(ctx, text("got_in_as")), commas(n-1))
			}
		}
		out = append(out, newItem{key: key, text: who + " (" + s + ")"})
	})
	return out, err
}

// travellersIn lists who was in two distant places in [from, to).
func (e *Engine) travellersIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	q := "SELECT *, coalesce(geo_country_name(client_ip), country) AS country_name, coalesce(geo_country_name(usual_ip), usual) AS usual_name FROM (" + e.travel(travelSQL) + "\n)"
	err = e.boardRows(ctx, t, about, from, to, q+travelOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		where := func(name, code, ip string) string {
			s := countryName(text(name))
			if s == "" {
				s = clientText(text(code))
			}
			return s + " (" + clientText(text(ip)) + ")"
		}
		out = append(out, newItem{key: strings.ToLower(text("username")) + "\x00" + text("country"), text: fmt.Sprintf("%s: %s and %s, at least %s km apart, within %s",
			e.userText(ctx, text("username")), where("country_name", "country", "client_ip"), where("usual_name", "usual", "usual_ip"), commas(num("km_apart")), fmtApart(num("minutes_apart")))})
	})
	return out, err
}

// fmtApart is a number of minutes, for people.
func fmtApart(min int64) string {
	switch {
	case min < 1:
		return "a minute"
	case min < 120:
		return plural(min, "minute")
	}
	return plural((min+30)/60, "hour")
}
