package engine

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Users of an application who were in from a country they never were in from
// before, or with a browser they never used, by what its log tells of logins
// (userlogins.go) and all there is of it. A stolen password is used from
// somewhere else and with something else than its owner's, at whatever time:
// unlike a user in two distant places, which takes two that are too close in
// time. A failed login is not one. Countries are by GeoIP and need its data;
// browsers don't. A panel of the CloudWatch board, a part of the user page,
// and three rules:
//
//	cloudwatch newlogins            either
//	cloudwatch newlogins:countries  only countries, which security turns on
//	cloudwatch newlogins:browsers   only browsers: a new phone is one too

const (
	// A user must have been in on so many earlier days for a country to be
	// new for them, and for a browser: many people use a computer and a phone,
	// and it takes some days to have seen both.
	countryDays = 2
	browserDays = 5
	// manyPlaces is how many someone can have used before another says
	// nothing: who travels, or a user that several people share.
	manyPlaces = 5
)

// wereInCTE are the lines that say a user was in, before the end of the
// range, as in inSQL: one of a user at work isn't if a failed login of theirs
// from there follows at once. Few ever fail, so only those are looked at
// line by line.
const wereInCTE = `WITH failed AS MATERIALIZED (
  SELECT coalesce(client_ip, '') AS ip, lower(username) AS who, date_trunc('second', time) AS sec
  FROM {t}
  WHERE time < {to} AND login = 'failed' AND username IS NOT NULL AND {mine}
  GROUP BY ALL
), followed AS MATERIALIZED (
  SELECT DISTINCT a.ip, a.who, a.time
  FROM (
    SELECT l.*
    FROM (SELECT coalesce(client_ip, '') AS ip, lower(username) AS who, time FROM {t} WHERE time < {to} AND login = 'active' AND username IS NOT NULL AND {mine}) l
    SEMI JOIN failed f ON f.ip = l.ip AND f.who = l.who
  ) a
  ASOF JOIN failed f ON f.ip = a.ip AND f.who = a.who AND f.sec >= date_trunc('second', a.time)
  WHERE f.sec <= a.time + {settle}
), were_in AS (
  SELECT l.*
  FROM (
    SELECT coalesce(client_ip, '') AS ip, lower(username) AS who, username AS name, browser, login AS did, time
    FROM {t}
    WHERE time < {to} AND login <> 'failed' AND username IS NOT NULL AND {mine} AND NOT contains(username, {hidden})
      AND (login = 'worked' OR time <= (SELECT max(time) FROM {t} WHERE time < {to}) - {settle})
  ) l
  ANTI JOIN followed f ON l.did = 'active' AND f.ip = l.ip AND f.who = l.who AND f.time = l.time
), days AS MATERIALIZED (
  SELECT who, ip, browser, epoch_us(time) // 86400000000 AS day, min(time) AS first
  FROM were_in
  GROUP BY ALL
), places AS MATERIALIZED (
  SELECT ip, {country} AS country, {network} AS network
  FROM (SELECT DISTINCT ip FROM days)
), used AS MATERIALIZED (
  SELECT d.*, country, network, min(first) OVER (PARTITION BY who, country) AS country_first, min(first) OVER (PARTITION BY who, browser) AS browser_first
  FROM days d JOIN places USING (ip)
)`

// newLoginsSQL lists who was in from a new country or with a new browser, with
// the board's placeholders: the lines {where} picks count, and all the logs
// before are what they are compared with.
//
//   - things: the countries and browsers first used in the range;
//   - past: what each user did before that. usual is where, or what with, most
//     of their days were;
//   - fresh: where they were in from then. A browser that came with a new
//     country is told of with it.
const newLoginsSQL = wereInCTE + `, things AS (
  SELECT DISTINCT who, 'country' AS what, country AS thing, country_first AS began FROM used WHERE country IS NOT NULL AND country_first >= {from}
  UNION ALL
  SELECT DISTINCT who, 'browser', browser, browser_first FROM used WHERE browser IS NOT NULL AND browser_first >= {from}
), past AS MATERIALIZED (
  SELECT t.who, t.what, t.thing, count(DISTINCT u.day) AS days, count(DISTINCT CASE t.what WHEN 'country' THEN u.country ELSE u.browser END) AS others,
         mode(u.country ORDER BY u.country) AS usual, mode(u.browser ORDER BY u.browser) AS usual_browser
  FROM things t JOIN used u ON u.who = t.who AND u.first < t.began AND u.day < epoch_us(t.began) // 86400000000
  GROUP BY t.who, t.what, t.thing
  HAVING days >= {country_days} AND others BETWEEN 1 AND {many_places} - 1
), fresh AS MATERIALIZED (
  SELECT DISTINCT u.who, u.ip, u.browser, u.country, u.network, c.thing IS NOT NULL AS by_country, b.thing IS NOT NULL AS by_browser, coalesce(b.days, 0) AS browser_days
  FROM used u
  LEFT JOIN past c ON c.who = u.who AND c.what = 'country' AND c.thing = u.country
  LEFT JOIN past b ON b.who = u.who AND b.what = 'browser' AND b.thing = u.browser
  WHERE (c.thing IS NOT NULL OR b.thing IS NOT NULL) AND u.ip NOT IN (SELECT ip FROM (SELECT DISTINCT ip FROM used) WHERE NOT {allowed})
), told AS MATERIALIZED (
  SELECT *, CASE WHEN by_country THEN 'country' ELSE 'browser' END AS what, CASE WHEN by_country THEN country ELSE browser END AS thing
  FROM fresh f
  WHERE by_country OR browser_days >= {browser_days} AND NOT EXISTS (SELECT 1 FROM fresh c WHERE c.by_country AND c.who = f.who AND c.browser = f.browser)
), here AS (
  SELECT l.*
  FROM (SELECT coalesce(client_ip, '') AS ip, lower(username) AS who, username AS name, browser, login AS did, time FROM {t} WHERE {where} AND login <> 'failed' AND username IS NOT NULL AND {mine}) l
  ANTI JOIN followed f ON l.did = 'active' AND f.ip = l.ip AND f.who = l.who AND f.time = l.time
)
SELECT arg_max(h.name, (h.time, h.name)) AS username, CASE WHEN t.what = 'browser' THEN 'browser' WHEN bool_or(t.by_browser) THEN 'country and browser' ELSE 'country' END AS new,
       mode(t.country ORDER BY t.country) AS country, mode(t.network ORDER BY t.network) AS network, NULLIF(mode(h.ip ORDER BY h.ip), '') AS client_ip,
       coalesce(mode(h.browser ORDER BY h.browser) FILTER (WHERE t.by_browser), mode(h.browser ORDER BY h.browser)) AS browser,
       any_value(p.usual) AS usual, any_value(p.usual_browser) AS usual_browser, count(*) AS times,
       min(h.time) AS first, max(h.time) AS last
FROM here h JOIN told t ON t.who = h.who AND t.ip = h.ip AND t.browser IS NOT DISTINCT FROM h.browser
JOIN past p ON p.who = t.who AND p.what = t.what AND p.thing = t.thing
GROUP BY h.who, t.what, t.thing`

// The likeliest to be someone else first.
const newLoginsOrder = "\nORDER BY CASE new WHEN 'country and browser' THEN 0 WHEN 'country' THEN 1 ELSE 2 END, times DESC, username, country, browser"

// newLogins fills in what is the same for every use of the query. Without
// GeoIP no country is known, and only browsers are told of. mine picks the
// lines of one user.
func (e *Engine) newLogins(q, mine string) string {
	country, network := "geo_country(ip)", "geo_org(ip)"
	if e.placesNeed() != nil {
		country, network = "CAST(NULL AS VARCHAR)", "CAST(NULL AS VARCHAR)"
	}
	return strings.NewReplacer("{mine}", mine, "{country}", country, "{network}", network, "{country_days}", strconv.Itoa(countryDays), "{browser_days}", strconv.Itoa(browserDays),
		"{many_places}", strconv.Itoa(manyPlaces), "{hidden}", alb.SQLString(hidepaths.Hidden), "{settle}", fmt.Sprintf("INTERVAL %d SECOND", int(workAfter.Seconds())),
		"{allowed}", e.notAllowed("ip")).Replace(q)
}

func init() {
	// what: country, browser, or "" for either.
	logins := func(what string) *caughtRule {
		c := &caughtRule{kinds: []string{"cloudwatch"}, window: time.Hour, before: 24 * time.Hour, since: true,
			one: "user in from a country or with a browser new for them", many: "users in from a country or with a browser new for them", who: "user",
			found: "in from a country or with a browser they never used before", none: "no user was in from a country or with a browser they never used before", needs: (*Engine).placesNeed,
			part: func(e *Engine, ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) ([]newItem, error) {
				return e.newLoginsIn(ctx, t, about, from, to, what)
			},
			// The windows someone first used a country or a browser in, after
			// the days it takes to know them.
			windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
				return b.boardWindows(ctx, DashboardFilter{}, start, w, b.e.newLogins(wereInCTE, "true")+`
SELECT DISTINCT {k} AS k
FROM (
  SELECT unnest([CASE WHEN country IS NOT NULL THEN country_first END, CASE WHEN browser IS NOT NULL THEN browser_first END]) AS time, min(day) OVER (PARTITION BY who) AS since
  FROM used
)
WHERE time >= {from} AND epoch_us(time) // 86400000000 >= since + `+strconv.Itoa(countryDays), strings.NewReplacer())
			}}
		switch what {
		case "country":
			c.one, c.many = "user in from a country new for them", "users in from a country new for them"
			c.found, c.none = "in from a country they never were in from before", "no user was in from a country they never were in from before"
		case "browser":
			c.one, c.many, c.needs = "user in with a browser new for them", "users in with a browser new for them", nil
			c.found, c.none = "in with a browser they never used before", "no user was in with a browser they never used before"
		}
		return c
	}
	caughtRules["newlogins"], caughtRules["newlogins:countries"], caughtRules["newlogins:browsers"] = logins(""), logins("country"), logins("browser")
}

// newLoginsIn lists who was in from a new country, or with a new browser, in
// [from, to).
func (e *Engine) newLoginsIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time, what string) (out []newItem, err error) {
	q := "SELECT *, coalesce(geo_country_name(client_ip), country) AS country_name FROM (" + e.newLogins(newLoginsSQL, "true") + "\n)"
	if e.placesNeed() != nil {
		q = "SELECT *, NULL AS country_name FROM (" + e.newLogins(newLoginsSQL, "true") + "\n)"
	}
	if what != "" {
		q += "\nWHERE contains(new, '" + what + "')"
	}
	err = e.boardRows(ctx, t, about, from, to, q+newLoginsOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		country, code := countryName(text("country_name")), text("country")
		if country == "" {
			country = clientText(code)
		}
		from := ""
		if code != "" {
			from = " from " + country
			if n := text("network"); n != "" {
				from += ", `" + plainPath(n) + "`"
			}
			if ip := text("client_ip"); ip != "" {
				from += ", " + clientText(ip)
			}
		} else if ip := text("client_ip"); ip != "" {
			from = " from " + clientText(ip)
		}
		with, usual, key := browserText(text("browser")), clientText(text("usual")), code
		s := "in" + from
		switch text("new") {
		case "country and browser":
			s += " with " + with + ", both new for them"
		case "country":
			s += ", a country new for them"
		default:
			s = "in with " + with + ", new for them," + from
			s, usual, key = strings.TrimSuffix(s, ","), browserText(text("usual_browser")), text("browser")
		}
		if text("new") == "country and browser" && text("usual_browser") != "" {
			usual += " with " + browserText(text("usual_browser"))
		}
		out = append(out, newItem{key: strings.Join([]string{strings.ToLower(text("username")), text("new"), key}, "\x00"),
			text: e.userText(ctx, text("username")) + " (" + s + "; before mostly " + usual + ")"})
	})
	return out, err
}

var browserRe = regexp.MustCompile(`^[\w .+/()-]{1,60}$`)

// browserText is a browser as an alert can show it. An app's name is what its
// user agent says, so anybody's words.
func browserText(s string) string {
	if !browserRe.MatchString(s) {
		return "another browser"
	}
	return s
}
