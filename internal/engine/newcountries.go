package engine

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Countries that are new or well up: of each country that requests come from
// in the newest hour, whether it ever had nearly as many in one hour of the
// week before. Unlike countries (traps.go) it takes no list of those you serve,
// and a few requests are nothing to tell of: a flood from where nobody uses
// you is bots behind rented addresses more often than it is customers. The map
// (clientmap.go) marks the same against the period before its range.
//
//	newcountries             of requests (HTTP and AWS WAF's logs), and of
//	                         a Network Load Balancer's connections
//	cloudwatch newcountries  of the users an application's log says were in:
//	                         there the first one counts
//
// All of the traffic can be up, in which case a country's is held against how
// much the rest grew. Known crawlers and what the allowlist covers don't
// count. By GeoIP, or for AWS WAF's logs by what those say.

const (
	countryAge   = 24 * time.Hour // of logs it takes before the time looked at,
	countryWeek  = 7 * 24 * time.Hour
	countryMonth = 30 * 24 * time.Hour // ...and how far back it looks: for users this far, as they come more seldom
	// A country is told of with this many more than at most in as long a time
	// before, as many times as many, and from so many addresses: one alone is
	// a client, and there are other rules for those.
	countryMore, countryTimes, countryClients = 50, 3, 3
	countryUsers                              = 3 // more users, for one that had some
	// usualFor is how long what is usual is kept between checks: all of the
	// week before is read for it.
	usualFor = time.Hour
)

// countryLog is how a kind of log tells where somebody is: SQL over its
// columns.
type countryLog struct {
	client string
	own    string // the country, where the log says it; "" for GeoIP
	bad    string // what went wrong, and...
	didBad string // ...that in words, after a number: "blocked"
	unit   string
	users  bool // it is about the users a log names, not its rows
}

func countryLogOf(t *tableSet) *countryLog {
	if d := t.format.Dash; d != nil {
		if d.Client == "" {
			return nil
		}
		return &countryLog{client: d.Client, bad: d.Status + " >= 400", didBad: "answered with an error", unit: "request"}
	}
	switch kind := strings.ToLower(t.format.Name); kind {
	case "waf":
		// ZZ is how an address of no country is written too.
		return &countryLog{client: "client_ip", own: "nullif(nullif(upper(country), '-'), 'ZZ')", bad: boardBad[kind].sql, didBad: boardBad[kind].name, unit: "request"}
	case "nlb":
		return &countryLog{client: "client_ip", bad: "false", unit: "connection"}
	case "cloudwatch":
		return &countryLog{users: true}
	}
	return nil
}

// back is how far before a time it looks for what is usual.
func (l *countryLog) back() time.Duration {
	if l.users {
		return countryMonth
	}
	return countryWeek
}

func init() {
	caughtRules["newcountries"] = &caughtRule{kinds: []string{"waf", "nlb", "cloudwatch"}, window: time.Hour, before: countryAge, ahead: true, once: true,
		one: "country new or well up", many: "countries new or well up", who: "country", whos: "countries",
		found: "new or well up", none: "no country is new or well up", needs: (*Engine).placesNeed,
		part: (*Engine).newCountriesIn, windows: (*btRun).newCountryWindows}
}

// perCountry are CTEs that end in per: how many came from each country, its
// place, by address (or, for users, by who and address) in each stretch k of
// the times {where} picks. {k} is a row's.
func (e *Engine) perCountry(l *countryLog) string {
	rows := `SELECT CAST(` + l.client + ` AS VARCHAR) AS client_ip, ` + orNull(l.own) + ` AS own, {k} AS k, count(*) AS n, count(*) FILTER (WHERE ` + l.bad + `) AS bad
  FROM {t}
  WHERE {where} AND ` + l.client + ` IS NOT NULL
  GROUP BY ALL`
	if l.users {
		rows = `SELECT split_part(s, chr(31), 2) AS client_ip, CAST(NULL AS VARCHAR) AS own, k, lower(split_part(s, chr(31), 3)) AS who
  FROM (SELECT log_seen(message) AS s, {k} AS k FROM {t} WHERE {where} GROUP BY ALL)
  WHERE NOT starts_with(s, 'failed') AND split_part(s, chr(31), 2) <> '' AND split_part(s, chr(31), 3) <> ''
  GROUP BY ALL`
	}
	return `WITH c AS MATERIALIZED (
  ` + rows + `
), places AS MATERIALIZED (
  SELECT client_ip, geo_country(client_ip) AS geo
  FROM (SELECT DISTINCT client_ip FROM c)
  WHERE ` + e.fingerprinted() + `
), per AS MATERIALIZED (
  SELECT c.*, coalesce(own, geo, '-') AS place
  FROM c JOIN places USING (client_ip)
)`
}

func orNull(sql string) string {
	if sql == "" {
		return "CAST(NULL AS VARCHAR)"
	}
	return sql
}

// amount is SQL for how many a group of per's rows are.
func (l *countryLog) amount() string {
	if l.users {
		return "count(DISTINCT who)"
	}
	return "CAST(sum(n) AS BIGINT)"
}

// usualCountries is what is usual: the most that came from each country, and
// in all, in any stretch of a window's length before a time.
type usualCountries struct {
	upTo, first time.Time
	most        map[string]int64
	all         int64
}

// usual reads it for the time before from, or takes what an earlier check
// did up to an hour before.
func (e *Engine) usual(ctx context.Context, l *countryLog, t *tableSet, about DashboardFilter, from, first time.Time, w time.Duration) (*usualCountries, error) {
	key := fmt.Sprintf("%s\x00%v\x00%s", t.name, about.Set(), w)
	e.usualMu.Lock()
	u := e.usualBy[key]
	e.usualMu.Unlock()
	if u != nil && u.first.Equal(first) && !u.upTo.After(from) && from.Sub(u.upTo) < min(w, usualFor) {
		return u, nil
	}
	u = &usualCountries{upTo: from, first: first, most: map[string]int64{}}
	err := e.boardRows(ctx, t, about, later(from.Add(-l.back()), first), from, strings.ReplaceAll(e.perCountry(l), "{k}", l.stretch(from, w))+`, each AS (
  SELECT place, k, `+l.amount()+` AS n FROM per GROUP BY ALL
)
SELECT place, max(n) AS most FROM each GROUP BY place
UNION ALL
SELECT '', max(n) FROM (SELECT CAST(sum(n) AS BIGINT) AS n FROM each GROUP BY k)`, func(text func(string) string, num func(string) int64) {
		if place := text("place"); place != "" {
			u.most[place] = num("most")
		} else {
			u.all = num("most")
		}
	})
	if err != nil {
		return nil, err
	}
	e.usualMu.Lock()
	defer e.usualMu.Unlock()
	if e.usualBy == nil || len(e.usualBy) > 100 { // of rules tried out
		e.usualBy = map[string]*usualCountries{}
	}
	e.usualBy[key] = u
	return u, nil
}

// stretch is SQL for which stretch of w a row's time is in: 0 is the one from
// from on, and the ones before, as far as back, are below it.
func (l *countryLog) stretch(from time.Time, w time.Duration) string {
	n := int64(l.back()/w) + 1 // a division cuts off towards 0, so count from one that none is before
	return fmt.Sprintf("(epoch_us(time) - %d) // %d - %d", from.UnixMicro()-n*w.Microseconds(), w.Microseconds(), n)
}

// spanWord is a window's length in words: in an hour.
func spanWord(w time.Duration) string {
	switch w {
	case time.Hour:
		return "an hour"
	case 24 * time.Hour:
		return "a day"
	}
	return fmtWindow(w)
}

// up says whether n from a country are new or well up, when at most was came
// from it in as long a time before; grew is how many times as much the others
// have.
func (l *countryLog) up(n, clients, was int64, grew float64) bool {
	more, few := int64(countryMore), clients < countryClients
	if l.users {
		if more, few = countryUsers, false; was == 0 {
			more = 1
		}
	}
	return !few && n-was >= more && float64(n) >= countryTimes*max(1, grew)*float64(was)
}

// newCountriesIn lists the countries that are new or well up in [from, to).
func (e *Engine) newCountriesIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) (out []newItem, err error) {
	l := countryLogOf(t)
	lo, _, err := e.spanOf(ctx, t, about)
	if l == nil || err != nil || lo == nil || from.Sub(*lo) < countryAge {
		return nil, err // nothing before it says what is usual
	}
	type country struct {
		code, name      string
		n, clients, bad int64
	}
	var all int64
	var list []country
	bad := "CAST(0 AS BIGINT)"
	if !l.users {
		bad = "CAST(sum(bad) AS BIGINT)"
	}
	err = e.boardRows(ctx, t, about, from, to, strings.ReplaceAll(e.perCountry(l), "{k}", "0")+`
SELECT place, geo_country_name(min(client_ip)) AS name, `+l.amount()+` AS n, count(DISTINCT client_ip) AS clients, `+bad+` AS bad
FROM per
GROUP BY place
ORDER BY n DESC, place`, func(text func(string) string, num func(string) int64) {
		c := country{text("place"), countryName(text("name")), num("n"), num("clients"), num("bad")}
		all += c.n
		if c.code != "-" && l.up(c.n, c.clients, 0, 1) {
			list = append(list, c)
		}
	})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	w := to.Sub(from).Truncate(time.Second) // a check's goes up to just past the newest line
	first := lo.UTC()
	usual, err := e.usual(ctx, l, t, about, from, first, w)
	if err != nil {
		return nil, err
	}
	before := "day before"
	if days := from.Sub(later(from.Add(-l.back()), first)).Round(24*time.Hour) / (24 * time.Hour); days > 1 {
		before = fmt.Sprintf("%d days before", days)
	}
	for _, c := range list {
		was, grew := usual.most[c.code], 1.0
		if others := usual.all - was; others >= countryMore {
			grew = float64(all-c.n) / float64(others)
		}
		if !l.up(c.n, c.clients, was, grew) {
			continue
		}
		what := fmt.Sprintf("%s from %s", plural(c.n, l.unit), counted(c.clients, "address", "addresses"))
		if c.bad > 0 {
			what += ", " + commas(c.bad) + " " + l.didBad
		}
		none := "none"
		if l.users {
			what, none = plural(c.n, "user")+" in from there", "nobody"
		}
		if was == 0 {
			what += "; " + none + " in the " + before
		} else {
			what += fmt.Sprintf("; at most %s in %s of the %s", commas(was), spanWord(w), before)
		}
		if served := e.opts.Countries; len(served) > 0 && !slices.Contains(served, c.code) {
			what += "; you don't serve it"
		}
		if c.name == "" {
			c.name = clientText(c.code)
		}
		out = append(out, newItem{key: c.code, text: c.name + " (" + what + ")"})
		if len(out) == caughtLimit {
			break
		}
	}
	return out, nil
}

// newCountryWindows says which windows may have such a country: as
// newCountriesIn, but for how much the others grew.
func (b *btRun) newCountryWindows(ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
	l, out := countryLogOf(b.t), map[int64]bool{}
	if l == nil {
		return out, nil
	}
	enough := fmt.Sprintf("clients >= %d AND n - was >= %d", countryClients, countryMore)
	if l.users {
		enough = fmt.Sprintf("n - was >= CASE WHEN was = 0 THEN 1 ELSE %d END", countryUsers)
	}
	q := strings.ReplaceAll(b.e.perCountry(l), "{k}", l.stretch(start, w)) + `, each AS (
  SELECT place, k, ` + l.amount() + ` AS n, count(DISTINCT client_ip) AS clients FROM per WHERE place <> '-' GROUP BY ALL
)
SELECT DISTINCT k
FROM (
  SELECT k, n, clients, coalesce(max(n) OVER (PARTITION BY place ORDER BY k RANGE BETWEEN ` + strconv.FormatInt(int64(l.back()/w), 10) + ` PRECEDING AND 1 PRECEDING), 0) AS was
  FROM each
)
WHERE k >= 0 AND ` + enough + ` AND n >= ` + strconv.Itoa(countryTimes) + ` * was`
	err := b.e.boardRows(ctx, b.t, about, start.Add(-l.back()), b.to, q, func(_ func(string) string, num func(string) int64) { out[num("k")] = true })
	return out, err
}
