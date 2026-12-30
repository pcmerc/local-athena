package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// Who calls AWS from a place they never did before: a user, a role or the
// root user of an account, from a country or a network none of their
// earlier calls in the logs came from. A stolen access key is used from
// somewhere else than its owner's, whatever is called with it. By GeoIP, so
// it needs its data; calls AWS makes itself, and those through a VPC
// endpoint, come from no place. A panel of the CloudTrail board, and two
// rules.

const (
	placeAge   = 24 * time.Hour // how long someone must have been calling before a place is new for them,
	placeCalls = 10             // ...and with how many calls: a new user is new everywhere
	// placeNets is how many networks someone can have used before another
	// says nothing: a laptop that travels. A new country always does.
	placeNets = 5
)

// trailWho is who a call is counted for: a user; a role, whatever session
// it was used in, or whoever signed in with one through single sign-on,
// whose session is their name; or root. NULL for a service of AWS.
const trailWho = `(CASE WHEN useridentity.type IN ('AWSService', 'AWSAccount') THEN NULL
         WHEN useridentity.type = 'AssumedRole' AND NOT starts_with(coalesce(useridentity.sessioncontext.sessionissuer.username, ''), 'AWSReservedSSO_')
         THEN coalesce(useridentity.sessioncontext.sessionissuer.username, split_part(actor, '/', 1))
         ELSE actor END)`

// trailAccount is the account someone is of; the one a call was made in can
// be another.
const trailAccount = `coalesce(useridentity.accountid, recipientaccountid, '')`

// placesCTE are the addresses each used up to a range's end, and where those
// are. Amazon's networks are one: a role is used from all of them.
const placesCTE = `WITH calls AS MATERIALIZED (
  SELECT ` + trailAccount + ` AS account, ` + trailWho + ` AS who, sourceipaddress AS ip, min(time) AS first, count(*) AS n
  FROM {t}
  WHERE time < {to} AND regexp_matches(sourceipaddress, '^[0-9a-fA-F.:]+$')
  GROUP BY 1, 2, 3
), places AS MATERIALIZED (
  SELECT ip, geo_country(ip) AS country, CASE WHEN starts_with(geo_org(ip), 'Amazon') THEN 'Amazon' ELSE geo_org(ip) END AS network
  FROM (SELECT DISTINCT ip FROM calls WHERE who IS NOT NULL)
)`

// newPlacesSQL lists who called from a new place, with the board's
// placeholders: the rows {where} picks count, and all the logs before are
// what they are compared with.
//
//   - used: the places each called from, and when they first did;
//   - fresh: the addresses of a place first used in the range, by someone
//     known for a while. A new country's networks aren't told of too;
//   - past: what each did before that.
const newPlacesSQL = placesCTE + `, used AS MATERIALIZED (
  SELECT account, who, ip, country, network, first, n,
         min(first) OVER (PARTITION BY account, who) AS since,
         min(first) OVER (PARTITION BY account, who, country) AS country_first,
         min(first) OVER (PARTITION BY account, who, network) AS network_first
  FROM calls JOIN places USING (ip)
  WHERE who IS NOT NULL AND country IS NOT NULL
), fresh AS MATERIALIZED (
  SELECT account, who, ip, country, network, what, CASE what WHEN 'country' THEN country ELSE network END AS place,
         CASE what WHEN 'country' THEN country_first ELSE network_first END AS began
  FROM (
    SELECT *, CASE WHEN country_first >= {from} AND country_first >= since + {age} THEN 'country'
                   WHEN network IS NOT NULL AND network_first >= {from} AND network_first >= since + {age} THEN 'network' END AS what
    FROM used
  )
  WHERE what IS NOT NULL AND {allowed}
), past AS (
  SELECT account, who, what, place, sum(n) AS calls, count(DISTINCT network) AS networks, arg_max(was, (n, was)) AS usual
  FROM (
    SELECT f.account, f.who, f.what, f.place, u.network, u.n, CASE f.what WHEN 'country' THEN u.country ELSE u.network END AS was
    FROM (SELECT DISTINCT account, who, what, place, began FROM fresh) f JOIN used u ON u.account = f.account AND u.who = f.who AND u.first < f.began
  )
  GROUP BY 1, 2, 3, 4
), here AS (
  SELECT ` + trailAccount + ` AS account, ` + trailWho + ` AS who, sourceipaddress AS ip, actor, time, {outcome} AS outcome,
         CASE WHEN starts_with(useridentity.accesskeyid, 'AKIA') THEN '…' || right(useridentity.accesskeyid, 4) END AS key
  FROM {t}
  WHERE {where} AND sourceipaddress IN (SELECT ip FROM fresh)
)
SELECT arg_max(actor, time) AS actor, who AS username, account, what AS new, mode(country ORDER BY country) AS country, mode(network ORDER BY network) AS network,
       mode(ip ORDER BY ip) AS client_ip, any_value(usual) AS usual, arg_max(key, time) FILTER (WHERE key IS NOT NULL) AS access_key,
       count(*) AS calls, count(*) FILTER (WHERE outcome = 'change') AS changes, count(*) FILTER (WHERE outcome = 'denied') AS denied,
       strftime(min(time), '%b %d %H:%M') AS first_seen, strftime(max(time), '%b %d %H:%M') AS last_seen
FROM here JOIN fresh USING (account, who, ip) JOIN past USING (account, who, what, place)
WHERE past.calls >= {enough} AND (what = 'country' OR past.networks < {many})
GROUP BY account, who, what, place`

const newPlacesOrder = "\nORDER BY new, changes DESC, calls DESC, account, username, country, network"

// newPlaces fills in what is the same for every use of the query. Calls from
// an address the allowlist covers whole, such as the VPN's, are nothing to
// look into.
func (e *Engine) newPlaces() string {
	return strings.NewReplacer("{age}", fmt.Sprintf("INTERVAL %d HOUR", int(placeAge.Hours())), "{enough}", strconv.Itoa(placeCalls), "{many}", strconv.Itoa(placeNets),
		"{outcome}", trailOutcome, "{allowed}", e.notAllowed("ip")).Replace(newPlacesSQL)
}

// placesNeed says what is missing to tell where an address is.
func (e *Engine) placesNeed() error {
	switch {
	case e.hide.Load().Addresses():
		return errAddressesNoCountry
	case e.geoDB() == nil:
		return ErrNoGeoIP
	}
	return nil
}

func init() {
	places := func(countries bool) *caughtRule {
		c := &caughtRule{kinds: []string{"cloudtrail"}, window: time.Hour, before: placeAge, since: true,
			one: "place an account is used from", many: "places accounts are used from", who: "account", whos: "accounts",
			found: "used from a new place", none: "no account was used from a new place", needs: (*Engine).placesNeed,
			part: func(e *Engine, ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) ([]newItem, error) {
				return e.newPlacesIn(ctx, t, about, from, to, countries)
			},
			// The windows someone was first in a place in.
			windows: func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
				return b.boardWindows(ctx, DashboardFilter{}, start, w, placesCTE+`
SELECT DISTINCT {k} AS k
FROM (
  SELECT min(first) AS time FROM calls JOIN places USING (ip) WHERE country IS NOT NULL GROUP BY account, who, country
  UNION ALL
  SELECT min(first) AS time FROM calls JOIN places USING (ip) WHERE network IS NOT NULL GROUP BY account, who, network
)
WHERE time >= {from}`, strings.NewReplacer())
			}}
		if countries {
			c.one, c.many = "country an account is used from", "countries accounts are used from"
			c.found, c.none = "used from a new country", "no account was used from a new country"
		}
		return c
	}
	caughtRules["newplaces"], caughtRules["newplaces:countries"] = places(false), places(true)
}

// newPlacesIn lists who called from a new place in [from, to).
func (e *Engine) newPlacesIn(ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time, countries bool) (out []newItem, err error) {
	q := "SELECT *, coalesce(geo_country_name(client_ip), country) AS name FROM (" + e.newPlaces() + "\n)"
	if countries {
		q += "\nWHERE new = 'country'"
	}
	err = e.boardRows(ctx, t, about, from, to, q+newPlacesOrder+"\nLIMIT "+strconv.Itoa(caughtLimit), func(text func(string) string, num func(string) int64) {
		code := func(s string) string { return "`" + plainPath(s) + "`" }
		who := code(text("username"))
		if a := text("account"); a != "" {
			if redactorIn(ctx) == nil { // its label says what it is
				who += " of account " + clientText(a)
			} else {
				who += " of " + clientText(a)
			}
		}
		country, key, usual := clientText(text("country")), text("country"), clientText(text("usual"))
		if n := countryName(text("name")); n != "" {
			country = n
		}
		where := country
		if net := text("network"); text("new") == "network" {
			where, key, usual = code(net)+" in "+country, net, code(text("usual"))
		} else if net != "" {
			where += ", " + code(net)
		}
		what := []string{plural(num("calls"), "call") + " from " + where + ", " + clientText(text("client_ip"))}
		if k := text("access_key"); k != "" && k != redact.Removed {
			what[0] += ", with key " + code(k)
		}
		if n := num("changes"); n > 0 {
			what = append(what, plural(n, "change"))
		}
		if n := num("denied"); n > 0 {
			what = append(what, commas(n)+" denied")
		}
		if text("usual") != "" {
			what = append(what, "before mostly "+usual)
		}
		out = append(out, newItem{key: strings.Join([]string{text("account"), text("username"), text("new"), key}, "\x00"), text: who + " (" + strings.Join(what, "; ") + ")"})
	})
	return out, err
}

// countryName is a country's name as an alert can show it: "" for what
// isn't one. It is the GeoIP data's, not the logs'.
func countryName(s string) string {
	if len(s) > 60 || strings.ContainsAny(s, "`<>[]*_|\n\r") {
		return ""
	}
	return s
}
