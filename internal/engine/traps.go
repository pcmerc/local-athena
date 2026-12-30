package engine

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Trap paths (--trap-paths): paths nothing links to and no person would
// open, such as an old admin page's. Whoever asks for one is looking
// around, so the first request is enough: a panel, a reason to be among the
// suspicious clients, and an alert rule (caught.go). Known-good clients and
// verified crawlers are left out, as everywhere here.

const (
	// maxPathsGiven is how many paths a list such as --trap-paths can have,
	// and maxPathGiven how long each may be.
	maxPathsGiven = 50
	maxPathGiven  = 200
)

// parsePathList reads a comma-separated list of paths, each one exact
// (/api/v2/authenticate) or ending in * for every path under it
// (/account/*). what is what each is, for an error.
func parsePathList(what, s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		switch {
		case !strings.HasPrefix(p, "/"):
			return nil, fmt.Errorf("%s %q: start it with /", what, p)
		case len(p) > maxPathGiven:
			return nil, fmt.Errorf("%s %.40q…: at most %d characters", what, p, maxPathGiven)
		case strings.Contains(strings.TrimSuffix(p, "*"), "*"):
			return nil, fmt.Errorf("%s %q: a * may only end it, for every path under it", what, p)
		case strings.ContainsAny(p, "?#"):
			return nil, fmt.Errorf("%s %q: give the path alone, without a query", what, p)
		}
		for _, r := range p {
			if unicode.IsSpace(r) || !unicode.IsPrint(r) {
				return nil, fmt.Errorf("%s %q: no spaces or control characters", what, p)
			}
		}
		out = append(out, p)
	}
	if len(out) > maxPathsGiven {
		return nil, fmt.Errorf("at most %d %ss", maxPathsGiven, what)
	}
	return out, nil
}

// ParseTrapPaths reads --trap-paths: comma-separated paths, each one exact
// or ending in * for every path under it.
func ParseTrapPaths(s string) ([]string, error) {
	out, err := parsePathList("trap path", s)
	for _, p := range out {
		if strings.Trim(p, "/*") == "" {
			return nil, fmt.Errorf("trap path %q: everybody asks for that; name one that nobody would", p)
		}
	}
	return out, err
}

// trapSQL is SQL, with the dashboard's {raw_path} placeholder, true for a
// request for a trap path: in any case, with a / at its end or not. ""
// without any.
func (e *Engine) trapSQL() string {
	if len(e.opts.TrapPaths) == 0 {
		return ""
	}
	raw := "lower(split_part(CAST({raw_path} AS VARCHAR), '?', 1))"
	var or []string
	for _, p := range e.opts.TrapPaths {
		// In hex, so nothing in a path given reads as SQL or a placeholder.
		p = strings.ToLower(p)
		if under, ok := strings.CutSuffix(p, "*"); ok {
			or = append(or, "starts_with("+raw+", "+sqlText(under)+")")
		} else {
			or = append(or, "rtrim("+raw+", '/') = "+sqlText(strings.TrimRight(p, "/")))
		}
	}
	return "coalesce(" + strings.Join(or, " OR ") + ", false)"
}

// trapsSQL lists who asked for which trap path (trap: trapSQL), the
// dashboard's placeholders in it: the newest first.
func trapsSQL(trap string, o takingOpts) string {
	with, join, not := o.known()
	return with + `sprung AS (
  SELECT CAST({client} AS VARCHAR) AS client_ip, {path} AS path, count(*) AS requests,
         count(*) FILTER (WHERE {status} BETWEEN 200 AND 299) AS answered, min(time) AS first_seen, max(time) AS last_seen
  FROM {t}` + join + `
  WHERE {where}
    AND ` + trap + not + `
  GROUP BY 1, 2
)
SELECT client_ip, path, requests, answered, first_seen, last_seen
FROM sprung
WHERE ` + o.notCrawler("client_ip")
}

const trapsOrder = "last_seen DESC, client_ip, path"

// ErrNoTraps is what the traps rule says without any.
var ErrNoTraps = errors.New("no trap paths are set: name some that nobody would open with --trap-paths, such as /old-admin/*")

// checkTraps says which trap path is hidden: nobody would be seen asking
// for it, as all of them read the same.
func checkTraps(paths []string, hide *hidepaths.Rules) error {
	for _, p := range paths {
		under, all := strings.CutSuffix(p, "*")
		if hide.Label(p) != "" || all && hide.Label(under+"x") != "" {
			return fmt.Errorf("trap path %s is hidden (--hide-paths), so requests for it can't be told from the others there: pick one that isn't", p)
		}
	}
	return nil
}

// TrapState is what the page says about the trap paths.
type TrapState struct {
	Paths int `json:"paths"`
	// Hidden: why they aren't looked for, if a hidden pattern covers one.
	Hidden string `json:"hidden,omitempty"`
}

func (e *Engine) trapState() *TrapState {
	if len(e.opts.TrapPaths) == 0 {
		return nil
	}
	s := &TrapState{Paths: len(e.opts.TrapPaths)}
	if err := checkTraps(e.opts.TrapPaths, e.hide.Load()); err != nil {
		s.Hidden = err.Error()
	}
	return s
}

// Unexpected countries (--countries): with the countries you serve listed,
// requests and logins from any other, by GeoIP. A panel and two alert
// rules. Not a reason to be among the suspicious clients: someone who
// travels is a person all the same, and would end up in a blocklist.

// ParseCountries reads --countries: comma-separated two-letter codes.
func ParseCountries(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, c := range strings.Split(s, ",") {
		c = strings.ToUpper(strings.TrimSpace(c))
		switch {
		case c == "" || seen[c]:
			continue
		case c == "UK":
			return nil, errors.New(`country "UK": the United Kingdom's code is GB`)
		case !strings.Contains(countryCodes, " "+c+" ") || len(c) != 2:
			return nil, fmt.Errorf("country %.20q: use two-letter codes (ISO 3166), such as US,CA,GB", c)
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

// countryCodes are the ISO 3166-1 codes, and XK, which GeoIP databases use
// for Kosovo.
const countryCodes = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ" +
	" CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR" +
	" GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP" +
	" KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ" +
	" NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW" +
	" SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ" +
	" UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW "

// loginWorked is SQL for a login attempt's answer that let someone in: a
// 2xx, or sent on. Some forms send a wrong password on too.
const loginWorked = "({status} BETWEEN 200 AND 299 OR {status} IN (302, 303))"

// abroadSQL lists the countries other than those served that requests came
// from, the dashboard's placeholders in it: how many, how many were given
// something (2xx, from a target where the log says), the logins tried
// (login: loginSQL) and those that worked, and who sent most. An address
// whose country isn't known, such as a private one, is left out.
func abroadSQL(served []string, got, login string, o takingOpts) string {
	with, join, not := o.known()
	return with + `per AS (
  SELECT CAST({client} AS VARCHAR) AS client, count(*) AS n, count(*) FILTER (WHERE ` + got + `) AS ok,
         count(*) FILTER (WHERE ` + login + `) AS logins,
         count(*) FILTER (WHERE ` + login + ` AND ` + loginWorked + `) AS worked,
         min(time) AS first, max(time) AS last
  FROM {t}` + join + `
  WHERE {where}` + not + `
  GROUP BY 1
),
placed AS (SELECT *, geo_country(client) AS country FROM per WHERE ` + o.notCrawler("client") + `)
SELECT country, coalesce(max(geo_country_name(client)), country) AS name, sum(n) AS requests, count(*) AS clients,
       sum(ok) AS answered, sum(logins) AS logins, sum(worked) AS "logged in",
       arg_max(client, (worked, n, client)) AS client_ip, geo_org(arg_max(client, (worked, n, client))) AS network,
       min(first) AS first_seen, max(last) AS last_seen
FROM placed
WHERE ` + notServed("country", served) + `
GROUP BY country`
}

// notServed is SQL for whether a country is known and none of those served,
// which ParseCountries has checked are codes.
func notServed(country string, served []string) string {
	return "coalesce(" + country + " NOT IN ('" + strings.Join(served, "', '") + "'), false)"
}

// anyAbroad is SQL for whether a group's clients have one from elsewhere.
func (e *Engine) anyAbroad() string {
	return "bool_or(" + notServed("geo_country(client)", e.opts.Countries) + ")"
}

const abroadOrder = `"logged in" DESC, answered DESC, requests DESC, country`

// ErrNoCountries is what the countries rules say without --countries.
var ErrNoCountries = errors.New("no countries are set: list the ones you serve with --countries, such as US,CA")

// abroad says what the countries rules and the panel are missing.
func (e *Engine) abroad() error {
	return countriesNeed(e.opts.Countries, e.hide.Load(), e.geoDB())
}

func countriesNeed(served []string, hide *hidepaths.Rules, geo *geoip.DB) error {
	switch {
	case len(served) == 0:
		return ErrNoCountries
	case hide.Addresses():
		return errAddressesNoCountry
	case geo == nil:
		return ErrNoGeoIP
	}
	return nil
}

var errAddressesNoCountry = errors.New("the addresses in these logs are hidden (--hide-paths), so their countries can't be told")

// CountriesState is what the page says about the countries served.
type CountriesState struct {
	Served []string `json:"served"`
	// Missing: why the others can't be told.
	Missing string `json:"missing,omitempty"`
}

func (e *Engine) countriesState() *CountriesState {
	if len(e.opts.Countries) == 0 {
		return nil
	}
	s := &CountriesState{Served: e.opts.Countries}
	if err := e.abroad(); err != nil {
		s.Missing = err.Error()
	}
	return s
}
