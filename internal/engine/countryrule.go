package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A rule for an AWS WAF web ACL that matches whole countries, from the map.
// As the one for fingerprints, it only counts: whoever adds it sees what it
// would have turned away, and then decides. local-athena writes the text and
// changes nothing in AWS, nor in Cloudflare.

const (
	maxCountryRule  = 50 // as many as AWS takes in one
	countryRuleFile = "local-athena-country-rule.json"
	countryRuleName = "local-athena-countries-" // and the day
)

// wafCountries are the codes a GeoMatchStatement takes. Only one of them
// reaches the rule, so that nothing else in a request or a log can.
const wafCountries = " AF AX AL DZ AS AD AO AI AQ AG AR AM AW AU AT AZ BS BH BD BB BY BE BZ BJ BM BT BO BQ BA BW BV BR IO BN BG BF BI KH CM CA CV KY CF TD CL CN CX CC CO KM CG CD CK CR CI HR CU CW CY CZ DK DJ DM DO EC EG SV GQ ER EE ET FK FO FJ FI FR GF PF TF GA GM GE DE GH GI GR GL GD GP GU GT GG GN GW GY HT HM VA HN HK HU IS IN ID IR IQ IE IM IL IT JM JP JE JO KZ KE KI KP KR KW KG LA LV LB LS LR LY LI LT LU MO MK MG MW MY MV ML MT MH MQ MR MU YT MX FM MD MC MN ME MS MA MZ MM NA NR NP NL NC NZ NI NE NG NU NF MP NO OM PK PW PS PA PG PY PE PH PN PL PT PR QA RE RO RU RW BL SH KN LC MF PM VC WS SM ST SA SN RS SC SL SG SX SK SI SB SO ZA GS SS ES LK SD SR SJ SZ SE CH SY TW TJ TZ TH TL TG TK TO TT TN TR TM TC TV UG UA AE GB US UM UY UZ VU VE VN VG VI WF EH YE ZM ZW XK "

// CountryRuleRequest is the log and range to count in, and the countries the
// rule is for. Its filters are not used: a rule has none of them.
type CountryRuleRequest struct {
	DashboardRequest
	Countries []string `json:"countries"`
}

// CountryRule is the rule, and what it would have matched.
type CountryRule struct {
	Table string `json:"table"`
	Kind  string `json:"kind"` // http or waf
	From  string `json:"from"`
	To    string `json:"to"`
	// Countries are those in the rule, in the order they were asked for.
	Countries []RuleCountry `json:"countries"`
	// Requests are all in the range.
	Requests int64 `json:"requests"`
	// UsersFrom is the application's log that names the users, "" for none.
	UsersFrom string `json:"users_from,omitempty"`
	// Users are the different ones of all the countries together: someone can
	// have been in from two.
	Users int64 `json:"users"`
	// WebACLs are where the requests came to, where the log says.
	WebACLs []BotRuleACL `json:"web_acls"`
	Name    string       `json:"name"`
	// File is the rule, and Terraform the same for a web ACL that Terraform
	// has; nil for a log of Cloudflare's: behind it AWS WAF sees Cloudflare's
	// addresses, and would match where its own servers are.
	File      *BlocklistFile `json:"file"`
	Terraform *BlocklistFile `json:"terraform"`
	// Cloudflare is the expression of a custom rule of its, instead.
	Cloudflare string `json:"cloudflare,omitempty"`
	// Notes are what else there is to know before it is used.
	Notes []string `json:"notes"`
}

// RuleCountry is a country and what a rule on it would have matched in the
// range.
type RuleCountry struct {
	Code     string `json:"code"`
	Requests int64  `json:"requests"`
	// Let are those the WAF let through or, in a log of requests, those that
	// got an answer that is no error.
	Let       int64 `json:"let_through"`
	Addresses int64 `json:"addresses"`
	// Known are the addresses on the allowlist, or a known crawler's.
	Known int64 `json:"known_good"`
	// Users are how many the application's log names from there, without
	// the logins that failed.
	Users int64 `json:"users"`
	// Served: it is among --countries.
	Served bool `json:"served"`
}

// ruleCounts says whether what a country rule matches can be counted in t.
func ruleCounts(t *tableSet) bool {
	return t.format.Dash != nil && mapOf(t) || strings.EqualFold(t.format.Name, "waf")
}

// countryRuleTable is the log a country rule made from the map of t is
// counted in: t, or if that isn't one of requests the first that is, nil for
// none.
func (e *Engine) countryRuleTable(t *tableSet) *tableSet {
	if ruleCounts(t) {
		return t
	}
	var waf *tableSet
	for _, t := range e.tablesNow() {
		switch {
		case !ruleCounts(t):
		case t.format.Dash != nil:
			return t
		case waf == nil:
			waf = t
		}
	}
	return waf
}

// RuleCountries are the codes asked for, each once, as a rule takes them.
func RuleCountries(asked []string) (codes []string, err error) {
	for _, c := range asked {
		if c = strings.ToUpper(strings.TrimSpace(c)); c == "UK" {
			return nil, errors.New(`country "UK": the United Kingdom's code is GB`)
		} else if !isCountry(c) {
			return nil, fmt.Errorf("%q is not a country AWS WAF has a code for: use two letters, such as BR", c)
		}
		if !slices.Contains(codes, c) {
			codes = append(codes, c)
		}
	}
	switch n := len(codes); {
	case n == 0:
		return nil, errors.New("pick a country to have a rule for it")
	case n > maxCountryRule:
		return nil, fmt.Errorf("a rule takes %d countries at most", maxCountryRule)
	}
	return codes, nil
}

// CountryRule makes a rule that counts the requests from the countries asked
// for, and says what it would have matched.
func (e *Engine) CountryRule(ctx context.Context, req CountryRuleRequest) (*CountryRule, error) {
	r := &CountryRule{Countries: []RuleCountry{}, WebACLs: []BotRuleACL{}, Notes: []string{}}
	picked, err := RuleCountries(req.Countries)
	if err != nil {
		return nil, err
	}
	for _, c := range picked {
		r.Countries = append(r.Countries, RuleCountry{Code: c, Served: slices.Contains(e.opts.Countries, c)})
	}
	if t := e.tableNamed(cmp.Or(req.Table, e.Table())); t != nil {
		if t = e.countryRuleTable(t); t == nil {
			return nil, errors.New("none of these logs has the requests a country's rule would match: load those of an ALB, CloudFront or AWS WAF")
		}
		req.Table = t.name
	}
	req.Filter = DashboardFilter{}
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	// Which addresses are known good can't be told with it unreadable.
	if _, err := e.allowList(); err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so what the rule would do to its addresses can't be told; fix it first: %w", err)
	}
	r.Table, r.Kind, r.From, r.To = sc.tbl.name, "http", sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339)
	if sc.board != nil {
		r.Kind = sc.board.kind
	}
	r.Name = countryRuleName + sc.to.Add(-time.Second).UTC().Format(time.DateOnly)
	if err := e.countryReach(ctx, sc, r); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		if e.opts.Lazy {
			err = e.hideError(err) // it can quote a line of a file
		}
		return nil, e.noAddresses(err)
	}
	codes := make([]string, len(r.Countries))
	for i, c := range r.Countries {
		codes[i] = c.Code
	}
	by := blockedBy(sc.tbl)
	if by == blockCloudflare {
		r.Cloudflare = `(ip.src.country in {"` + strings.Join(codes, `" "`) + `"})`
		return r, nil
	}
	if r.File, r.Terraform, err = ruleFiles(countryRuleFile, countRule(r.Name, wafStatement{GeoMatchStatement: &wafGeoMatch{codes}})); err != nil {
		return nil, err
	}
	if by != "" {
		r.Notes = append(r.Notes, fmt.Sprintf("These are %s's logs: AWS WAF can only stop what goes through a load balancer, a CloudFront distribution or an API that has a web ACL, in front of it.", blockNames[by]))
	} else if name := strings.ToLower(sc.tbl.format.Name); name == "elb" || name == "s3" {
		r.Notes = append(r.Notes, map[string]string{"elb": "A Classic Load Balancer can't have a web ACL: this is for one in front of it, CloudFront's, or for an Application Load Balancer in its place.",
			"s3": "A bucket can't have a web ACL: this is for a CloudFront distribution's in front of it."}[name])
	}
	return r, nil
}

// countryReach counts what a rule on each country would have matched in the
// range, as the map does: by GeoIP, or by what WAF says itself.
func (e *Engine) countryReach(ctx context.Context, sc *dashScope, r *CountryRule) error {
	m := &mapLook{e: e, sc: sc, prevFrom: sc.from, prevTo: sc.from} // with nothing before it
	s := m.source(MapLayer{Source: "traffic", Table: sc.tbl.name})
	if need := e.placesNeed(); need != nil && !s.own {
		return need
	}
	var marks []string
	var args []any
	at := map[string]*RuleCountry{}
	for i := range r.Countries {
		c := &r.Countries[i]
		at[c.Code], marks, args = c, append(marks, "?"), append(args, c.Code)
	}
	in := " IN (" + strings.Join(marks, ", ") + ")"
	let := "n - n4 - n5"
	if r.Kind == "waf" {
		let = "n - n_bad"
	}
	rows, err := e.db.QueryContext(ctx, "WITH "+s.ctes+`,
placed AS MATERIALIZED (
  SELECT ip AS client_ip, sum(n) AS n, sum(`+let+`) AS let, `+s.country+` AS place
  FROM c
  WHERE cur
  GROUP BY ALL
)
SELECT coalesce(place, ''), CAST(sum(n) AS BIGINT), CAST(sum(let) AS BIGINT), count(DISTINCT client_ip), count(DISTINCT client_ip) FILTER (WHERE NOT (`+e.fingerprinted()+`))
FROM (SELECT client_ip, n, let, CASE WHEN place`+in+` THEN place END AS place FROM placed)
GROUP BY 1`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var code string
		var n, let, addresses, known int64
		if err := rows.Scan(&code, &n, &let, &addresses, &known); err != nil {
			return err
		}
		r.Requests += n
		if c := at[code]; c != nil {
			c.Requests, c.Let, c.Addresses, c.Known = n, let, addresses, known
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := e.countryUsers(ctx, m, r, at, in, args); err != nil {
		return err
	}
	if r.Kind != "waf" {
		return nil
	}
	r.WebACLs, err = e.ruleACLs(ctx, sc, "SELECT webaclid FROM "+sc.tbl.name+" WHERE "+inSpan("time", sc.from, sc.to)+" AND upper("+sc.board.country+")"+in, args)
	return err
}

// countryUsers counts the users an application's log names from each of the
// countries, and from all of them: people a block would keep out.
func (e *Engine) countryUsers(ctx context.Context, m *mapLook, r *CountryRule, at map[string]*RuleCountry, in string, args []any) error {
	t := e.logTable()
	if t == nil || e.placesNeed() != nil {
		return nil
	}
	s := m.source(MapLayer{Source: "traffic", Table: t.name, Other: true})
	rows, err := e.db.QueryContext(ctx, "WITH "+s.ctes+`
SELECT coalesce(place, ''), count(DISTINCT who)
FROM (SELECT who, `+s.country+` AS place FROM c WHERE cur AND who <> '')
WHERE place`+in+`
GROUP BY GROUPING SETS ((place), ())`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.UsersFrom = t.name
	for rows.Next() {
		var code string
		var n int64
		if err := rows.Scan(&code, &n); err != nil {
			return err
		}
		if c := at[code]; c != nil {
			c.Users = n
		} else if code == "" {
			r.Users = n
		}
	}
	return rows.Err()
}
