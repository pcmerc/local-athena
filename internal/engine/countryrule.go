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

// A rule for an AWS WAF web ACL that matches whole countries, from the map:
// those it names, or all but those.
// As the one for fingerprints, it only counts: whoever adds it sees what it
// would have turned away, and then decides. local-athena writes the text and
// changes nothing in AWS, nor in Cloudflare.

const (
	maxCountryRule  = 50 // as many as AWS takes in one
	countryRuleFile = "local-athena-country-rule.json"
	countryRuleName = "local-athena-countries-" // and the day
	onlyRuleFile    = "local-athena-only-countries.json"
	onlyRuleName    = "local-athena-only-countries-"
	onlyListed      = 50   // of the others, how many are named
	noCountry       = "ZZ" // a code that none has
)

// wafCountries are the codes a GeoMatchStatement takes. Only one of them
// reaches the rule, so that nothing else in a request or a log can.
const wafCountries = " AF AX AL DZ AS AD AO AI AQ AG AR AM AW AU AT AZ BS BH BD BB BY BE BZ BJ BM BT BO BQ BA BW BV BR IO BN BG BF BI KH CM CA CV KY CF TD CL CN CX CC CO KM CG CD CK CR CI HR CU CW CY CZ DK DJ DM DO EC EG SV GQ ER EE ET FK FO FJ FI FR GF PF TF GA GM GE DE GH GI GR GL GD GP GU GT GG GN GW GY HT HM VA HN HK HU IS IN ID IR IQ IE IM IL IT JM JP JE JO KZ KE KI KP KR KW KG LA LV LB LS LR LY LI LT LU MO MK MG MW MY MV ML MT MH MQ MR MU YT MX FM MD MC MN ME MS MA MZ MM NA NR NP NL NC NZ NI NE NG NU NF MP NO OM PK PW PS PA PG PY PE PH PN PL PT PR QA RE RO RU RW BL SH KN LC MF PM VC WS SM ST SA SN RS SC SL SG SX SK SI SB SO ZA GS SS ES LK SD SR SJ SZ SE CH SY TW TJ TZ TH TL TG TK TO TT TN TR TM TC TV UG UA AE GB US UM UY UZ VU VE VN VG VI WF EH YE ZM ZW XK "

// CountryRuleRequest is the log and range to count in, and the countries the
// rule is for. Its filters are not used: a rule has none of them.
type CountryRuleRequest struct {
	DashboardRequest
	Countries []string `json:"countries"`
	// Only: the rule lets in those alone, and is for all others. Without any
	// they are --countries, or the one most users or requests are from.
	Only bool `json:"only"`
	// KnownGood: the rule leaves the addresses on the allowlist alone. Not
	// said, it does if it would have matched any.
	KnownGood *bool `json:"known_good"`
	// Shared: who asks isn't the one whose allowlist it is, so nothing of what
	// is on it is said, and the rule leaves nobody alone.
	Shared bool `json:"-"`
}

// CountryRule is the rule, and what it would have matched.
type CountryRule struct {
	Table string `json:"table"`
	Kind  string `json:"kind"` // http or waf
	From  string `json:"from"`
	To    string `json:"to"`
	// Countries are those in the rule, in the order they were asked for.
	Countries []RuleCountry `json:"countries"`
	// Only: it matches all but these. Others are then the countries it would
	// have matched: those with users first, the busiest first, and the code
	// "" for what is in no country, such as a private address. OthersMore is
	// how many are left out, and Matched all of them together.
	Only       bool          `json:"only,omitempty"`
	Others     []RuleCountry `json:"others,omitempty"`
	OthersMore int           `json:"others_more,omitempty"`
	Matched    *RuleCountry  `json:"matched,omitempty"`
	// Guessed: nobody said which to let in, neither here nor by --countries.
	Guessed bool `json:"guessed,omitempty"`
	// Requests are all in the range.
	Requests int64 `json:"requests"`
	// UsersFrom is the application's log that names the users, "" for none.
	UsersFrom string `json:"users_from,omitempty"`
	// Users are the different ones of all the countries it matches together:
	// someone can have been in from two.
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
	// Spare is what the rule leaves alone, or could: nil with no address on
	// the allowlist.
	Spare *CountrySpare `json:"spare,omitempty"`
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
// for, or from all others, and says what it would have matched.
func (e *Engine) CountryRule(ctx context.Context, req CountryRuleRequest) (*CountryRule, error) {
	r := &CountryRule{Countries: []RuleCountry{}, WebACLs: []BotRuleACL{}, Notes: []string{}, Only: req.Only}
	asked := req.Countries
	if req.Only && len(asked) == 0 {
		if asked = e.opts.Countries; len(asked) == 0 {
			r.Guessed, asked = true, []string{noCountry}
		}
	}
	if !r.Guessed {
		var err error
		if asked, err = RuleCountries(asked); err != nil {
			return nil, err
		}
	}
	for _, c := range asked {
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
	allow, err := e.allowList()
	if err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so what the rule would do to its addresses can't be told; fix it first: %w", err)
	}
	var spare *spareList
	if !req.Shared {
		if spare, err = e.spareOf(allow); err != nil {
			return nil, err
		}
	}
	if spare == nil && req.KnownGood != nil && *req.KnownGood {
		return nil, errNothingKnown
	}
	r.Table, r.Kind, r.From, r.To = sc.tbl.name, "http", sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339)
	if sc.board != nil {
		r.Kind = sc.board.kind
	}
	file, name := countryRuleFile, countryRuleName
	if r.Only {
		file, name = onlyRuleFile, onlyRuleName
	}
	r.Name = name + sc.to.Add(-time.Second).UTC().Format(time.DateOnly)
	if err = e.countryReach(ctx, sc, r, spare, req.KnownGood); err == nil && r.Guessed {
		at := slices.IndexFunc(r.Others, func(c RuleCountry) bool { return isCountry(c.Code) })
		if at < 0 {
			return nil, errors.New("nothing in this range says which countries to let in: pick them")
		}
		r.Countries, r.Requests, r.OthersMore = []RuleCountry{{Code: r.Others[at].Code}}, 0, 0
		err = e.countryReach(ctx, sc, r, spare, req.KnownGood)
	}
	if err != nil {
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
	if spare != nil {
		r.Spare = &spare.CountrySpare
		if !spare.On {
			spare = nil
		} else if err := spare.fits(); err != nil {
			return nil, err
		}
	}
	by := blockedBy(sc.tbl)
	st := wafStatement{GeoMatchStatement: &wafGeoMatch{codes}}
	if r.Only {
		st = wafStatement{NotStatement: &wafNot{st}}
		r.Notes = append(r.Notes, "What calls you from elsewhere is kept out as well: a payment provider, an uptime check, or a certificate authority that looks at /.well-known/acme-challenge/ from several countries. So is every address that is in no country for the rule, such as a private one.")
		if spare != nil {
			r.Notes[0] = "What calls you from elsewhere and isn't on your allowlist is kept out as well: a new payment provider, or a certificate authority that looks at /.well-known/acme-challenge/ from several countries. So is every address that is in no country for the rule, such as a private one."
		}
	}
	if spare != nil {
		r.Notes = append(r.Notes, spare.notes(by != blockCloudflare)...)
	}
	if by == blockCloudflare {
		r.Cloudflare = `ip.src.country in {"` + strings.Join(codes, `" "`) + `"}`
		if r.Only {
			r.Cloudflare = "not " + r.Cloudflare
		}
		if spare != nil {
			r.Cloudflare = spare.cloudflare(r.Cloudflare)
			return r, nil
		}
		r.Cloudflare = "(" + r.Cloudflare + ")"
		return r, nil
	}
	if spare != nil {
		st = spare.statement(st)
		if err := spare.wafFiles(scopeOf(sc.tbl), file); err != nil {
			return nil, err
		}
	}
	if r.File, r.Terraform, err = ruleFiles(file, countRule(r.Name, st)); err != nil {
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
// range, as the map does: by GeoIP, or by what WAF says itself. For a rule on
// all others it finds those. What it would have matched of the addresses in
// spare isn't in that when it leaves those alone: as on says or, if that is
// nil, when there are any.
func (e *Engine) countryReach(ctx context.Context, sc *dashScope, r *CountryRule, spare *spareList, on *bool) error {
	m := &mapLook{e: e, sc: sc, prevFrom: sc.from, prevTo: sc.from} // with nothing before it
	s := m.source(MapLayer{Source: "traffic", Table: sc.tbl.name})
	if need := e.placesNeed(); need != nil && !s.own {
		return need
	}
	var marks []string
	var args []any
	at, others := map[string]*RuleCountry{}, map[string]*RuleCountry{}
	for i := range r.Countries {
		c := &r.Countries[i]
		at[c.Code], marks, args = c, append(marks, "?"), append(args, c.Code)
	}
	in, each, eachArgs := " IN ("+strings.Join(marks, ", ")+")", "", args
	if each = "CASE WHEN place" + in + " THEN place END"; r.Only {
		in, each, eachArgs = " NOT"+in, "place", nil
	}
	let := "n - n4 - n5"
	if r.Kind == "waf" {
		let = "n - n_bad"
	}
	spared := "false"
	if spare != nil {
		var err error
		if spared, err = e.spared("client_ip"); err != nil {
			return err
		}
	}
	rows, err := e.db.QueryContext(ctx, "WITH "+s.ctes+`,
placed AS MATERIALIZED (
  SELECT client_ip, n, let, place, NOT (`+e.fingerprinted()+`) AS known, `+spared+` AS spared
  FROM (
    SELECT ip AS client_ip, sum(n) AS n, sum(`+let+`) AS let, `+s.country+` AS place
    FROM c
    WHERE cur
    GROUP BY ALL
  )
)
SELECT coalesce(place, ''), spared, CAST(sum(n) AS BIGINT), CAST(sum(let) AS BIGINT), count(DISTINCT client_ip), count(DISTINCT client_ip) FILTER (WHERE known)
FROM (SELECT * REPLACE (`+each+` AS place) FROM placed)
GROUP BY 1, 2`, eachArgs...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type part struct {
		RuleCountry
		spared bool
	}
	var parts []part
	var known CountrySpare
	for rows.Next() {
		var p part
		if err := rows.Scan(&p.Code, &p.spared, &p.Requests, &p.Let, &p.Addresses, &p.Known); err != nil {
			return err
		}
		r.Requests += p.Requests
		if at[p.Code] == nil && !r.Only || r.Only && at[p.Code] != nil {
			p.spared = false // the rule doesn't match it
		}
		if p.spared {
			known.Requests, known.Addresses = known.Requests+p.Requests, known.Addresses+p.Addresses
		}
		parts = append(parts, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	leave := false
	if spare != nil {
		leave = on == nil && known.Addresses > 0 || on != nil && *on
		spare.On, spare.Requests, spare.Addresses = leave, known.Requests, known.Addresses
	}
	for _, p := range parts {
		if p.spared && leave {
			continue
		}
		c := at[p.Code]
		if c == nil && r.Only {
			if c = others[p.Code]; c == nil {
				c = &RuleCountry{Code: p.Code, Served: slices.Contains(e.opts.Countries, p.Code)}
				others[p.Code] = c
			}
		}
		if c != nil { // two parts have no address in common
			c.Requests, c.Let, c.Addresses, c.Known = c.Requests+p.Requests, c.Let+p.Let, c.Addresses+p.Addresses, c.Known+p.Known
		}
	}
	if !leave {
		spared = "false"
	}
	if err := e.countryUsers(ctx, m, r, at, others, in, spared, args); err != nil {
		return err
	}
	r.addOthers(others)
	if r.Kind != "waf" {
		return nil
	}
	r.WebACLs, err = e.ruleACLs(ctx, sc, "SELECT webaclid FROM "+sc.tbl.name+" WHERE "+inSpan("time", sc.from, sc.to)+" AND NOT "+spared+" AND coalesce(upper("+sc.board.country+"), '')"+in, args)
	return err
}

// addOthers lists the countries a rule on all but some would have matched.
func (r *CountryRule) addOthers(others map[string]*RuleCountry) {
	if !r.Only {
		return
	}
	r.Matched, r.Others = &RuleCountry{Users: r.Users}, []RuleCountry{}
	for _, c := range others {
		r.Others = append(r.Others, *c)
		r.Matched.Requests += c.Requests
		r.Matched.Let += c.Let
		r.Matched.Addresses += c.Addresses
		r.Matched.Known += c.Known
	}
	slices.SortFunc(r.Others, func(x, y RuleCountry) int {
		return cmp.Or(cmp.Compare(y.Users, x.Users), cmp.Compare(y.Requests, x.Requests), cmp.Compare(x.Code, y.Code))
	})
	if n := len(r.Others); n > onlyListed {
		r.Others, r.OthersMore = r.Others[:onlyListed], n-onlyListed
	}
}

// countryUsers counts the users an application's log names from each of the
// countries the rule matches, and from all of them: people a block would keep
// out. Those at an address that spared, SQL over client_ip, is true of aren't.
func (e *Engine) countryUsers(ctx context.Context, m *mapLook, r *CountryRule, at, others map[string]*RuleCountry, in, spared string, args []any) error {
	t := e.logTable()
	if t == nil || e.placesNeed() != nil {
		return nil
	}
	s := m.source(MapLayer{Source: "traffic", Table: t.name, Other: true})
	rows, err := e.db.QueryContext(ctx, "WITH "+s.ctes+`
SELECT coalesce(place, ''), count(DISTINCT who), GROUPING(place)
FROM (SELECT who, ip AS client_ip, coalesce(`+s.country+`, '') AS place FROM c WHERE cur AND who <> '')
WHERE NOT `+spared+` AND place`+in+`
GROUP BY GROUPING SETS ((place), ())`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.UsersFrom = t.name
	for rows.Next() {
		var code string
		var n int64
		var all int
		if err := rows.Scan(&code, &n, &all); err != nil {
			return err
		}
		switch c := cmp.Or(at[code], others[code]); {
		case all == 1:
			r.Users = n
		case c != nil:
			c.Users = n
		case r.Only: // nobody there sent a request to this log
			others[code] = &RuleCountry{Code: code, Users: n}
		}
	}
	return rows.Err()
}
