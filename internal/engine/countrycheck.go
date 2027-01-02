package engine

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Whether a rule on countries works: as for a list of addresses
// (blockcheck.go), whether requests from a country still get in and what lets
// them, and whom of an application's users it turned away. One address says
// little here, as a rule on a country sees thousands: each country counts as
// one, in each web ACL or load balancer.
//
// A rule can also let in only the countries it names. Then it is all others
// that are looked at, those the logs have.
//
// The rule goes by data of its own on where an address is, AWS's or
// Cloudflare's, and not by the GeoIP database here. Their logs say what they
// made of each address, which is used for the other logs too; only where they
// don't is it GeoIP's word, and then a few that get in next to many that are
// stopped are taken for addresses the two don't agree on.

const (
	countryCheckFile = "local-athena-country-check.csv"
	// countryStray: for each that got in, so many were stopped, when it is
	// only GeoIP that says where they are.
	countryStray = 50
	// The users it looks for were in up to so long before, and so many are
	// named.
	turnedBack  = 30 * 24 * time.Hour
	turnedMost  = 100
	turnedAddrs = 2000
)

var (
	// ErrCountryList is for a rule on countries where addresses are asked for.
	ErrCountryList = errors.New("that is a rule for countries, which has no addresses on it: Check a block… (block --check) says whether it works")
	errLetsThose   = errors.New("that rule lets the countries in it in (Allow): give one that blocks them, or one that blocks all others (NOT)")
	errBothWays    = errors.New("that blocks some countries in one rule, and all but some in another: give one of the two")
)

// A countryList is the countries of a rule as it was given.
type countryList struct {
	codes []string
	kind  string // waf, blockCloudflare, or "" for just codes
	also  bool   // the rule has other conditions besides
	both  error  // it goes both ways
	shut  bool   // the web ACL blocks what no rule lets in
	only  bool   // it blocks all but these
	// spares: it leaves the addresses on the allowlist alone (countryspare.go).
	spares bool
}

// where is a condition on code, a country, for what the rule blocks, with the
// codes as args.
func (l *countryList) where() (sql string, args []any) {
	for _, c := range l.codes {
		args = append(args, c)
	}
	sql = "code IN (?" + strings.Repeat(", ?", len(args)-1) + ")"
	if l.only {
		sql = "NOT " + sql // and not what is in no country
	}
	return sql, args
}

// blocks says whether the rule blocks a country.
func (l *countryList) blocks(code string) bool {
	return code != "" && slices.Contains(l.codes, code) != l.only
}

var (
	countryWord  = regexp.MustCompile(`^[A-Za-z]{2}$`)
	tfCountries  = regexp.MustCompile(`(?s)\bcountry_codes\s*=\s*\[([^\]]*)\]`)
	tfNot        = regexp.MustCompile(`\bnot_statement\s*\{`)
	tfBrace      = regexp.MustCompile(`"(?:\\.|[^"\\])*"|[{}]`)
	tfAlso       = regexp.MustCompile(`\band_statement\s*\{`)
	tfAllow      = regexp.MustCompile(`\baction\s*\{\s*allow\s*\{`)
	tfQuoted     = regexp.MustCompile(`"([A-Za-z]{2})"`)
	cloudCountry = regexp.MustCompile(`(?i)(\bnot\s*\(*\s*)?\bip\.(?:src\.|geoip\.)country\s*(in\s*\{([^}]*)\}|(?:eq|==)\s*"[A-Z]{2}"|(?:ne|!=)\s*"[A-Z]{2}")`)
	cloudAlso    = regexp.MustCompile(`(?i)\band\b|&&`)
	cloudField   = regexp.MustCompile(`(?i)\b[a-z_]+\.[a-z]`)
	onlyWord     = regexp.MustCompile(`(?i)^(?:only|not)$`)
)

// add takes c's code over if it is one.
func (l *countryList) add(codes ...string) {
	for _, c := range codes {
		if c = strings.ToUpper(c); isCountry(c) && !slices.Contains(l.codes, c) {
			l.codes = append(l.codes, c)
		}
	}
}

func isCountry(c string) bool { return len(c) == 2 && strings.Contains(wafCountries, " "+c+" ") }

// parseCountryRule reads a rule on countries: as AWS or the page here writes it,
// a whole web ACL with one in it, Terraform's, the expression of one of
// Cloudflare's, or just codes, with "only" before those of one that lets in no
// others. nil when s is none of these.
func parseCountryRule(s string) (*countryList, error) {
	l := &countryList{}
	if j := strings.TrimSpace(s); strings.HasPrefix(j, "{") || strings.HasPrefix(j, "[") {
		var v any
		if json.Unmarshal([]byte(j), &v) != nil {
			return nil, nil
		}
		err := l.walk(v, false, false)
		if len(l.codes) > 0 {
			l.kind = "waf"
			return l, l.both
		}
		return nil, err
	}
	if m := cloudCountry.FindAllStringSubmatch(s, -1); m != nil {
		if rest := cloudSpare.ReplaceAllString(s, " "); rest != s {
			s, l.spares = rest, true
		}
		l.kind, l.also = blockCloudflare, cloudAlso.MatchString(s) && cloudField.MatchString(cloudCountry.ReplaceAllString(s, ""))
		for _, m := range m {
			l.take(m[1] != "" || strings.HasPrefix(strings.ToLower(m[2]), "ne") || strings.HasPrefix(m[2], "!="), tfQuoted.FindAllStringSubmatch(m[2], -1))
		}
		return l.orNil()
	}
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if at := tfComment(line); at >= 0 {
			line = line[:at]
		}
		lines = append(lines, line)
	}
	s = strings.Join(lines, "\n")
	if m := tfCountries.FindAllStringSubmatchIndex(s, -1); m != nil {
		if tfAllow.MatchString(s) && len(m) == 1 {
			return nil, errLetsThose
		}
		l.kind = "waf"
		if s, l.spares, l.also = tfSpares(s); l.spares {
			m = tfCountries.FindAllStringSubmatchIndex(s, -1)
		} else {
			l.also = tfAlso.MatchString(s)
		}
		not := tfNots(s)
		for _, m := range m {
			l.take(slices.ContainsFunc(not, func(n [2]int) bool { return n[0] < m[0] && m[0] < n[1] }), tfQuoted.FindAllStringSubmatch(s[m[2]:m[3]], -1))
		}
		return l.orNil()
	}
	if at := exceptWord.FindStringIndex(s); at != nil {
		s, l.spares = s[:at[0]], true
	}
	words := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;:\"'", r) })
	if len(words) > 1 && onlyWord.MatchString(words[0]) {
		words, l.only = words[1:], true
	}
	if len(words) == 0 || slices.ContainsFunc(words, func(w string) bool { return !countryWord.MatchString(w) }) {
		return nil, nil // it is something else
	}
	codes, err := RuleCountries(words)
	if err != nil {
		return nil, err
	}
	l.add(codes...)
	return l, nil
}

// IsCountryRule says that s is a rule on countries, or is meant to be one, and
// not a list of addresses.
func IsCountryRule(s string) bool {
	l, err := parseCountryRule(s)
	return l != nil || err != nil
}

func (l *countryList) orNil() (*countryList, error) {
	if len(l.codes) == 0 {
		return nil, nil
	}
	return l, l.both
}

// take adds the countries of a part of the rule: not is that they are those it
// doesn't match.
func (l *countryList) take(not bool, codes [][]string) {
	if len(l.codes) > 0 && l.only != not {
		l.both = errBothWays
		return
	}
	l.only = not
	for _, c := range codes {
		l.add(c[1])
	}
}

// tfNots are where each not_statement block of a Terraform file starts and
// ends.
func tfNots(s string) (out [][2]int) {
	for _, m := range tfNot.FindAllStringIndex(s, -1) {
		depth, end := 1, len(s)
		for _, b := range tfBrace.FindAllStringIndex(s[m[1]:], -1) {
			switch s[m[1]+b[0]] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				end = m[1] + b[1]
				break
			}
		}
		out = append(out, [2]int{m[0], end})
	}
	return out
}

// walk takes the countries out of a rule, or a web ACL, as AWS has it in JSON.
// also: the statement is one of several that all have to match, and not: it is
// one that mustn't. The error is for one that doesn't block those it names,
// and counts if there is no other.
func (l *countryList) walk(v any, also, not bool) (err error) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			err = cmp.Or(l.walk(x, also, not), err)
		}
	case map[string]any:
		if a, ok := v["DefaultAction"].(map[string]any); ok {
			l.shut = a["Block"] != nil
		}
		if a, ok := v["Action"].(map[string]any); ok && a["Allow"] != nil {
			switch {
			case !(&countryList{}).has(v["Statement"]):
				return nil
			case !l.shut:
				return errLetsThose
			}
			not = !not // what it doesn't let in, nothing else does
		}
		if g, ok := v["GeoMatchStatement"].(map[string]any); ok {
			codes, _ := g["CountryCodes"].([]any)
			var all [][]string
			for _, c := range codes {
				if c, ok := c.(string); ok {
					all = append(all, []string{"", c})
				}
			}
			l.take(not, all)
			l.also = l.also || also
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if k == "AndStatement" {
				if rest := withoutSpares(v[k]); rest != nil && (&countryList{}).has(rest) {
					l.spares = true
					err = cmp.Or(l.walk(rest, also || len(rest) > 1, not), err)
					continue
				}
			}
			err = cmp.Or(l.walk(v[k], also || k == "AndStatement", not != (k == "NotStatement")), err)
		}
	}
	return err
}

// has says whether there are countries anywhere in v.
func (l *countryList) has(v any) bool {
	_ = l.walk(v, false, false)
	return len(l.codes) > 0
}

// TurnedAway is a user an application's log names as in from a country of the
// rule, and who was stopped there since, or hasn't been in again.
type TurnedAway struct {
	User string `json:"user"`
	// Countries are those of the rule they were in from, and Addresses some
	// of the addresses there.
	Countries []string `json:"countries"`
	Addresses []string `json:"addresses"`
	// Stopped is how many requests from those addresses were, and
	// LastStopped when the last was.
	Stopped     int64      `json:"stopped"`
	LastStopped *time.Time `json:"last_stopped,omitempty"`
	// LastIn is when they were last in from there. Since is when they were
	// last in from elsewhere after that, if they were, and From the country
	// that was from.
	LastIn time.Time  `json:"last_in"`
	Since  *time.Time `json:"since,omitempty"`
	From   string     `json:"from,omitempty"`
}

// countryFixes are what to look at where a list of addresses has other advice.
var countryFixes = map[string]string{
	fixNoRule: "No rule stopped or counted these, so look at the web ACL they came to: is the rule in it, does it look at the source address rather than one in a header, and was the change saved more than a few minutes ago?",
	fixAll:    "AWS WAF can't be put in front of a Classic or Network Load Balancer, or of a bucket itself, and nothing else there goes by country: CloudFront, or an Application Load Balancer, in front of it can.",
	fixEdge:   "For CloudFront, the web ACL is one of the scope CLOUDFRONT, in us-east-1: one for load balancers doesn't count there.",
}

func init() {
	for _, kind := range BlockFors {
		if fix := proxyFix[kind]; fix != "" {
			countryFixes[fix] = blockNames[kind] + " goes by country only with a GeoIP database of its own: does it have a rule with these countries, before any that lets them in, and does it see the client's own address rather than a load balancer's?"
		}
	}
	countryFixes[proxyFix[blockCloudflare]] = "Cloudflare: is there a custom rule in this site with these countries in it, turned on and with the action Block or a challenge, and no rule before it that skips it?"
}

// countryPlaces are CTEs that end in place: the country of each address of r,
// a query of addresses as client_ip, by what a log of AWS WAF's or
// Cloudflare's says of it in the range during, or else by GeoIP, which guess
// says. {codes} is what to keep of them, a condition on code.
func (e *Engine) countryPlaces(r, during, codes string) string {
	geo := "geo_country(client_ip)"
	if e.placesNeed() != nil {
		geo = "CAST(NULL AS VARCHAR)"
	}
	own := []string{"SELECT CAST(NULL AS VARCHAR) AS client_ip, CAST(NULL AS TIMESTAMP) AS time, CAST(NULL AS VARCHAR) AS country"}
	for _, t := range e.tablesNow() {
		if client, country := ownCountry(t); country != "" {
			own = append(own, "SELECT CAST("+client+" AS VARCHAR), time, "+country+" FROM "+t.name+" WHERE "+during)
		}
	}
	return `own AS (
  SELECT client_ip, arg_max(country, time) AS country
  FROM (` + strings.Join(own, "\n  UNION ALL ") + `)
  WHERE country IS NOT NULL
  GROUP BY client_ip
), place AS MATERIALIZED (
  SELECT client_ip, guess, code, NOT (` + e.fingerprinted() + `) AS known
  FROM (SELECT client_ip, country IS NULL AS guess, coalesce(country, ` + geo + `) AS code
        FROM (SELECT DISTINCT client_ip FROM ` + r + ` WHERE client_ip IS NOT NULL) LEFT JOIN own USING (client_ip))
  WHERE ` + codes + `
)`
}

// ownCountry is a log's client and, if it says so itself, which country that
// one is in. ZZ and XX are how an address of no country is written.
func ownCountry(t *tableSet) (client, country string) {
	const as = "nullif(nullif(nullif(upper(country), '-'), 'ZZ'), 'XX')"
	switch {
	case strings.EqualFold(t.format.Name, "waf"):
		return "client_ip", as
	case blockedBy(t) == blockCloudflare:
		return t.format.Dash.Client, as
	}
	return "", ""
}

// countryCheck is BlockCheck for a rule on countries.
func (e *Engine) countryCheck(ctx context.Context, req BlockCheckRequest, list *countryList) (*BlockCheck, error) {
	b := &BlockCheck{Kind: list.kind, Countries: true, Addresses: []CheckedAddress{}, Logs: []UnblockLog{},
		Files: []BlocklistFile{}, Fixes: []string{}, Notes: []string{}, Users: []TurnedAway{}}
	eyes, _, err := e.blockEyes(ctx, cmp.Or(list.kind, blockAny))
	if err != nil {
		return nil, err
	}
	need := e.placesNeed()
	if need != nil && !slices.ContainsFunc(e.tablesNow(), func(t *tableSet) bool { _, own := ownCountry(t); return own != "" }) {
		return nil, e.noAddresses(need)
	}
	from, to, err := blockSpan(req, eyes)
	if err != nil {
		return nil, err
	}
	b.From, b.To = from.Format(time.RFC3339), to.Format(time.RFC3339)
	if _, err := e.allowList(); err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so whether the rule turned somebody on it away can't be told; fix it first: %w", err)
	}

	at := map[string]int{}
	entry := func(code string) *CheckedAddress {
		i, ok := at[code]
		if !ok {
			i, at[code] = len(b.Addresses), len(b.Addresses)
			b.Addresses = append(b.Addresses, CheckedAddress{Address: code, State: BlockNotSeen, Seen: []CheckedPlace{}})
		}
		return &b.Addresses[i]
	}
	if list.only {
		b.Only = list.codes
	} else {
		for _, c := range list.codes {
			entry(c)
		}
	}
	fixes := map[string]string{}
	guessed, stray := false, false
	for _, x := range eyes {
		b.Logs = append(b.Logs, x.log)
		look := countryLook{x: x, list: list, fixes: fixes, at: map[countryAt]*countrySeen{}}
		if err := look.read(ctx, e, betweenSQL(from, to)); err != nil {
			return nil, err
		}
		for k, s := range look.at {
			p, off := s.place(k)
			guessed, stray = guessed || s.guess > 0, stray || off
			a := entry(k.code)
			a.Seen = append(a.Seen, p)
		}
	}
	slices.SortFunc(b.Addresses, func(x, y CheckedAddress) int {
		if list.only {
			return cmp.Compare(x.Address, y.Address)
		}
		return 0
	})
	b.settle()
	b.advise(eyes, fixes, false)
	if list.also {
		b.Notes = append(b.Notes, "The rule has other conditions besides the countries: what gets in from them can be what it isn't for.")
	}
	switch {
	case need != nil:
		b.Notes = append(b.Notes, "Without a GeoIP database (local-athena geoip download) only the addresses that the WAF's own log names a country for were looked at.")
	case guessed:
		note := "Where no log of AWS WAF's or Cloudflare's says which country an address is in, it is by the GeoIP database here. Theirs can have a few elsewhere."
		if stray {
			next := "that were stopped"
			if list.only {
				next += ", or that the rule lets in,"
			}
			note += " The few that got in next to many " + next + " are taken for those."
		}
		b.Notes = append(b.Notes, note)
	}
	if list.spares {
		b.Spares = true
		note := "The rule leaves your known-good addresses alone, so what is from those on your allowlist isn't in this."
		if l, _ := e.allowList(); l == nil || !l.HasClientEntries() {
			note = "The rule leaves some addresses alone as known good. None is on the allowlist here, so what they send is in this as anybody else's."
		}
		b.Notes = append(b.Notes, note)
	}
	if list.only {
		b.Notes = append(b.Notes, "Addresses that are in no known country, such as private ones, were left out. AWS WAF and Cloudflare count those as elsewhere, so the rule stops them too.")
	}
	if err := e.turnedAway(ctx, b, eyes, from, to, list); err != nil {
		return nil, err
	}
	return b, b.evidence()
}

// countryAt is a country, in a part of a log.
type countryAt struct{ code, part string }

// countrySeen is what came from it there.
type countrySeen struct {
	table           string
	in, out         int64
	after           int64 // stopped since the last that got in
	near            int64 // let in from where the rule, one on all others, lets in
	guess           int64 // of those that got in, the ones that only GeoIP places there
	lastIn, lastOut time.Time
	clients, open   int
	known           int // known good ones that were stopped
	why             map[string]int64
	examples        []string
}

type countryLook struct {
	x     checkedEye
	list  *countryList
	fixes map[string]string // by why
	at    map[countryAt]*countrySeen
}

// read looks at one log, in the range during.
func (l *countryLook) read(ctx context.Context, e *Engine, during string) error {
	in, args, err := e.ruleWhere(l.list)
	if err != nil {
		return err
	}
	if l.list.only { // those it lets in too
		if in, args = "code IS NOT NULL", nil; l.list.spares {
			known, err := e.spared("client_ip")
			if err != nil {
				return err
			}
			in += " AND NOT " + known
		}
	}
	near := map[string]int64{} // by part
	rows, err := e.db.QueryContext(ctx, `WITH r AS (
  SELECT who AS client_ip, time, part, got_in, how FROM (
  `+strings.ReplaceAll(l.x.rows, "{range}", during)+`
  ) WHERE got_in IS NOT NULL
), `+e.countryPlaces("r", during, in)+`, x AS MATERIALIZED (
  SELECT * FROM r JOIN place USING (client_ip)
), l AS (
  SELECT code, part, max(time) FILTER (WHERE got_in) AS last_in
  FROM x
  GROUP BY ALL
), g AS (
  SELECT code, part, got_in, how, client_ip, guess, known, count(*) AS n, max(time) AS last, count(*) FILTER (WHERE NOT got_in AND time > last_in) AS after
  FROM x JOIN l USING (code, part)
  GROUP BY ALL
), k AS (
  SELECT *, row_number() OVER (PARTITION BY code, part, got_in ORDER BY n DESC, client_ip, how) AS rank
  FROM g
)
SELECT code, part, coalesce(got_in, false), how, GROUPING(got_in) + GROUPING(how), CAST(sum(n) AS BIGINT), max(last), CAST(sum(after) AS BIGINT), CAST(coalesce(sum(n) FILTER (WHERE guess), 0) AS BIGINT),
       count(DISTINCT client_ip), count(DISTINCT client_ip) FILTER (WHERE known), coalesce(string_agg(client_ip, ' ' ORDER BY rank) FILTER (WHERE rank <= 9), '')
FROM k
GROUP BY GROUPING SETS ((code, part, got_in, how), (code, part, got_in), (code, part))`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k countryAt
		var in bool
		var how sql.NullString
		var level, clients, known int
		var n, after, guess int64
		var last time.Time
		var some string
		if err := rows.Scan(&k.code, &k.part, &in, &how, &level, &n, &last, &after, &guess, &clients, &known, &some); err != nil {
			return err
		}
		if !l.list.blocks(k.code) {
			if level == 1 && in {
				near[k.part] += n
			}
			continue
		}
		s := l.at[k]
		if s == nil {
			s = &countrySeen{table: l.x.log.Table, why: map[string]int64{}}
			l.at[k] = s
		}
		switch {
		case level == 2:
			s.clients = clients
		case level == 1 && in:
			s.in, s.lastIn, s.guess, s.open = n, last.UTC(), guess, clients
			for _, a := range strings.Fields(some) { // one is there again for each way it got in
				if !slices.Contains(s.examples, a) {
					s.examples = append(s.examples, a)
				}
			}
		case level == 1:
			s.out, s.lastOut, s.after, s.known = n, last.UTC(), after, known
		case in:
			why, fix := l.x.why(how.String)
			s.why[why] += n
			l.fixes[why] = cmp.Or(countryFixes[fix], fix)
		}
	}
	for k, s := range l.at {
		s.near = near[k.part]
	}
	return rows.Err()
}

// stray says whether the few that got in can be addresses that are elsewhere
// for the rule: where they are is only known by GeoIP, and next to them are
// very many that are told apart as they should be.
func (s *countrySeen) stray() bool {
	return s.in > 0 && s.guess == s.in && s.in*countryStray <= max(s.out, s.near)
}

// place says what became of it. off: what got in is taken for addresses that
// are elsewhere for the rule.
func (s *countrySeen) place(k countryAt) (p CheckedPlace, off bool) {
	p = CheckedPlace{Table: s.table, Where: k.part, State: BlockWorks, Clients: s.clients, Through: s.in, Stopped: s.out, Known: s.known, Why: []string{}}
	if s.in > 0 {
		p.LastThrough = &s.lastIn
	}
	if s.out > 0 {
		p.LastStopped = &s.lastOut
	}
	if s.in == 0 || s.after >= blockSure {
		return p, false
	}
	if s.stray() {
		return p, true
	}
	p.State, p.Open, p.Examples = BlockOpen, s.open, s.examples[:min(len(s.examples), 3)]
	for w := range s.why {
		p.Why = append(p.Why, w)
	}
	slices.SortFunc(p.Why, func(x, y string) int { return cmp.Or(cmp.Compare(s.why[y], s.why[x]), cmp.Compare(x, y)) })
	return p, false
}

// turnedAway finds the users an application's log names that the rule may
// have turned away. They were in from one of its countries, in the range or
// the month before. At an address they had there somebody was stopped after
// that; or they were last in before the range, and nowhere since.
func (e *Engine) turnedAway(ctx context.Context, b *BlockCheck, eyes []checkedEye, from, to time.Time, list *countryList) error {
	t := e.logTable()
	if t == nil {
		return nil
	}
	in, args, err := e.ruleWhere(list)
	if err != nil {
		return err
	}
	place := "coalesce(code, '')"
	if list.spares { // as good as elsewhere
		known, err := e.spared("client_ip")
		if err != nil {
			return err
		}
		place = "CASE WHEN " + known + " THEN '' ELSE " + place + " END"
	}
	during := betweenSQL(from.Add(-turnedBack), to)
	rows, err := e.db.QueryContext(ctx, `WITH s AS MATERIALIZED (
  SELECT split_part(s, chr(31), 2) AS client_ip, split_part(s, chr(31), 3) AS name, max(last) AS last
  FROM (
    SELECT log_seen(message) AS s, max(time) AS last
    FROM `+t.name+`
    WHERE `+during+`
    GROUP BY 1
  )
  WHERE NOT starts_with(s, 'failed') AND split_part(s, chr(31), 2) <> '' AND split_part(s, chr(31), 3) <> ''
  GROUP BY 1, 2
), `+e.countryPlaces("s", during, "true")+`, u AS (
  SELECT DISTINCT lower(name) AS who FROM s JOIN place USING (client_ip) WHERE `+in+`
)
SELECT lower(name) AS who, min(name), client_ip, `+place+`, max(last)
FROM s JOIN place USING (client_ip)
WHERE lower(name) IN (SELECT who FROM u)
GROUP BY ALL
ORDER BY who, client_ip
LIMIT 20000`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type user struct {
		TurnedAway
		addrs []string
		apart *time.Time // last in from a country that isn't in the rule
		where string
	}
	b.UsersFrom = t.name
	var users []*user
	var addrs []string
	last, hidden := "", false
	for rows.Next() {
		var who, name, addr, code string
		var at time.Time
		if err := rows.Scan(&who, &name, &addr, &code, &at); err != nil {
			return err
		}
		at = at.UTC()
		if strings.Contains(name, hidepaths.Hidden) {
			hidden = true
			continue
		}
		if who != last || len(users) == 0 {
			users, last = append(users, &user{TurnedAway: TurnedAway{User: name}}), who
		}
		u := users[len(users)-1]
		if !list.blocks(code) {
			if u.apart == nil || at.After(*u.apart) {
				u.apart, u.where = &at, code
			}
			continue
		}
		u.LastIn = later(u.LastIn, at)
		u.addrs = append(u.addrs, addr)
		if !slices.Contains(u.Countries, code) {
			u.Countries = append(u.Countries, code)
		}
		if len(addrs) < turnedAddrs {
			addrs = append(addrs, addr)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if hidden {
		b.Notes = append(b.Notes, "The names of the application's users are hidden in these logs, so whom the rule turned away can't be told.")
	}
	stopped, err := e.stoppedAt(ctx, eyes, betweenSQL(from, to), addrs)
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.apart != nil && u.apart.After(u.LastIn) {
			u.Since, u.From = u.apart, u.where
		}
		for _, a := range u.addrs {
			if s := stopped[a]; s != nil {
				u.Stopped += s.out
				if at := s.lastOut; u.LastStopped == nil || at.After(*u.LastStopped) {
					u.LastStopped = &at
				}
			}
		}
		// Those that were stopped come first.
		slices.SortStableFunc(u.addrs, func(x, y string) int { return cmp.Compare(b2i(stopped[x] == nil), b2i(stopped[y] == nil)) })
		u.Addresses = u.addrs[:min(len(u.addrs), 3)]
		if u.LastStopped != nil && u.LastStopped.After(u.LastIn) || u.LastStopped == nil && u.Since == nil && u.LastIn.Before(from) {
			b.Users = append(b.Users, u.TurnedAway)
		}
	}
	slices.SortStableFunc(b.Users, func(x, y TurnedAway) int {
		return cmp.Or(cmp.Compare(b2i(x.Stopped == 0), b2i(y.Stopped == 0)), cmp.Compare(y.Stopped, x.Stopped), y.LastIn.Compare(x.LastIn))
	})
	if n := len(b.Users); n > turnedMost {
		b.Users, b.UsersMore = b.Users[:turnedMost], n-turnedMost
	}
	return nil
}

// stoppedAt is how often each of addrs was stopped in the range during. Two
// logs can have the same requests: the one that has most of them counts.
func (e *Engine) stoppedAt(ctx context.Context, eyes []checkedEye, during string, addrs []string) (map[string]*checkedClient, error) {
	out := map[string]*checkedClient{}
	if len(addrs) == 0 {
		return out, nil
	}
	for _, x := range eyes {
		here := map[string]*checkedClient{}
		err := e.eachWho(ctx, x.sql(during, addrs), func(rows *sql.Rows) error {
			var who, part string
			var how sql.NullString
			var in bool
			var n, after int64
			var last time.Time
			if err := rows.Scan(&who, &part, &in, &how, &n, &last, &after); err != nil || in {
				return err
			}
			if here[who] == nil {
				here[who] = &checkedClient{}
			}
			c := here[who]
			c.out, c.lastOut = c.out+n, later(c.lastOut, last.UTC())
			return nil
		})
		if err != nil {
			return nil, err
		}
		for who, c := range here {
			if was := out[who]; was == nil || c.out > was.out {
				out[who] = c
			}
		}
	}
	return out, nil
}
