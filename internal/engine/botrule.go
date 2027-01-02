package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A rule for an AWS WAF web ACL that matches TLS fingerprints, from the
// ones the WAF board's panel lists. It only counts: whoever adds it sees on
// the board what it would have turned away, and then decides. For those in
// Cloudflare's logs it is the expression of a custom rule of its, as behind
// Cloudflare AWS WAF sees Cloudflare's connections and not the clients'.
// local-athena writes the text and changes nothing in AWS, nor in Cloudflare.

const (
	// MaxBotRule is the most fingerprints in a rule. One bot has one or a
	// few; a list of many is more likely to have people's browsers in it.
	MaxBotRule   = 10
	botRuleRows  = 25 // fingerprints to choose from
	botRuleFile  = "local-athena-bot-rule.json"
	botRuleNames = "local-athena-bots-" // and the day
)

// What a fingerprint looks like. Only what does reaches the rule, so that
// nothing else in a log can.
var (
	ja4Re = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	ja3Re = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// BotRuleRequest is the board's table, range and filters, and which of its
// fingerprints the rule is for: none given, those that look like a bot.
type BotRuleRequest struct {
	DashboardRequest
	Fingerprints *[]string `json:"fingerprints"`
}

// BotRule is the rule, and what it would have matched.
type BotRule struct {
	Table string `json:"table"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Fingerprints are the ones to choose from, those that look like a bot
	// first; More: that there were more of those than one rule takes.
	Fingerprints []BotPrint `json:"fingerprints"`
	More         bool       `json:"more"`
	// Requests are all in the range, filters aside, as the rule sees them.
	Requests int64 `json:"requests"`
	// WebACLs are where the ones in the rule came from.
	WebACLs []BotRuleACL `json:"web_acls"`
	// Name is the rule's, for the board's rule filter; File, the rule, nil
	// when no fingerprint is in it.
	Name string         `json:"name"`
	File *BlocklistFile `json:"file"`
	// Terraform is the same rule for a web ACL that Terraform has.
	Terraform *BlocklistFile `json:"terraform"`
	// For is what the rule is for, aws or cloudflare; Cloudflare, the
	// expression of a custom rule of its, which has no file.
	For        string `json:"for"`
	Cloudflare string `json:"cloudflare,omitempty"`
}

// BotPrint is a fingerprint and what a rule on it would have matched in the
// range, whatever the board's filters are: a rule has none of them.
type BotPrint struct {
	Fingerprint string `json:"fingerprint"`
	Kind        string `json:"kind"` // JA4 or JA3, "" for neither
	In          bool   `json:"in"`   // in the rule
	LooksLike   string `json:"looks_like"`
	Says        string `json:"says_it_is"`
	Requests    int64  `json:"requests"`
	Let         int64  `json:"let_through"` // not turned away already
	Addresses   int64  `json:"addresses"`
	// Known are the addresses on the allowlist, or a known crawler's.
	Known int64 `json:"known_good"`
}

// BotRuleACL is a web ACL and how many of the requests it had.
type BotRuleACL struct {
	Name     string `json:"name"`
	Region   string `json:"region"` // global for CloudFront
	Requests int64  `json:"requests"`
}

// kindOfPrint says which fingerprint fp is, "" if it doesn't look like one.
func kindOfPrint(fp string) string {
	switch {
	case ja4Re.MatchString(fp):
		return "JA4"
	case ja3Re.MatchString(fp):
		return "JA3"
	}
	return ""
}

// BotRule makes a rule that counts the requests with the fingerprints
// picked. Those are looked up among the board's: what is asked for is only
// compared, never written.
func (e *Engine) BotRule(ctx context.Context, req BotRuleRequest) (*BotRule, error) {
	if req.Fingerprints != nil && len(*req.Fingerprints) > MaxBotRule {
		return nil, fmt.Errorf("a rule takes %d fingerprints at most here", MaxBotRule)
	}
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	l := printLogOf(sc.tbl)
	if l == nil {
		return nil, errors.New("a rule for a bot is made from the TLS fingerprints in AWS WAF's logs, or Cloudflare's: pick one of those tables")
	}
	// Which addresses are known good can't be told with it unreadable, and
	// the rule would match those too.
	if _, err := e.allowList(); err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so what the rule would do to its addresses can't be told; fix it first: %w", err)
	}
	r := &BotRule{Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339), Fingerprints: []BotPrint{}, WebACLs: []BotRuleACL{},
		Name: botRuleNames + sc.to.Add(-time.Second).UTC().Format(time.DateOnly), For: blockAWS}
	if sc.board == nil {
		r.For = blockCloudflare
	}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}
	q := "SELECT * FROM (" + e.printsSQL(l, true) + "\n)" +
		fingerprintsOrder + fmt.Sprintf("\nLIMIT %d", botRuleRows)
	in := 0
	err = e.boardRows(ctx, sc.tbl, sc.filter, sc.from, sc.to, q, func(text func(string) string, num func(string) int64) {
		p := BotPrint{Fingerprint: text("fingerprint"), LooksLike: text("looks_like"), Says: text("says_it_is")}
		p.Kind = kindOfPrint(p.Fingerprint)
		picked := p.LooksLike != ""
		if req.Fingerprints != nil {
			picked = slices.Contains(*req.Fingerprints, p.Fingerprint)
		}
		if picked && p.Kind != "" {
			if p.In = in < MaxBotRule; p.In {
				in++
			}
			r.More = r.More || !p.In
		}
		r.Fingerprints = append(r.Fingerprints, p)
	})
	if err != nil {
		return nil, fail(err)
	}
	if err := e.botRuleReach(ctx, sc, l, r); err != nil {
		return nil, fail(err)
	}
	switch {
	case in == 0:
	case r.For == blockCloudflare:
		r.Cloudflare = cloudflareBots(r)
	default:
		if r.File, r.Terraform, err = botRuleFiles(r); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// botRuleReach counts what a rule on each fingerprint would have matched:
// in the whole range, with no filter, and with the addresses the panel
// leaves out as known good.
func (e *Engine) botRuleReach(ctx context.Context, sc *dashScope, l *printLog, r *BotRule) error {
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM "+sc.tbl.name+" WHERE "+inRange).Scan(&r.Requests); err != nil {
		return err
	}
	// each is SQL for the requests of the fingerprints that take picks: a
	// row for each of them, by the field a rule on it looks at.
	each := func(cols string, take func(BotPrint) bool) (string, []any) {
		var parts []string
		var args []any
		for _, k := range []struct{ kind, col string }{{"JA4", "ja4fingerprint"}, {"JA3", "ja3fingerprint"}} {
			var marks []string
			for _, p := range r.Fingerprints {
				if p.Kind == k.kind && take(p) {
					marks, args = append(marks, "?"), append(args, p.Fingerprint)
				}
			}
			if len(marks) > 0 {
				parts = append(parts, fmt.Sprintf("SELECT %s AS fp, %s FROM %s WHERE %s AND %s IN (%s)", k.col, cols, sc.tbl.name, inRange, k.col, strings.Join(marks, ", ")))
			}
		}
		return strings.Join(parts, "\n  UNION ALL\n  "), args
	}
	from, args := each("CAST(client_ip AS VARCHAR) AS client_ip, "+l.stopped+" AS stopped", func(BotPrint) bool { return true })
	if from == "" {
		return nil
	}
	rows, err := e.db.QueryContext(ctx, `SELECT fp, CAST(sum(n) AS BIGINT), CAST(sum(let) AS BIGINT), count(*), count(*) FILTER (WHERE NOT (`+e.fingerprinted()+`))
FROM (
  SELECT fp, client_ip, count(*) AS n, count(*) FILTER (WHERE NOT stopped) AS let
  FROM (`+from+`)
  GROUP BY 1, 2
)
GROUP BY fp`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var fp string
		var n, let, addresses, known int64
		if err := rows.Scan(&fp, &n, &let, &addresses, &known); err != nil {
			return err
		}
		for i := range r.Fingerprints {
			if p := &r.Fingerprints[i]; p.Fingerprint == fp {
				p.Requests, p.Let, p.Addresses, p.Known = n, let, addresses, known
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if r.For != blockAWS {
		return nil
	}
	if from, args = each("webaclid", func(p BotPrint) bool { return p.In }); from == "" {
		return nil
	}
	acls, err := e.ruleACLs(ctx, sc, from, args)
	r.WebACLs = append(r.WebACLs, acls...)
	return err
}

// ruleACLs are the web ACLs that the requests of from, SQL with their
// webaclid, came to, the most first.
func (e *Engine) ruleACLs(ctx context.Context, sc *dashScope, from string, args []any) ([]BotRuleACL, error) {
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`SELECT %s AS acl, coalesce(%s, '') AS region, count(*) AS n
FROM (%s)
GROUP BY 1, 2
HAVING acl IS NOT NULL
ORDER BY n DESC, acl, region
LIMIT 5`, sc.board.group, wafRegion, from), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BotRuleACL{}
	for rows.Next() {
		var a BotRuleACL
		if err := rows.Scan(&a.Name, &a.Region, &a.Requests); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// The rule as the console's JSON editor for rules reads it: one Rule of the
// WAFV2 API.
type (
	webACLRule struct {
		Name             string
		Priority         int
		Action           struct{ Count struct{} }
		VisibilityConfig struct {
			SampledRequestsEnabled   bool
			CloudWatchMetricsEnabled bool
			MetricName               string
		}
		Statement wafStatement
	}
	wafStatement struct {
		ByteMatchStatement  *wafByteMatch   `json:",omitempty"`
		RegexMatchStatement *wafRegex       `json:",omitempty"`
		RateBasedStatement  *wafRate        `json:",omitempty"`
		OrStatement         *wafOrStatement `json:",omitempty"`
		GeoMatchStatement   *wafGeoMatch    `json:",omitempty"`
		NotStatement        *wafNot         `json:",omitempty"`
		AndStatement        *wafAnd         `json:",omitempty"`
		// The addresses that are left alone (countryspare.go).
		IPSetReferenceStatement *wafIPSet `json:",omitempty"`
		AsnMatchStatement       *wafASN   `json:",omitempty"`
	}
	wafNot         struct{ Statement wafStatement }
	wafAnd         struct{ Statements []wafStatement }
	wafIPSet       struct{ ARN string }
	wafASN         struct{ AsnList []int64 }
	wafOrStatement struct{ Statements []wafStatement }
	wafGeoMatch    struct{ CountryCodes []string }
	wafByteMatch   struct {
		FieldToMatch         map[string]wafFallback
		SearchString         string
		PositionalConstraint string
		TextTransformations  []wafTransformation
	}
	// wafFallback is what goes with a field: nothing, but for fingerprints.
	wafFallback struct {
		FallbackBehavior string `json:",omitempty"`
	}
	wafTransformation struct {
		Priority int
		Type     string
	}
)

// cloudflareBots is r's rule for Cloudflare, as an expression in its rules
// language. What is in it looks like a fingerprint and nothing else, so it
// needs no escaping.
func cloudflareBots(r *BotRule) string {
	var all []string
	for _, f := range []struct{ kind, field string }{{"JA4", "cf.bot_management.ja4"}, {"JA3", "cf.bot_management.ja3_hash"}} {
		var in []string
		for _, p := range r.Fingerprints {
			if p.In && p.Kind == f.kind {
				in = append(in, `"`+p.Fingerprint+`"`)
			}
		}
		switch len(in) {
		case 0:
		case 1:
			all = append(all, f.field+" eq "+in[0])
		default:
			all = append(all, f.field+" in {"+strings.Join(in, " ")+"}")
		}
	}
	return "(" + strings.Join(all, ") or (") + ")"
}

// botRuleFiles writes r's rule: in Count mode always.
func botRuleFiles(r *BotRule) (rule, tf *BlocklistFile, err error) {
	var each []wafStatement
	for _, p := range r.Fingerprints {
		if !p.In {
			continue
		}
		// NO_MATCH: a request without a fingerprint isn't the bot's.
		each = append(each, wafStatement{ByteMatchStatement: &wafByteMatch{
			FieldToMatch: map[string]wafFallback{p.Kind + "Fingerprint": {"NO_MATCH"}}, SearchString: p.Fingerprint,
			PositionalConstraint: "EXACTLY", TextTransformations: []wafTransformation{{0, "NONE"}}}})
	}
	st := each[0]
	if len(each) > 1 { // an OrStatement takes two or more
		st = wafStatement{OrStatement: &wafOrStatement{each}}
	}
	return ruleFiles(botRuleFile, countRule(r.Name, st))
}
