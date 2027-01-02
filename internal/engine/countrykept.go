package engine

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/plainfile"
)

// A rule on countries can be kept as a block list is (blockkept.go), in the
// same file, for two alert rules that take a window as the others do:
//
//	blockedcountries  a country the rule blocks got in again: somebody set
//	                  the rule back to Count, or there is a load balancer
//	                  that has no web ACL
//	turnedaway        the rule turned away somebody your application knows: a
//	                  user who was in from there in the month before
//
// The rule is given on the page, or with --country-rule. Both tell what a
// check of it does (countrycheck.go), and the daily digest has a line on
// each. Users are named by the label that redacted copies have for them.

const (
	// onlyCountries is what a kept list is of when all it has is a rule on
	// countries. A local-athena that doesn't know of those takes it for a list
	// it can't read, and not for an empty one.
	onlyCountries = "countries"
	// countryFew is how many requests let in are so few that the day before
	// is asked whether they are strays.
	countryFew = 20
	countryDay = 24 * time.Hour
	// seenAgain is how much of the log is read again for the users it names:
	// lines come late.
	seenAgain = time.Hour
)

// ErrRuleFromFlag is for a rule that can only be changed where it is from.
var ErrRuleFromFlag = errors.New("the country rule is the one --country-rule gives: change that")

// keptRule is a rule on countries as it is kept. It isn't changed once made.
type keptRule struct {
	// Of is what it is of, if it said: waf or cloudflare.
	Of string `json:"of,omitempty"`
	// Only: it blocks all but these.
	Only bool `json:"only,omitempty"`
	// Also: it has other conditions besides.
	Also bool `json:"also,omitempty"`
	// Spares: it leaves the addresses on the allowlist alone.
	Spares    bool          `json:"spares,omitempty"`
	Kept      string        `json:"kept"`
	Countries []keptCountry `json:"countries"`
	kept      time.Time
}

type keptCountry struct {
	Code string `json:"code"`
	// Since is from when on the rule should have worked for it: for one on
	// all others, the same for each.
	Since string `json:"since"`
	since time.Time
}

// RuleKept sums up the rule on countries that is kept.
type RuleKept struct {
	Kind      string   `json:"kind,omitempty"`
	Countries []string `json:"countries"`
	Only      bool     `json:"only,omitempty"`
	Spares    bool     `json:"spares,omitempty"`
	// Kept is when it was, and Since from when on it should have worked for
	// the first of them.
	Kept  string `json:"kept"`
	Since string `json:"since"`
	// File: it is --country-rule's, and changes with that.
	File bool `json:"file,omitempty"`
	// Watched: an alert rule of this run tells of it.
	Watched bool `json:"watched"`
}

func init() {
	needs := func(e *Engine) error {
		if err := e.opts.blockedNeed(e.hide.Load()); err != nil {
			return err
		}
		if err := e.ruleNeed(); err != nil {
			return err
		}
		return e.ruleProblem()
	}
	caughtRules["blockedcountries"] = &caughtRule{window: time.Hour, since: true, across: true,
		one: "blocked country that still gets in", many: "blocked countries that still get in", who: "blocked country", whos: "blocked countries",
		found: "that got through", none: "nobody got in from a country that the rule blocks",
		needs: needs, idle: (*Engine).ruleIdle,
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.countriesIn(ctx, []*tableSet{t}, from, to)
		},
		windows: func(b *btRun, ctx context.Context, _ DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.ruleWindows(ctx, "got_in", start, w)
		}}
	caughtRules["turnedaway"] = &caughtRule{window: time.Hour, since: true, across: true,
		one: "user your country rule may have turned away", many: "users your country rule may have turned away", who: "user",
		found: "that the country rule may have turned away", none: "nobody who was in from a country that the rule blocks was turned away",
		needs: needs, idle: func(e *Engine, to time.Time) string {
			if e.logTable() == nil {
				return "no application's log is loaded, which would say who was in from where: add its CloudWatch log group"
			}
			return e.ruleIdle(to)
		},
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.awayIn(ctx, []*tableSet{t}, from, to)
		},
		windows: func(b *btRun, ctx context.Context, _ DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.ruleWindows(ctx, "NOT got_in", start, w)
		}}
}

// ruleNeed is what it takes to tell which country an address is in: GeoIP, or
// a log that says it.
func (e *Engine) ruleNeed() error {
	err := e.placesNeed()
	if err != nil && slices.ContainsFunc(e.tablesNow(), func(t *tableSet) bool { _, own := ownCountry(t); return own != "" }) {
		return nil
	}
	return err
}

// onRule is whether a rule is one of the two.
func (r AlertRule) onRule() bool { return r.Metric == "blockedcountries" || r.Metric == "turnedaway" }

// list is the rule as a check has it.
func (r *keptRule) list() *countryList {
	l := &countryList{kind: r.Of, also: r.Also, only: r.Only, spares: r.Spares}
	for _, c := range r.Countries {
		l.codes = append(l.codes, c.Code)
	}
	return l
}

// first is from when on it should have worked for the first of its countries.
func (r *keptRule) first() time.Time {
	first := r.Countries[0].since
	for _, c := range r.Countries {
		if c.since.Before(first) {
			first = c.since
		}
	}
	return first
}

func (r *keptRule) same(o *keptRule) bool {
	if r == nil || o == nil {
		return r == o
	}
	return r.Of == o.Of && r.Only == o.Only && r.Also == o.Also && r.Spares == o.Spares &&
		slices.EqualFunc(r.Countries, o.Countries, func(a, b keptCountry) bool { return a.Code == b.Code && a.since.Equal(b.since) })
}

// read checks a rule as it was kept.
func (r *keptRule) read() (err error) {
	bad := errors.New("it isn't as local-athena writes it")
	if r.kept, err = time.Parse(time.RFC3339, r.Kept); err != nil || r.Of != "" && r.Of != "waf" && r.Of != blockCloudflare || len(r.Countries) == 0 || len(r.Countries) > strings.Count(wafCountries, " ") {
		return bad
	}
	for i := range r.Countries {
		c := &r.Countries[i]
		if c.since, err = time.Parse(time.RFC3339, c.Since); err != nil || !isCountry(c.Code) {
			return bad
		}
	}
	return nil
}

// keepRule is list as it is kept from now on. since is from when on the rule
// should have worked for a country that was isn't about: nil, or the rule that
// was kept. One that lets in only some starts anew when it lets in fewer.
func keepRule(list *countryList, was *keptRule, since, now time.Time) *keptRule {
	r := &keptRule{Of: list.kind, Only: list.only, Also: list.also, Spares: list.spares, kept: now.UTC().Truncate(time.Second)}
	r.Kept = r.kept.Format(time.RFC3339)
	known := map[string]time.Time{}
	since = since.UTC().Truncate(time.Second)
	if was != nil && was.Only == list.only {
		fewer := false
		for _, c := range was.Countries {
			known[c.Code] = c.since
			fewer = fewer || !slices.Contains(list.codes, c.Code)
		}
		if list.only && !fewer {
			since = was.first()
		} else if list.only {
			clear(known)
		}
	}
	for _, c := range list.codes {
		at, ok := known[c]
		if !ok {
			at = since
		}
		r.Countries = append(r.Countries, keptCountry{Code: c, Since: at.Format(time.RFC3339), since: at})
	}
	return r
}

// rule is the rule on countries kept with a list, or nil.
func (l *keptList) rule() *keptRule {
	if l == nil {
		return nil
	}
	return l.Rule
}

// with is the list with another rule on countries, or nil for none: nil if
// that leaves nothing to keep.
func (l *keptList) with(rule *keptRule) *keptList {
	r := l.rest()
	r.rule = rule
	return l.put(r)
}

// keptRest is what is kept with a block list besides its addresses, each nil
// for none.
type keptRest struct {
	rule    *keptRule
	known   *keptKnown
	watched *keptWatched
}

func (l *keptList) rest() (r keptRest) {
	if l != nil {
		r = keptRest{l.Rule, l.Known, l.Watched}
	}
	return r
}

// put is the list with r in place of what else is kept with it.
func (l *keptList) put(r keptRest) *keptList {
	out := &keptList{}
	if l != nil && len(l.Addresses) > 0 {
		*out = *l
	}
	out.Kind, out.Rule, out.Known, out.Watched = blockedKind, r.rule, r.known, r.watched
	if len(out.Addresses) > 0 {
		return out
	}
	out.Addresses = []keptAddress{}
	switch {
	case r.rule != nil:
		out.Of, out.Kept, out.kept = onlyCountries, r.rule.Kept, r.rule.kept
	case r.known != nil:
		out.Of, out.Kept, out.kept = onlyKnown, r.known.Kept, r.known.kept
	case r.watched != nil:
		out.Of, out.Kept, out.kept = onlyWatched, r.watched.Kept, r.watched.kept
	default:
		return nil
	}
	return out
}

// joinKept is the list, the rule on countries, its IP sets and the watched
// records of there and was together, of two of the same but the last the one
// that was kept last: n is how many addresses, countries and IP sets it has
// from was, and watched how many records.
func joinKept(there, was *keptList) (list *keptList, n, watched int) {
	r := there.rest()
	list, rule, known := there, r.rule, r.known
	if len(was.Addresses) > 0 && (there == nil || len(there.Addresses) == 0 || was.kept.After(there.kept)) {
		n, list = len(was.Addresses), was
	}
	if was.Rule != nil && (rule == nil || was.Rule.kept.After(rule.kept)) {
		n, rule = n+len(was.Rule.Countries), was.Rule
	}
	if was.Known != nil && (known == nil || was.Known.kept.After(known.kept)) {
		n, known = n+len(was.Known.Sets), was.Known
	}
	records, watched := joinWatched(r.watched, was.Watched)
	return list.put(keptRest{rule, known, records}), n, watched
}

// ruleNow is the rule on countries that is kept, or nil.
func (e *Engine) ruleNow() *keptRule {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	return e.blocked.rule()
}

// ruleProblem says why there is no telling what the rule does, or nil.
func (e *Engine) ruleProblem() error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if s := cmp.Or(e.blockedErr, e.ruleFrom.err); s != "" {
		return errors.New(s)
	}
	return nil
}

// readRuleSource keeps the rule that --country-rule gives: countries, or a
// file with one. blockedMu must be held.
func (e *Engine) readRuleSource(now time.Time) error {
	given, since, fi := e.opts.CountryRule, now, os.FileInfo(nil)
	list, err := parseCountryRule(given)
	if list == nil && err == nil { // not countries: a file
		fi = stampOf(given)
		b, err := plainfile.ReadFile(given, maxBlockSource)
		if err != nil {
			return err
		}
		if list, err = parseCountryRule(string(b)); err != nil {
			return err
		}
		if list == nil {
			return errors.New("there is no rule on countries in it: give one as the AWS CLI, Terraform or Cloudflare has it, or countries: BR,VN for those it blocks, or only US,CA for those it lets in")
		}
		if fi != nil && fi.ModTime().Before(now) {
			since = fi.ModTime()
		}
	} else if err != nil {
		return err
	}
	if err := e.editBlocked(func(was *keptList) (*keptList, error) {
		return was.with(keepRule(list, was.rule(), since.Add(blockGrace), now)), nil
	}); err != nil {
		return err
	}
	e.ruleFrom.stamp = fi
	return nil
}

// KeptCountryRule sums up the rule on countries that is kept: nil for none.
func (e *Engine) KeptCountryRule() (*RuleKept, error) {
	e.refreshBlocked(time.Now())
	if err := e.opts.blockedNeed(nil); err != nil {
		return nil, err
	}
	if err := e.ruleProblem(); err != nil {
		return nil, err
	}
	r := e.ruleNow()
	if r == nil {
		return nil, nil
	}
	return &RuleKept{Kind: r.Of, Countries: r.list().codes, Only: r.Only, Spares: r.Spares, Kept: r.Kept, Since: r.first().Format(time.RFC3339),
		File: e.opts.CountryRule != "", Watched: slices.ContainsFunc(e.opts.Alerts, AlertRule.onRule)}, nil
}

// countriesOf is the rule on countries a check is of, nil when it is of
// addresses.
func (e *Engine) countriesOf(req BlockCheckRequest) (*countryList, error) {
	switch {
	case !req.Kept:
		l, err := parseCountryRule(req.List)
		if err != nil || l != nil {
			return l, err
		}
		return nil, nil
	case !req.Countries:
		return nil, nil
	}
	if _, err := e.KeptCountryRule(); err != nil {
		return nil, err
	}
	r := e.ruleNow()
	if r == nil {
		return nil, errors.New("no country rule is kept any more")
	}
	return r.list(), nil
}

// KeepCountryRule keeps a rule on countries for the alerts, in place of the
// one there was. It should work from the start of the time that is asked for,
// as in a check of it, or from now on.
func (e *Engine) KeepCountryRule(ctx context.Context, req BlockCheckRequest) (*RuleKept, error) {
	if e.opts.CountryRule != "" {
		return nil, ErrRuleFromFlag
	}
	if err := e.opts.blockedNeed(e.hide.Load()); err != nil {
		return nil, err
	}
	list, err := parseCountryRule(req.List)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return nil, errors.New("there is no rule on countries in that")
	}
	from, err := e.keptFrom(ctx, req, cmp.Or(list.kind, blockAny))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := e.replaceBlocked(func(was *keptList) *keptList { return was.with(keepRule(list, nil, from, now)) }); err != nil {
		return nil, err
	}
	return e.KeptCountryRule()
}

// ForgetCountryRule keeps no rule on countries any more.
func (e *Engine) ForgetCountryRule() error {
	if e.opts.CountryRule != "" {
		return ErrRuleFromFlag
	}
	return e.replaceBlocked(func(was *keptList) *keptList { return was.with(nil) })
}

// ----------------------------------------------------------------- telling

// ruleOn says whether the rules are checked on t: the kept one is of something
// that t can tell of. Without one, a rule of security's says nothing, and nor
// does it about users when no log names them.
func (e *Engine) ruleOn(r AlertRule, t *tableSet) bool {
	if r.set && r.Metric == "turnedaway" && e.logTable() == nil {
		return false
	}
	l := e.ruleNow()
	if l == nil {
		return !r.set || e.ruleProblem() != nil
	}
	return blockEyeOf(t, cmp.Or(l.Of, blockAny)) != nil
}

// ruleIdle says why nothing can be told of the logs up to to.
func (e *Engine) ruleIdle(to time.Time) string {
	r := e.ruleNow()
	switch {
	case r == nil:
		return "no country rule is kept: keep one in Check a block…, or give it with --country-rule"
	case !r.first().Before(to):
		return "the country rule is newer than these logs"
	}
	return ""
}

// ruleSpan is a part of the rule, from when on it counts.
type ruleSpan struct {
	from time.Time
	list *countryList
}

// spans are the parts of the rule that count in [from, to), each from its own
// time on.
func (r *keptRule) spans(from, to time.Time) (out []ruleSpan) {
	if r.Only { // one time for all
		if at := later(from, r.first()); at.Before(to) {
			out = append(out, ruleSpan{at, r.list()})
		}
		return out
	}
	for _, c := range r.Countries {
		at := later(from, c.since)
		if !at.Before(to) {
			continue
		}
		i := slices.IndexFunc(out, func(s ruleSpan) bool { return s.from.Equal(at) })
		if i < 0 {
			i, out = len(out), append(out, ruleSpan{at, &countryList{kind: r.Of, also: r.Also, spares: r.Spares}})
		}
		out[i].list.codes = append(out[i].list.codes, c.Code)
	}
	slices.SortFunc(out, func(x, y ruleSpan) int { return x.from.Compare(y.from) })
	for len(out) > maxBlockSince { // the last of them wait for the one after
		n := len(out) - 1
		out[n].list.codes = append(out[n-1].list.codes, out[n].list.codes...)
		out = append(out[:n-1], out[n])
	}
	return out
}

// countriesIn lists the countries of the kept rule that got in, in [from, to)
// of tables, and still do by the end of it: how often, and what let them in.
func (e *Engine) countriesIn(ctx context.Context, tables []*tableSet, from, to time.Time) ([]newItem, error) {
	r := e.ruleNow()
	if r == nil {
		return nil, nil
	}
	type open struct {
		CheckedPlace
		guess bool // by GeoIP only
		sure  bool // AWS WAF's own log, which says why
	}
	found := map[string]open{}
	for _, t := range tables {
		eye := blockEyeOf(t, cmp.Or(r.Of, blockAny))
		if eye == nil {
			continue
		}
		x := checkedEye{eye, UnblockLog{Table: t.name}}
		for _, span := range r.spans(from, to) {
			look := countryLook{x: x, list: span.list, fixes: map[string]string{}, at: map[countryAt]*countrySeen{}}
			if err := look.read(ctx, e, betweenSQL(span.from, to)); err != nil {
				return nil, err
			}
			var day *countryLook
			for k, s := range look.at {
				p, _ := s.place(k)
				if p.State != BlockOpen {
					continue
				}
				// In a quiet hour a few can be next to none that were stopped.
				if s.guess == s.in && s.in < countryFew {
					if day == nil {
						day = &countryLook{x: x, list: span.list, fixes: map[string]string{}, at: map[countryAt]*countrySeen{}}
						if err := day.read(ctx, e, betweenSQL(later(to.Add(-countryDay), earlier(span.from, r.first())), to)); err != nil {
							return nil, err
						}
					}
					if d := day.at[k]; d != nil && d.stray() {
						continue
					}
				}
				// Several logs, and several load balancers in one, can have the
				// same requests: the one that says most tells.
				was := found[k.code]
				if was.Table == "" || eye.wafs && !was.sure || eye.wafs == was.sure && cmp.Or(cmp.Compare(p.Through, was.Through), cmp.Compare(was.Where, p.Where)) > 0 {
					found[k.code] = open{p, s.guess == s.in, eye.wafs}
				}
			}
		}
	}
	var codes []string
	for code := range found {
		codes = append(codes, code)
	}
	slices.SortFunc(codes, func(x, y string) int {
		return cmp.Or(cmp.Compare(found[y].Through, found[x].Through), cmp.Compare(x, y))
	})
	var out []newItem
	for _, code := range codes {
		p := found[code]
		did := fmt.Sprintf("%s from %s let in", plural(p.Through, "request"), counted(int64(p.Open), "address", "addresses"))
		if len(p.Why) > 0 {
			did += ": " + plainPath(p.Why[0])
		}
		if p.Where != "" {
			did += ", at `" + plainPath(shown(ctx, "elb", p.Where)) + "`"
		}
		if p.guess && p.Through < countryFew {
			did += "; its country is by the GeoIP database here"
		}
		out = append(out, newItem{key: code, text: e.nameOf(ctx, code, p.Examples) + " (" + did + ")"})
	}
	return out, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// nameOf is a country's name by GeoIP, which has those of its addresses: of
// some, if they are there for GeoIP too, or else its code.
func (e *Engine) nameOf(ctx context.Context, code string, addrs []string) string {
	if e.placesNeed() == nil {
		for _, a := range addrs {
			var name sql.NullString
			if err := e.db.QueryRowContext(ctx, "SELECT geo_country_name(a) FROM (SELECT CAST(? AS VARCHAR) AS a) WHERE geo_country(a) = CAST(? AS VARCHAR)", a, code).Scan(&name); err == nil && countryName(name.String) != "" {
				return countryName(name.String)
			}
		}
	}
	return clientText(code)
}

// ruleWindows says which windows of w from start have a request from a country
// of the rule of which did, a condition, is true.
func (b *btRun) ruleWindows(ctx context.Context, did string, start time.Time, w time.Duration) (map[int64]bool, error) {
	r := b.e.ruleNow()
	if r == nil {
		return nil, errors.New("no country rule is kept: keep one in Check a block…, or give it with --country-rule")
	}
	eye := blockEyeOf(b.t, cmp.Or(r.Of, blockAny))
	if eye == nil {
		return nil, nil
	}
	in, args, err := b.e.ruleWhere(r.list())
	if err != nil {
		return nil, err
	}
	during := betweenSQL(start, b.to)
	return b.windowsOf(ctx, `WITH r AS (
  SELECT who AS client_ip, time FROM (
  `+strings.ReplaceAll(eye.rows, "{range}", during)+`
  ) WHERE `+did+`
), `+b.e.countryPlaces("r", during, in)+`
SELECT DISTINCT (epoch_us(time) - {origin}) // {w}
FROM r JOIN place USING (client_ip)`, start, w, args...)
}

// ------------------------------------------------- users that were turned away

// userSeen is a user that the application's log names at an address, and when:
// the last time of each hour, in seconds.
type userSeen struct {
	who, name string
	at        []int64
}

// usersSeen is who was in from each address in [from, upTo), so that a check
// reads only what is new.
type usersSeen struct {
	table      string
	first      time.Time // of that table: older logs can come in
	from, upTo time.Time
	by         map[string][]*userSeen // by address
	hidden     bool
}

// usersIn is who was in from each address in [from, to), and more.
func (e *Engine) usersIn(ctx context.Context, from, to time.Time) (*usersSeen, error) {
	t := e.logTable()
	if t == nil {
		return nil, nil
	}
	var lo sql.NullTime
	if err := e.db.QueryRowContext(ctx, "SELECT min(time) FROM "+t.name).Scan(&lo); err != nil || !lo.Valid {
		return nil, err
	}
	e.seenMu.Lock()
	defer e.seenMu.Unlock()
	u := e.seenUsers
	start := from
	switch {
	case u == nil || u.table != t.name || !u.first.Equal(lo.Time) || from.Before(u.from) && lo.Time.Before(u.from):
		if u != nil && u.table == t.name {
			from, to = earlier(from, u.from), later(to, u.upTo)
			start = from
		}
		u = &usersSeen{table: t.name, first: lo.Time, from: from, by: map[string][]*userSeen{}}
	case !to.After(u.upTo):
		return u, nil
	default:
		start = later(u.from, u.upTo.Add(-seenAgain))
		next := *u // what was handed out stays as it is
		next.by = make(map[string][]*userSeen, len(u.by))
		oldest := to.Add(-turnedBack - 32*countryDay) // a digest can be of a month ago
		next.from = later(u.from, oldest)
		old := oldest.Unix()
		for a, users := range u.by {
			for _, x := range users {
				if i, _ := slices.BinarySearch(x.at, old); i < len(x.at) {
					next.by[a] = append(next.by[a], &userSeen{x.who, x.name, slices.Clone(x.at[i:])})
				}
			}
		}
		u = &next
	}
	rows, err := e.db.QueryContext(ctx, `SELECT client_ip, lower(username) AS who, min(username), max(epoch_us(time)) // 1000000 AS last
FROM `+t.name+`
WHERE `+betweenSQL(start, to)+` AND login <> 'failed' AND client_ip IS NOT NULL AND username IS NOT NULL
GROUP BY client_ip, who, epoch_us(time) // 3600000000
ORDER BY last`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var addr, who, name string
		var at int64
		if err := rows.Scan(&addr, &who, &name, &at); err != nil {
			return nil, err
		}
		if strings.Contains(name, hidepaths.Hidden) {
			u.hidden = true
			continue
		}
		i := slices.IndexFunc(u.by[addr], func(x *userSeen) bool { return x.who == who })
		if i < 0 {
			i, u.by[addr] = len(u.by[addr]), append(u.by[addr], &userSeen{who: who, name: name})
		}
		if x := u.by[addr][i]; len(x.at) == 0 || at > x.at[len(x.at)-1] {
			x.at = append(x.at, at)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if to.After(u.upTo) {
		u.upTo = to
	}
	e.seenUsers = u
	return u, nil
}

// turnedFrom is an address of a country of the rule that was stopped.
type turnedFrom struct {
	n          int64
	last       time.Time
	code, name string
}

// awayIn lists the users that the kept rule may have turned away in [from, to)
// of tables: those who were in from an address, in one of its countries, at
// which somebody was stopped after that.
func (e *Engine) awayIn(ctx context.Context, tables []*tableSet, from, to time.Time) ([]newItem, error) {
	r := e.ruleNow()
	if r == nil || e.logTable() == nil {
		return nil, nil
	}
	stopped := map[string]turnedFrom{}
	for _, t := range tables {
		eye := blockEyeOf(t, cmp.Or(r.Of, blockAny))
		if eye == nil {
			continue
		}
		for _, span := range r.spans(from, to) {
			if err := e.stoppedFrom(ctx, eye, span, to, stopped); err != nil {
				return nil, err
			}
		}
	}
	if len(stopped) == 0 {
		return nil, nil
	}
	seen, err := e.usersIn(ctx, from.Add(-turnedBack), to)
	if err != nil || seen == nil {
		return nil, err
	}
	type user struct {
		turnedFrom
		name string
	}
	away := map[string]*user{}
	for addr, s := range stopped {
		for _, x := range seen.by[addr] {
			i, _ := slices.BinarySearch(x.at, to.Unix()+1)
			if i == 0 || x.at[i-1] >= s.last.Unix() || x.at[i-1] < from.Add(-turnedBack).Unix() {
				continue // never in from there before, or in again since
			}
			u := away[x.who]
			if u == nil {
				u = &user{turnedFrom{code: s.code, name: s.name, last: s.last}, x.name}
				away[x.who] = u
			}
			if u.n += s.n; s.last.After(u.last) {
				u.last, u.code, u.turnedFrom.name = s.last, s.code, s.name
			}
		}
	}
	if len(away) == 0 && seen.hidden {
		return nil, errors.New("the names of the application's users are hidden in these logs, so whom the rule turned away can't be told")
	}
	var order []string
	for who := range away {
		order = append(order, who)
	}
	slices.SortFunc(order, func(x, y string) int { return cmp.Or(cmp.Compare(away[y].n, away[x].n), cmp.Compare(x, y)) })
	var out []newItem
	for _, who := range order[:min(len(order), caughtLimit)] {
		u := away[who]
		where := cmp.Or(countryName(u.turnedFrom.name), clientText(u.code))
		out = append(out, newItem{key: who, text: fmt.Sprintf("%s (in from %s before; %s from the same address stopped since)", e.userText(ctx, shown(ctx, "username", u.name)), where, plural(u.n, "request"))})
	}
	return out, nil
}

// stoppedFrom adds the addresses in the countries of a span of the rule that
// were stopped in a log. Two logs can have the same requests: the one that has
// most of them counts.
func (e *Engine) stoppedFrom(ctx context.Context, eye *blockEye, span ruleSpan, to time.Time, out map[string]turnedFrom) error {
	in, args, err := e.ruleWhere(span.list)
	if err != nil {
		return err
	}
	during := betweenSQL(span.from, to)
	name := "CAST(NULL AS VARCHAR)"
	if e.placesNeed() == nil {
		name = "CASE WHEN geo_country(client_ip) = code THEN geo_country_name(client_ip) END"
	}
	rows, err := e.db.QueryContext(ctx, `WITH r AS (
  SELECT who AS client_ip, count(*) AS n, max(time) AS last FROM (
  `+strings.ReplaceAll(eye.rows, "{range}", during)+`
  ) WHERE NOT got_in AND who IS NOT NULL
  GROUP BY 1
), `+e.countryPlaces("r", during, in)+`
SELECT client_ip, n, last, code, coalesce(`+name+`, '') FROM r JOIN place USING (client_ip)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var addr string
		var s turnedFrom
		if err := rows.Scan(&addr, &s.n, &s.last, &s.code, &s.name); err != nil {
			return err
		}
		if s.last = s.last.UTC(); s.n > out[addr].n {
			out[addr] = s
		}
	}
	return rows.Err()
}

// addRule adds the countries of the kept rule that got in to a digest, and the
// users it may have turned away.
func (e *Engine) addRule(ctx context.Context, d *Digest) {
	r := e.ruleNow()
	if e.opts.blockedNeed(e.hide.Load()) != nil || e.ruleNeed() != nil || r == nil && e.ruleProblem() == nil || r != nil && e.ruleIdle(d.To) != "" {
		return
	}
	var tables []*tableSet
	for _, t := range e.tablesNow() {
		if blockEyeOf(t, blockAny) != nil && d.has(t.name) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return
	}
	for _, x := range []struct {
		rule string
		find func(context.Context, []*tableSet, time.Time, time.Time) ([]newItem, error)
		to   **DigestFound
	}{{"blockedcountries", e.countriesIn, &d.CountriesIn}, {"turnedaway", e.awayIn, &d.TurnedAway}} {
		list, err := x.find(ctx, tables, d.From, d.To)
		if err == nil {
			err = e.ruleProblem()
		}
		if f, ok := foundOf(ctx, x.rule, list, err); ok {
			*x.to = &f
		}
		if r == nil {
			break // the same problem twice
		}
	}
}
