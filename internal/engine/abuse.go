package engine

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/attacks"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
)

// The evidence for a report to the network an address is in (package
// abusemail): what every log has of it that its holder can act on.
//
// It is what the address tried: probes, attacks, failed logins, a scanning
// tool, a crawler it isn't, smuggling, a flood, what the WAF blocked,
// connections refused at port after port, failed console sign-ins and what
// GuardDuty or Security Hub blames it for. Whether any of it worked is for
// the notes, which stay here: it is nobody else's business, and least of
// all that of a network which may be the attacker's own.

// AbuseRequest asks for the evidence on an address, From and To narrowing
// it ("" for all of the logs).
type AbuseRequest struct {
	Client string `json:"client"`
	// Also are others of its network, for the same report.
	Also []string `json:"also"`
	From string   `json:"from"`
	To   string   `json:"to"`
	// Sites names the hosts it asked for.
	Sites bool `json:"sites"`
}

// MaxAbuseClients is how many addresses one report can be about.
const MaxAbuseClients = 20

// AbuseReport is the evidence for one report.
type AbuseReport struct {
	// Evidence is on each address, in the order they were asked for.
	Evidence []*abusemail.Evidence
	// Notes are for the person who sends it, and not in it.
	Notes []string
}

// Clients are the addresses it is about.
func (r *AbuseReport) Clients() []string {
	out := make([]string, len(r.Evidence))
	for i, ev := range r.Evidence {
		out[i] = ev.Client
	}
	return out
}

// ErrNoAbuse is for an address that did nothing its network would act on.
var ErrNoAbuse = errors.New("the logs have nothing of it to report: no probes, attacks, guessed logins, scans or floods")

// errAbuseHidden is for logs that don't have the addresses.
var errAbuseHidden = errors.New("the addresses in these logs are hidden (--hide-paths), so there is none to report")

const (
	abuseLines   = 20   // requests in the report
	abusePorts   = 10   // refused ports in the report, a line each
	abuseBlocks  = 20   // blocked by the WAF, and nothing else: fewer are no reason
	abuseSignIns = 3    // failed console sign-ins
	floodPeak    = 1000 // requests in a minute
	// abuseOld is when evidence is too old for most networks to look into.
	abuseOld = 7 * 24 * time.Hour
)

// abuseKinds are what a report says of each kind, in its order; {} is what
// it says of this one.
var abuseKinds = []struct{ key, what string }{
	{"attacks", "attack attempts: {}"},
	{"probes", "requests for files and pages that only somebody looking for a way in asks for"},
	{"logins", "failed logins"},
	{"signins", "failed sign-ins to our cloud account"},
	{"tool", "requests made with the scanning tool {}"},
	{"fake", "requests by a program that says it is {}, from an address that isn't theirs"},
	{"smuggling", "requests written to slip another one past our proxy (request smuggling)"},
	{"flood", "requests in a flood"},
	{"blocked", "requests that our web application firewall blocked"},
	{"refused", "connections that our firewall refused, {}"},
}

// abuseFindings are the findings a report has, in its words. All others tell
// of what may have been got at here, a key or a server: those are for the
// notes.
var abuseFindings = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`SSHBruteForce`), "guessing SSH passwords"},
	{regexp.MustCompile(`RDPBruteForce`), "guessing Remote Desktop passwords"},
	{regexp.MustCompile(`PortProbe|Portscan`), "scanning ports"},
}

// An abuseTally adds up what the logs have of one address.
type abuseTally struct {
	client string
	kinds  map[string]*abusemail.Kind
	// low are the kinds it did too little of to be told of alone.
	low    map[string]*abusemail.Kind
	says   map[string][]string // what a kind says of this one
	lines  []abuseLine
	probes int64    // the most in one log
	tried  int64    // logins
	went   int64    // ...that worked
	luck   bool     // it got in after a few failed, as the others of its network tried to
	got    int64    // probes and attacks answered with something
	in     int64    // logins that worked, after many that didn't
	other  []string // findings the report leaves out
	hosts  map[string]int64
	all    int64 // requests
	peak   int64 // ...and the most in a minute
	first  time.Time
	last   time.Time
	// did is what of its requests in a log is evidence, by the log's name:
	// a condition for each kind.
	did      map[string][]abuseCond
	refused  abuseFlows
	together bool      // too little alone, but not with the others of its network
	before   time.Time // when it was last reported, if it did more since
}

type abuseCond struct{ key, cond string }

type abuseLine struct {
	abusemail.Line
	first, nth int // the order to pick them in
}

func newTally(client string) *abuseTally {
	return &abuseTally{client: client, kinds: map[string]*abusemail.Kind{}, low: map[string]*abusemail.Kind{}, says: map[string][]string{},
		hosts: map[string]int64{}, did: map[string][]abuseCond{}}
}

// add counts n of a kind, which takes at least enough to be told of.
func (a *abuseTally) add(key string, n, enough int64, first, last sql.NullTime, says ...string) {
	if n == 0 || !first.Valid || !last.Valid {
		return
	}
	to := a.kinds
	if n < enough {
		to = a.low
	}
	addKind(to, &abusemail.Kind{Key: key, Count: n, First: first.Time.UTC(), Last: last.Time.UTC()})
	for _, s := range says {
		for _, s := range strings.Split(s, ", ") {
			if s != "" && !slices.Contains(a.says[key], s) {
				a.says[key] = append(a.says[key], s)
			}
		}
	}
}

func addKind(to map[string]*abusemail.Kind, x *abusemail.Kind) {
	k := to[x.Key]
	if k == nil {
		to[x.Key] = x
		return
	}
	k.Count += x.Count
	if x.First.Before(k.First) {
		k.First = x.First
	}
	if x.Last.After(k.Last) {
		k.Last = x.Last
	}
}

// settle leaves out what is no reason for a report: one or two leftovers
// asked for are no search for a way in, and a few blocked requests no
// attack, unless there is more.
func (a *abuseTally) settle() {
	for key, k := range a.kinds {
		if !(key == "probes" && a.probes < minProbes || key == "blocked" && k.Count < abuseBlocks) {
			return
		}
	}
	for _, key := range []string{"probes", "blocked"} {
		if k := a.kinds[key]; k != nil {
			delete(a.kinds, key)
			addKind(a.low, k)
		}
	}
}

// abuseTogether finds those that did too little alone but, with the others of
// their network, enough: as the panel of groups does (see groups.go).
func abuseTogether(by map[string]*abuseTally) {
	nets := map[string][]*abuseTally{}
	for _, a := range by {
		if n := clientNetwork(a.client); n != "" && len(a.low) > 0 {
			nets[n] = append(nets[n], a)
		}
	}
	for _, all := range nets {
		for key, enough := range map[string]int64{"logins": groupLogins, "probes": groupProbes} {
			var of []*abuseTally
			var n, tried int64
			for _, a := range all {
				if k := a.little(key); k != nil {
					of, n, tried = append(of, a), n+k.Count, tried+a.tried
				}
			}
			if len(of) < groupNet || n < enough || key == "logins" && float64(n) < minStuffShare*float64(tried) {
				continue
			}
			for _, a := range of {
				a.promote(key)
			}
			for _, a := range all {
				a.luck = a.luck || key == "logins" && a.low[key] != nil && a.went > 0
			}
		}
	}
}

// little is a kind it did only a little of, if that says anything of it. Who
// logs in after a slip or two is somebody with an account, whatever their
// neighbors do.
func (a *abuseTally) little(key string) *abusemail.Kind {
	if key == "logins" && a.went > 0 {
		return nil
	}
	return a.low[key]
}

// whatever has all it did told, however little: what counts of one that was
// reported.
func (a *abuseTally) whatever() {
	for _, key := range slices.Collect(maps.Keys(a.low)) {
		if k := a.little(key); k != nil {
			delete(a.low, key)
			addKind(a.kinds, k)
		}
	}
}

// again has all it did told if it was reported before, reps being the
// reports, the newest first, and did more after one: what would be too little
// of another is it going on.
func (a *abuseTally) again(reps []Event) {
	if len(reps) == 0 {
		return
	}
	for _, key := range slices.Collect(maps.Keys(a.low)) {
		if k := a.little(key); k != nil && k.Last.After(reps[len(reps)-1].t) {
			delete(a.low, key)
			addKind(a.kinds, k)
		}
	}
	var last time.Time
	for _, k := range a.kinds {
		if k.Last.After(last) {
			last = k.Last
		}
	}
	for _, r := range reps {
		// Whoever holds it was told of those that were mailed only.
		if r.t.Before(last) && r.ReportedTo != ToAbuseIPDB {
			a.before = r.t
			return
		}
	}
}

// promote has a kind it did little of told all the same.
func (a *abuseTally) promote(key string) {
	k := a.low[key]
	if k == nil {
		return
	}
	a.together = a.together || len(a.kinds) == 0
	delete(a.low, key)
	addKind(a.kinds, k)
}

// An abuseScope is whose traffic to look at: that of some addresses, of whole
// networks, or of addresses since they were reported.
type abuseScope struct {
	addrs []string
	nets  []netip.Prefix
	since []abuseSince
	rng   string // a condition on the time, from " AND"
	// in are the logs to look in, nil for all of abuseTables.
	in []*tableSet
}

// abuseSince is an address from a time on, or up to another too.
type abuseSince struct {
	id        string
	addr      string
	at, until time.Time
	report    time.Time // the report it is since (cameback.go)
}

// forever is an abuseSince's until where it has none.
var forever = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// rows says how to find the scope's rows in from, where col has the address
// and at the time: from what, by which name each counts, its address, and
// the condition. table is where to look the addresses up once each, if there
// is one.
func (s abuseScope) rows(from, table, col, at string) (src, who, addr, where string) {
	c := "CAST(" + col + " AS VARCHAR)"
	addrs := s.addrs
	for _, x := range s.since {
		addrs = append(addrs, x.addr)
	}
	if slices.ContainsFunc(addrs, func(a string) bool { return strings.Contains(a, ":") }) {
		c = "lower(" + c + ")"
	}
	switch {
	case len(s.since) > 0:
		var vals []string
		first := s.since[0].at
		for _, x := range s.since {
			until := x.until
			if until.IsZero() {
				until = forever
			}
			vals = append(vals, "("+alb.SQLString(x.addr)+", "+tsLiteral(x.at)+", "+tsLiteral(until)+", "+alb.SQLString(x.id)+")")
			if x.at.Before(first) {
				first = x.at
			}
		}
		return from + " JOIN (VALUES " + strings.Join(vals, ", ") + ") AS _reported(_addr, _at, _until, _id) ON " + c + " = _addr AND " + at + " > _at AND " + at + " <= _until", "_id", "_addr", at + " > " + tsLiteral(first)
	case len(s.nets) > 0:
		return from, c, c, eachOnce(table, c, "ip", func(ip string) string {
			var in []string
			for _, n := range s.nets {
				in = append(in, "ip_in("+ip+", "+alb.SQLString(n.String())+")")
			}
			return "(" + strings.Join(in, " OR ") + ")"
		})
	case len(s.addrs) == 1:
		a := alb.SQLString(s.addrs[0])
		return from, a, a, c + " = " + a
	}
	return from, c, c, c + " IN (" + sqlStrings(s.addrs) + ")"
}

func sqlStrings(s []string) string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = alb.SQLString(x)
	}
	return strings.Join(out, ", ")
}

// AbuseEvidence gathers what a report on one address says.
func (e *Engine) AbuseEvidence(ctx context.Context, req AbuseRequest) (*abusemail.Evidence, error) {
	req.Also = nil
	r, err := e.AbuseReport(ctx, req)
	if err != nil {
		return nil, err
	}
	return r.Evidence[0], nil
}

// AbuseReport gathers what a report on an address, or on several of one
// network, says. Those that did nothing to report are left out, which a note
// says; it is ErrNoAbuse if none did.
func (e *Engine) AbuseReport(ctx context.Context, req AbuseRequest) (*AbuseReport, error) {
	if len(req.Also) >= MaxAbuseClients {
		return nil, fmt.Errorf("a report is about at most %d addresses", MaxAbuseClients)
	}
	var addrs []string
	for _, c := range append([]string{req.Client}, req.Also...) {
		addr, err := e.abuseClient(c)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}
	rng, err := abuseRange(req.From, req.To)
	if err != nil {
		return nil, err
	}
	s := abuseScope{addrs: addrs, rng: rng}
	g, err := e.abuseGather(ctx, s)
	if err != nil {
		return nil, err
	}
	var few []netip.Prefix // where the others are that make little enough
	for _, a := range g.by {
		if a.settle(); len(addrs) > 1 && len(a.kinds) == 0 && (a.low["logins"] != nil || a.low["probes"] != nil) {
			if p, ok := parseNetwork(clientNetwork(a.client)); ok && !slices.Contains(few, p) {
				few = append(few, p)
			}
		}
	}
	if len(few) > 0 {
		all, err := e.abuseGather(ctx, abuseScope{nets: few, rng: rng})
		if err != nil {
			return nil, err
		}
		for _, a := range all.by {
			a.settle()
		}
		abuseTogether(all.by)
		for who, a := range g.by {
			if x := all.by[who]; x != nil && x.together {
				for key := range x.kinds {
					a.promote(key)
				}
			}
		}
	}
	for _, a := range g.by {
		a.again(e.AbuseReported(a.client))
	}
	var in []*abuseTally
	var left, blamed []string
	for _, addr := range addrs {
		a := g.by[addr]
		if a == nil || len(a.kinds) == 0 {
			left = append(left, addr)
			if a != nil {
				blamed = append(blamed, a.other...)
			}
			continue
		}
		in = append(in, a)
	}
	switch {
	case len(in) == 0 && len(blamed) > 0:
		return nil, fmt.Errorf("%w. AWS blames it for %s, which a report leaves out: it tells of what may have been got at here", ErrNoAbuse, strings.Join(slices.Compact(blamed), ", "))
	case len(in) == 0:
		return nil, ErrNoAbuse
	}
	if err := e.abuseShow(ctx, s, g, in, req.Sites); err != nil {
		return nil, err
	}
	out := &AbuseReport{}
	for _, a := range in {
		out.Evidence = append(out.Evidence, a.evidence(abuseLinesFor(len(in))))
	}
	out.Notes = e.abuseNotes(in)
	if len(left) > 0 {
		out.Notes = append(out.Notes, "Left out, as it did nothing to report: "+strings.Join(left, ", ")+".")
	}
	return out, nil
}

// abuseLinesFor is how many requests of each address a report on n has.
func abuseLinesFor(n int) int {
	switch {
	case n == 1:
		return abuseLines
	case n <= 3:
		return 10
	case n <= 8:
		return 5
	}
	return 3
}

// abuseClient reads an address to report.
func (e *Engine) abuseClient(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		return "", errors.New("the client is too long")
	}
	if e.hide.Load().Addresses() || redact.StoredRe.MatchString(s) {
		return "", errAbuseHidden
	}
	addr, ok := parseClient(s)
	if !ok {
		return "", errors.New("give an IP address, such as 203.0.113.7 or 2001:db8::1")
	}
	return addr, nil
}

// abuseRange is the condition for a range; "" for all of the logs.
func abuseRange(from, to string) (string, error) {
	if from == "" && to == "" {
		return "", nil
	}
	if len(from) > 64 || len(to) > 64 {
		return "", errors.New("the time is too long")
	}
	a, err := ParseTime(from)
	if err != nil {
		return "", err
	}
	b, err := ParseTime(to)
	if err != nil {
		return "", err
	}
	if !b.After(a) {
		return "", errors.New("the range ends before it starts")
	}
	return " AND time >= " + tsLiteral(a) + " AND time < " + tsLiteral(b), nil
}

// abuseGathered is what the logs have of a scope.
type abuseGathered struct {
	by map[string]*abuseTally // by address, or by the ID of abuseSince
}

func (g *abuseGathered) of(s abuseScope, who string) *abuseTally {
	a := g.by[who]
	if a != nil {
		return a
	}
	client := who
	if len(s.since) > 0 {
		if i := slices.IndexFunc(s.since, func(x abuseSince) bool { return x.id == who }); i >= 0 {
			client = s.since[i].addr
		}
	} else if c, ok := parseClient(who); ok {
		if client = c; g.by[c] != nil {
			return g.by[c]
		}
		who = c
	} else {
		return newTally("") // a name, not an address: nobody's
	}
	a = newTally(client)
	g.by[who] = a
	return a
}

// abuseGather adds up what each log has.
func (e *Engine) abuseGather(ctx context.Context, s abuseScope) (*abuseGathered, error) {
	g := &abuseGathered{by: map[string]*abuseTally{}}
	in := s.in
	if in == nil {
		in = e.abuseTables()
	}
	for _, t := range in {
		var err error
		switch name := strings.ToLower(t.format.Name); {
		case abuseKindOf(t) == "flows":
			err = e.abuseFlows(ctx, t, s, g)
		case name == "cloudtrail":
			src, who, _, where := s.rows(t.name, t.name, "sourceipaddress", "time")
			err = e.eachWho(ctx, "SELECT "+who+" AS who, count(*), min(time), max(time) FROM "+src+" WHERE "+where+" AND coalesce("+trailSignIn+" = 'Failure', false)"+s.rng+" GROUP BY ALL",
				func(rows *sql.Rows) error {
					var who string
					var n int64
					var first, last sql.NullTime
					if err := rows.Scan(&who, &n, &first, &last); err != nil {
						return err
					}
					g.of(s, who).add("signins", n, abuseSignIns, first, last)
					return nil
				})
		case abuseKindOf(t) == "findings":
			err = e.abuseFound(ctx, t, s, g)
		case abuseKindOf(t) == "requests":
			err = e.abuseRequests(ctx, t, s, g)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ErrCancelled
			}
			return nil, err
		}
	}
	for _, a := range g.by {
		f := a.refused
		a.add("refused", f.n, scanMany, f.first, f.last, f.says())
	}
	return g, nil
}

// abuseTables are the logs a report looks through, the WAF's last: most of
// what it has, another log has as well.
func (e *Engine) abuseTables() []*tableSet {
	var out []*tableSet
	for _, t := range e.tablesNow() {
		if abuseKindOf(t) != "" {
			out = append(out, t)
		}
	}
	slices.SortStableFunc(out, func(x, y *tableSet) int {
		return cmp.Compare(b2i(x.format.Name == "waf"), b2i(y.format.Name == "waf"))
	})
	return out
}

// abuseKindOf is what a log has for a report: flows, signins, findings or
// requests; "" for nothing.
func abuseKindOf(t *tableSet) string {
	name := strings.ToLower(t.format.Name)
	tr := t.format.Trace
	if _, ok := flowLogs[name]; ok {
		return "flows"
	}
	switch {
	case name == "cloudtrail":
		return "signins"
	case hasFindings(t.format.Name):
		return "findings"
	case tr != nil && tr.Client != "" && (t.format.Dash != nil && t.format.Dash.Path != "" || name == "waf"):
		return "requests"
	}
	return ""
}

// eachWho runs q, each of whose rows is about one of a scope.
func (e *Engine) eachWho(ctx context.Context, q string, row func(*sql.Rows) error) error {
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// abuseShow finds the requests and connections to show of each, and the hosts
// they asked for.
func (e *Engine) abuseShow(ctx context.Context, s abuseScope, g *abuseGathered, in []*abuseTally, sites bool) error {
	per := abuseLinesFor(len(in))
	for _, t := range e.abuseTables() {
		var err error
		switch abuseKindOf(t) {
		case "requests":
			err = e.abuseLines(ctx, t, s, in, per, sites)
		case "flows":
			var of []*abuseTally
			for _, a := range in {
				if a.kinds["refused"] != nil && a.refused.table == t.name {
					of = append(of, a)
				}
			}
			if len(of) > 0 {
				err = e.abusePorts(ctx, t, s, of, min(per, abusePorts))
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ErrCancelled
			}
			return err
		}
	}
	return nil
}

// evidence puts what was found in the order of the report, with at most
// lines requests.
func (a *abuseTally) evidence(lines int) *abusemail.Evidence {
	ev := &abusemail.Evidence{Client: a.client, Kinds: []abusemail.Kind{}, Lines: []abusemail.Line{}, Requests: a.all, Peak: a.peak, Together: a.together, Before: a.before}
	for _, k := range abuseKinds {
		got := a.kinds[k.key]
		if got == nil {
			continue
		}
		got.What = strings.Replace(k.what, "{}", strings.Join(a.says[k.key], ", "), 1)
		ev.Kinds = append(ev.Kinds, *got)
	}
	for key, k := range a.kinds {
		if what, ok := strings.CutPrefix(key, "finding "); ok {
			f := *k
			f.Key, f.What = "finding", what
			ev.Kinds = append(ev.Kinds, f)
		}
	}
	slices.SortStableFunc(ev.Kinds, func(x, y abusemail.Kind) int {
		if x.Key != "finding" || y.Key != "finding" {
			return 0
		}
		return cmp.Or(y.Last.Compare(x.Last), cmp.Compare(x.What, y.What))
	})
	ev.First, ev.Last = ev.Kinds[0].First, ev.Kinds[0].Last
	for _, k := range ev.Kinds[1:] {
		if k.First.Before(ev.First) {
			ev.First = k.First
		}
		if k.Last.After(ev.Last) {
			ev.Last = k.Last
		}
	}
	// As many different ones as there is room for, the attacks first.
	slices.SortStableFunc(a.lines, func(x, y abuseLine) int {
		return cmp.Or(cmp.Compare(x.first, y.first), cmp.Compare(x.nth, y.nth), x.Time.Compare(y.Time))
	})
	for _, l := range a.lines[:min(len(a.lines), lines)] {
		ev.Lines = append(ev.Lines, l.Line)
	}
	slices.SortStableFunc(ev.Lines, func(x, y abusemail.Line) int { return x.Time.Compare(y.Time) })
	hosts := make([]string, 0, len(a.hosts))
	for h := range a.hosts {
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(x, y string) int { return cmp.Or(cmp.Compare(a.hosts[y], a.hosts[x]), cmp.Compare(x, y)) })
	ev.Sites = hosts[:min(len(hosts), 3)]
	return ev
}

// abuseNotes are for the person who sends the report.
func (e *Engine) abuseNotes(in []*abuseTally) []string {
	var out []string
	one := len(in) == 1
	var tor int
	var last time.Time
	clouds := map[string]int{}
	list, listErr := e.allowList()
	ranges := e.ranges()
	for _, a := range in {
		note := func(format string, args ...any) {
			s := fmt.Sprintf(format, args...)
			if !one {
				s = a.client + ": " + s
			}
			out = append(out, s)
		}
		if a.got > 0 {
			were, those := "were", "those"
			if a.got == 1 {
				were, those = "was", "that one"
			}
			note("%s of its probes and attacks %s answered with a 2xx, so it may have found something. The report doesn't say so: look into %s yourself.", count(a.got), were, those)
		}
		if a.in > 0 {
			note("It also logged in, among all the failed logins: a password may have been guessed. The report doesn't say so.")
		}
		if len(a.other) > 0 {
			note("AWS also blames it for %s. The report doesn't say so, as it tells of what may have been got at here.", strings.Join(a.other, ", "))
		}
		if listErr == nil && list != nil && list.Covers(a.client, e.allowLookup()) > 0 {
			note("This address is on your allowlist: somebody here knows it.")
		}
		if ranges != nil {
			if c := ranges.Crawler(a.client); c != "" {
				note("This is one of the addresses %s publishes for its own crawler.", c)
			}
			if ranges.Tor(a.client) {
				tor++
			}
			if c := ranges.Cloud(a.client); c != "" {
				clouds[c]++
			}
		}
		for _, k := range a.kinds {
			if k.Last.After(last) {
				last = k.Last
			}
		}
	}
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	switch {
	case tor > 0 && one:
		add("This is a Tor exit: many people's traffic leaves there, and who runs it can't tell whose this was.")
	case tor > 0:
		add("Tor exits among them: %d. Many people's traffic leaves there, and who runs one can't tell whose this was.", tor)
	}
	for _, c := range slices.Sorted(maps.Keys(clouds)) {
		const soon = "Clouds hand addresses on, so the times in the report matter, and it is best sent soon."
		if one {
			add("This is an address of %s. %s", c, soon)
		} else {
			add("Addresses of %s among them: %d. %s", c, clouds[c], soon)
		}
	}
	if age := time.Since(last); age > abuseOld {
		add("The newest of this is %d days old. Networks seldom look into what is older than a few days.", int(age.Hours()/24))
	}
	return out
}

func count(n int64) string { return fmt.Sprint(n) }

// abuseConds are what of a request is evidence.
var abuseConds = []abuseCond{
	{"attacks", "attacking"}, {"probes", "probe"}, {"logins", "login AND denied"}, {"tool", "tool IS NOT NULL"},
	{"fake", "fake IS NOT NULL"}, {"smuggling", "smuggle"}, {"blocked", "blocked"},
}

// abuseRows is the query for a scope's requests in a log, as r.
func (e *Engine) abuseRows(t *tableSet, s abuseScope) (string, bool) {
	tr, spec, waf := t.format.Trace, t.format.Dash, false
	if spec == nil { // the WAF's
		spec, waf = &logformat.Dash{Path: "uri", Status: "CAST(NULL AS INTEGER)", UserAgent: tr.UserAgent, Client: tr.Client}, true
	}
	has := func(expr, or string) string {
		if expr == "" {
			return or
		}
		return expr
	}
	port := "NULL"
	for _, c := range []string{"client_port", "request_port", "c_port"} {
		if slices.ContainsFunc(t.format.Columns, func(x logformat.Column) bool { return x.Name == c }) {
			port = c
		}
	}
	src, who, addr, where := s.rows(t.name, t.name, tr.Client, "time")
	trap := e.trapSQL()
	fake := "CAST(NULL AS VARCHAR)"
	if e.crawlers() {
		fake = "CASE WHEN claim IS NOT NULL THEN fake_bot(claim, addr) END"
	}
	blocked := "false"
	if waf {
		blocked = "coalesce(action = 'BLOCK', false)"
	}
	once := "MATERIALIZED"
	if len(s.nets) > 0 {
		once = "NOT MATERIALIZED" // it can be most of the log
	}
	lit := alb.SQLString
	fields := strings.NewReplacer("{client}", spec.Client, "{status}", spec.Status, "{raw_path}", spec.Path,
		"{ua}", has(spec.UserAgent, "CAST(NULL AS VARCHAR)"), "{url}", urlSQL(tr, spec))
	return fields.Replace(`WITH r AS ` + once + ` (
  SELECT *, ` + fake + ` AS fake, attack IS NOT NULL AS attacking
  FROM (
    SELECT ` + who + ` AS who, ` + addr + ` AS addr, time, CAST(` + has(tr.Method, "NULL") + ` AS VARCHAR) AS method, CAST({raw_path} AS VARCHAR) AS path, CAST({url} AS VARCHAR) AS url, CAST({ua} AS VARCHAR) AS ua,
           CAST(` + port + ` AS INTEGER) AS port,
           regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), ` + lit(probePaths) + `) OR ` + has(trap, "false") + ` AS probe,
           nullif(regexp_extract(lower(coalesce({ua}, '')), ` + lit(scannerAgents) + `, 1), '') AS tool,
           nullif(regexp_extract(lower(coalesce({ua}, '')), ` + lit(ipranges.ClaimPattern) + `, 1), '') AS claim,
           ` + attackRowSQL + ` AS attack,
           coalesce(` + e.loginSQL(t) + `, false) AS login,
           coalesce({status} ` + loginFailed + `, false) AS denied,
           ` + has(smuggleSQL(t.format.Dash), "false") + ` AS smuggle,
           ` + gotSQL(spec) + ` AS got,
           coalesce({status} BETWEEN 200 AND 299 OR {status} IN (302, 303), false) AS went,
           ` + blocked + ` AS blocked
    FROM ` + src + `
    WHERE ` + where + s.rng + `
  )
)
`), waf
}

// abuseMost is how many addresses of a network are looked at: those that did
// most.
const abuseMost = 5000

// abuseRequests adds up what a log of requests has.
func (e *Engine) abuseRequests(ctx context.Context, t *tableSet, s abuseScope, g *abuseGathered) error {
	from, waf := e.abuseRows(t, s)
	type tally struct {
		n           int64
		first, last sql.NullTime
	}
	var who string
	var all, got, tried, went int64
	var first, last sql.NullTime
	var peak sql.NullInt64
	var kinds, tool, pretends sql.NullString
	cols := []string{"who", "count(*)", "min(time)", "max(time)", "any_value(peak)",
		"count(*) FILTER (WHERE (probe OR attacking) AND got)", "count(*) FILTER (WHERE login)", "count(*) FILTER (WHERE login AND went)",
		"array_to_string(list_sort(list_distinct(flatten(list(string_split(attack, ', ')) FILTER (WHERE attacking)))), ', ')",
		"string_agg(DISTINCT tool, ', ')", "string_agg(DISTINCT fake, ', ')"}
	dest := []any{&who, &all, &first, &last, &peak, &got, &tried, &went, &kinds, &tool, &pretends}
	tallies := make([]tally, len(abuseConds))
	var any []string
	for i, c := range abuseConds {
		cols = append(cols, "count(*) FILTER (WHERE "+c.cond+")", "min(time) FILTER (WHERE "+c.cond+")", "max(time) FILTER (WHERE "+c.cond+")")
		dest = append(dest, &tallies[i].n, &tallies[i].first, &tallies[i].last)
		any = append(any, c.cond)
	}
	q := from + `, minutes AS (SELECT who, max(n) AS peak FROM (SELECT who, count(*) AS n FROM r GROUP BY who, time_bucket(INTERVAL '1 minute', time)) GROUP BY who)
SELECT ` + strings.Join(cols, ", ") + "\nFROM r JOIN minutes USING (who)\nGROUP BY who"
	if len(s.nets) > 0 {
		q += "\nHAVING count(*) FILTER (WHERE " + strings.Join(any, " OR ") + ") > 0 OR any_value(peak) >= " + fmt.Sprint(floodPeak) +
			"\nORDER BY count(*) FILTER (WHERE " + strings.Join(any, " OR ") + ") DESC, count(*) DESC, who\nLIMIT " + fmt.Sprint(abuseMost)
	}
	return e.eachWho(ctx, q, func(rows *sql.Rows) error {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		a := g.of(s, who)
		// Another log has the same requests: here, only what was blocked.
		only := waf && a.all > 0
		for i, c := range abuseConds {
			k := tallies[i]
			if k.n == 0 || only && c.key != "blocked" {
				continue
			}
			says, enough := "", int64(1)
			switch c.key {
			case "attacks":
				says = kinds.String
			case "tool":
				says = tool.String
			case "fake":
				says = pretends.String
			case "probes":
				a.probes = max(a.probes, k.n)
			case "logins":
				if enough = minLoginFails; k.n >= enough {
					a.in += went
				}
			}
			a.add(c.key, k.n, enough, k.first, k.last, says)
			if !only {
				a.did[t.name] = append(a.did[t.name], c)
			}
		}
		if only {
			return nil
		}
		a.all += all
		a.peak = max(a.peak, peak.Int64)
		a.got += got
		a.tried, a.went = a.tried+tried, a.went+went
		if first.Valid && (a.first.IsZero() || first.Time.Before(a.first)) {
			a.first = first.Time.UTC()
		}
		if last.Valid && last.Time.After(a.last) {
			a.last = last.Time.UTC()
		}
		if peak.Int64 >= floodPeak {
			a.add("flood", all, 1, first, last)
			a.did[t.name] = append(a.did[t.name], abuseCond{"flood", "true"})
		}
		return nil
	})
}

// abuseLines finds requests of a log to show, and the hosts asked for.
func (e *Engine) abuseLines(ctx context.Context, t *tableSet, s abuseScope, in []*abuseTally, per int, sites bool) error {
	var or []string
	by := map[string]*abuseTally{}
	for _, a := range in {
		var conds []string
		for _, c := range a.did[t.name] {
			if a.kinds[c.key] != nil {
				conds = append(conds, c.cond)
			}
		}
		if len(conds) > 0 {
			by[a.client] = a
			or = append(or, "who = "+alb.SQLString(a.client)+" AND ("+strings.Join(conds, " OR ")+")")
		}
	}
	if len(or) == 0 {
		return nil
	}
	from, _ := e.abuseRows(t, s)
	evidence := strings.Join(or, "\n  OR ")
	if sites && t.format.Trace.URL != "" {
		if err := e.eachRow(ctx, from+`SELECT who, lower(regexp_extract(url, '^[a-zA-Z]+://([A-Za-z0-9.-]{1,253}|\[[0-9a-fA-F:.]{2,45}\])(:[0-9]{1,5})?([/?#]|$)', 1)) AS host, count(*) AS n
FROM r
WHERE `+evidence+`
GROUP BY 1, 2
HAVING host <> ''
QUALIFY row_number() OVER (PARTITION BY who ORDER BY n DESC, host) <= 200
ORDER BY n DESC, host`, nil, func(text func(string) string, num func(string) int64) {
			if a := by[text("who")]; a != nil {
				a.hosts[abusemail.Host(text("host"))] += num("n")
			}
		}); err != nil {
			return err
		}
	}
	// Two of each path for each reason, so that no one of them is all.
	return e.eachWho(ctx, from+`SELECT who, time, coalesce(method, ''), coalesce(path, ''), coalesce(url, ''), coalesce(ua, ''), coalesce(port, 0), what, nth
FROM (
  SELECT *, row_number() OVER (PARTITION BY who, what, path ORDER BY time) AS nth
  FROM (SELECT *, CASE WHEN attacking THEN 0 WHEN smuggle THEN 1 WHEN probe THEN 2 WHEN login AND denied THEN 3 WHEN blocked THEN 4 ELSE 5 END AS what
    FROM r
    WHERE `+evidence+`)
)
WHERE nth <= CASE WHEN what = 3 THEN 5 ELSE 2 END
QUALIFY row_number() OVER (PARTITION BY who ORDER BY what, nth, time) <= `+fmt.Sprint(3*per)+`
ORDER BY what, nth, time`, func(rows *sql.Rows) error {
		var at time.Time
		var who, method, path, url, ua string
		var port, what, nth int
		if err := rows.Scan(&who, &at, &method, &path, &url, &ua, &port, &what, &nth); err != nil {
			return err
		}
		a := by[who]
		if a == nil {
			return nil
		}
		l := abuseLine{first: what, nth: nth, Line: abusemail.Line{Time: at.UTC(), Port: port, What: strings.TrimSpace(verb(method) + " " + abusemail.Path(path))}}
		switch what {
		case 0:
			for _, h := range attacks.Hits(url, ua) {
				l.Why = strings.TrimPrefix(l.Why+"; "+abusemail.Attack(h), "; ")
			}
		case 1:
			l.Why = "request smuggling"
		case 3:
			l.Why = "failed login"
		case 4:
			l.Why = "blocked"
		}
		a.lines = append(a.lines, l)
		return nil
	})
}

// verb is a request's method, which its client can write as it likes.
func verb(s string) string {
	if len(s) > 12 || strings.ContainsFunc(s, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '-' }) {
		return ""
	}
	return s
}

// abuseFlows is what a network's log has of connections it turned away.
type abuseFlows struct {
	table           string
	n, ports, hosts int64
	first, last     sql.NullTime
}

func (f abuseFlows) says() string {
	s := fmt.Sprintf("to %d ports", f.ports)
	if f.ports == 1 {
		s = "to 1 port"
	}
	if f.hosts > 1 {
		s += fmt.Sprintf(" on %d addresses", f.hosts)
	}
	return s
}

// abuseConns is the query for the connections a network turned away, as r.
func abuseConns(t *tableSet, s abuseScope) string {
	c := flowLogs[strings.ToLower(t.format.Name)]
	src, who, _, where := s.rows(t.name, t.name, "{src}", "time")
	return c.fill().Replace(`WITH r AS MATERIALIZED (
  SELECT ` + who + ` AS who, time, CAST({dst} AS VARCHAR) AS dest, {dport} AS port, ` + c.sport + ` AS sport
  FROM ` + src + `
  WHERE ` + where + ` AND coalesce({stopped}, false) AND {started}` + s.rng + `
)
`)
}

// abuseFlows adds up the connections. The same ones are in the log of each
// network they pass: the one with the most has them all.
func (e *Engine) abuseFlows(ctx context.Context, t *tableSet, s abuseScope, g *abuseGathered) error {
	return e.eachWho(ctx, abuseConns(t, s)+"SELECT who, count(*), count(DISTINCT port), count(DISTINCT dest), min(time), max(time) FROM r GROUP BY who ORDER BY 2 DESC, 1 LIMIT "+fmt.Sprint(abuseMost),
		func(rows *sql.Rows) error {
			var who string
			f := abuseFlows{table: t.name}
			if err := rows.Scan(&who, &f.n, &f.ports, &f.hosts, &f.first, &f.last); err != nil {
				return err
			}
			if a := g.of(s, who); f.n > a.refused.n {
				a.refused = f
			}
			return nil
		})
}

// abusePorts finds the ports to show.
func (e *Engine) abusePorts(ctx context.Context, t *tableSet, s abuseScope, of []*abuseTally, most int) error {
	return e.eachRow(ctx, abuseConns(t, s)+`SELECT who, epoch_us(min(time)) AS at, port, coalesce(arg_min(sport, time), 0) AS sport, count(*) AS n
FROM r
WHERE port IS NOT NULL
GROUP BY who, port
QUALIFY row_number() OVER (PARTITION BY who ORDER BY n DESC, port) <= `+fmt.Sprint(most)+`
ORDER BY n DESC, port`, nil, func(text func(string) string, num func(string) int64) {
		i := slices.IndexFunc(of, func(a *abuseTally) bool { return a.client == text("who") })
		if i < 0 {
			return
		}
		l := abuseLine{first: 2, nth: 2, Line: abusemail.Line{Time: time.UnixMicro(num("at")).UTC(), Port: int(num("sport")), What: fmt.Sprintf("connection to port %d", num("port")), Why: "refused"}}
		if n := num("n"); n > 1 {
			l.Why = fmt.Sprintf("refused, the first of %d", n)
		}
		of[i].lines = append(of[i].lines, l)
	})
}

// abuseFound adds what GuardDuty or Security Hub blames the address for, by
// the types AWS gives them: their titles name what they were found on. A
// server of ours that contacted it is nothing it did.
func (e *Engine) abuseFound(ctx context.Context, t *tableSet, s abuseScope, g *abuseGathered) error {
	by, typ := "'GuardDuty'", "type"
	if t.format.Name == "securityhub" {
		by, typ = guardProduct, guardType
	}
	named := "remote_ips IS NOT NULL"
	if len(s.nets) == 0 {
		addrs := s.addrs
		for _, x := range s.since {
			addrs = append(addrs, x.addr)
		}
		named = "coalesce(list_has_any(remote_ips, [" + sqlStrings(addrs) + "]), false)"
	}
	src, who, _, where := s.rows(`(
  SELECT `+by+` AS found_by, `+typ+` AS type, coalesce(first_seen, time) AS first, coalesce(last_seen, time) AS last, unnest(list_distinct(remote_ips)) AS ip
  FROM (
    SELECT * FROM `+e.findingsOnce(t.format.Name, t.name)+`
    WHERE `+named+s.rng+`
    `+findingOnce+`
  )
  WHERE `+guardBlames+`
) AS f`, "", "ip", "last")
	return e.eachWho(ctx, "SELECT "+who+" AS who, found_by, type, count(*), min(first), max(last)\nFROM "+src+`
WHERE regexp_full_match(type, '[A-Za-z0-9]+:[A-Za-z0-9/.!&-]{1,100}') AND `+where+`
GROUP BY ALL
ORDER BY max(last) DESC, type
LIMIT `+fmt.Sprint(abuseMost), func(rows *sql.Rows) error {
		var who, by, typ string
		var n int64
		var first, last sql.NullTime
		if err := rows.Scan(&who, &by, &typ, &n, &first, &last); err != nil {
			return err
		}
		a := g.of(s, who)
		i := slices.IndexFunc(abuseFindings, func(f struct {
			re   *regexp.Regexp
			what string
		}) bool {
			return f.re.MatchString(typ)
		})
		if i < 0 {
			a.add("finding", n, n+1, first, last)
			if typ = by + " " + typ; !slices.Contains(a.other, typ) {
				a.other = append(a.other, typ)
			}
			return nil
		}
		a.add("finding AWS "+by+" reported it for "+abuseFindings[i].what, n, 1, first, last)
		return nil
	})
}

// cleanReported are the addresses an event says were reported, as it has
// them: with a space between, or "".
func cleanReported(s string) string {
	var out []string
	for _, a := range strings.Fields(s) {
		if addr, ok := parseClient(a); ok && !slices.Contains(out, addr) && len(out) < MaxAbuseClients {
			out = append(out, addr)
		}
	}
	return strings.Join(out, " ")
}

// ToAbuseIPDB is who a report went to that isn't a mail.
const ToAbuseIPDB = "AbuseIPDB"

// cleanReportedTo is who a report was sent to, an email address or
// ToAbuseIPDB, or "": also if it is about nothing.
func cleanReportedTo(s, reported string) string {
	if s == ToAbuseIPDB && reported != "" {
		return s
	}
	a, err := mail.ParseAddress(s)
	if reported == "" || err != nil || a.Name != "" || a.Address != s || len(s) > 254 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return ""
	}
	return s
}

// AbuseReported are the reports sent about an address that were noted on the
// timeline, the newest first.
func (e *Engine) AbuseReported(client string) []Event {
	addr, ok := parseClient(client)
	if !ok {
		return nil
	}
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	var out []Event
	for _, ev := range e.uiEvents {
		if slices.Contains(strings.Fields(ev.Reported), addr) {
			out = append(out, ev)
		}
	}
	slices.SortStableFunc(out, func(x, y Event) int { return y.t.Compare(x.t) })
	return out
}
