package engine

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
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

// AbuseRequest asks for the evidence on one address, From and To narrowing
// it ("" for all of the logs).
type AbuseRequest struct {
	Client string `json:"client"`
	From   string `json:"from"`
	To     string `json:"to"`
	// Sites names the hosts it asked for.
	Sites bool `json:"sites"`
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

// An abuseTally adds up what the logs have.
type abuseTally struct {
	kinds map[string]*abusemail.Kind
	says  map[string][]string // what a kind says of this one
	lines []abuseLine
	got   int64    // probes and attacks answered with something
	in    int64    // logins that worked, after many that didn't
	other []string // findings the report leaves out
	hosts map[string]int64
	ev    *abusemail.Evidence
}

type abuseLine struct {
	abusemail.Line
	first, nth int // the order to pick them in
}

func (a *abuseTally) add(key string, n int64, first, last sql.NullTime, says ...string) {
	if n == 0 || !first.Valid || !last.Valid {
		return
	}
	k := a.kinds[key]
	if k == nil {
		k = &abusemail.Kind{Key: key, First: first.Time.UTC(), Last: last.Time.UTC()}
		a.kinds[key] = k
	}
	k.Count += n
	if t := first.Time.UTC(); t.Before(k.First) {
		k.First = t
	}
	if t := last.Time.UTC(); t.After(k.Last) {
		k.Last = t
	}
	for _, s := range says {
		for _, s := range strings.Split(s, ", ") {
			if s != "" && !slices.Contains(a.says[key], s) {
				a.says[key] = append(a.says[key], s)
			}
		}
	}
}

// AbuseEvidence gathers what a report on an address says.
func (e *Engine) AbuseEvidence(ctx context.Context, req AbuseRequest) (*abusemail.Evidence, error) {
	req.Client = strings.TrimSpace(req.Client)
	if len(req.Client) > 256 || len(req.From) > 64 || len(req.To) > 64 {
		return nil, errors.New("the client or the time is too long")
	}
	if e.hide.Load().Addresses() || redact.StoredRe.MatchString(req.Client) {
		return nil, errAbuseHidden
	}
	addr, ok := parseClient(req.Client)
	if !ok {
		return nil, errors.New("give an IP address, such as 203.0.113.7 or 2001:db8::1")
	}
	var from, to time.Time
	if req.From != "" || req.To != "" {
		var err error
		if from, err = ParseTime(req.From); err != nil {
			return nil, err
		}
		if to, err = ParseTime(req.To); err != nil {
			return nil, err
		}
		if !to.After(from) {
			return nil, errors.New("the range ends before it starts")
		}
	}
	inRange := ""
	if !from.IsZero() {
		inRange = " AND time >= " + tsLiteral(from) + " AND time < " + tsLiteral(to)
	}

	a := &abuseTally{kinds: map[string]*abusemail.Kind{}, says: map[string][]string{}, hosts: map[string]int64{},
		ev: &abusemail.Evidence{Client: addr, Kinds: []abusemail.Kind{}, Lines: []abusemail.Line{}}}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}
	tables := slices.Clone(e.tablesNow())
	// The WAF's log last: most of what it has, another log has as well.
	slices.SortStableFunc(tables, func(x, y *tableSet) int {
		return cmp.Compare(b2i(x.format.Name == "waf"), b2i(y.format.Name == "waf"))
	})
	var refused []abuseFlows
	for _, t := range tables {
		var err error
		name := strings.ToLower(t.format.Name)
		_, flows := flowLogs[name]
		switch tr := t.format.Trace; {
		case flows:
			var f abuseFlows
			if f, err = e.abuseFlows(ctx, t, addr, inRange); err == nil && f.n > 0 {
				refused = append(refused, f)
			}
		case name == "cloudtrail":
			var n int64
			var first, last sql.NullTime
			err = e.db.QueryRowContext(ctx, "SELECT count(*), min(time), max(time) FROM "+t.name+" WHERE sourceipaddress = "+alb.SQLString(addr)+
				" AND coalesce("+trailSignIn+" = 'Failure', false)"+inRange).Scan(&n, &first, &last)
			if n >= abuseSignIns {
				a.add("signins", n, first, last)
			}
		case hasFindings(t.format.Name):
			err = e.abuseFound(ctx, t, addr, inRange, a)
		case tr != nil && tr.Client != "" && (t.format.Dash != nil && t.format.Dash.Path != "" || name == "waf"):
			err = e.abuseRequests(ctx, t, addr, inRange, req.Sites, a)
		}
		if err != nil {
			return nil, fail(err)
		}
	}
	// The same connections are in the log of each network they pass: the
	// one with the most has them all.
	if len(refused) > 0 {
		f := slices.MaxFunc(refused, func(x, y abuseFlows) int { return cmp.Compare(x.n, y.n) })
		a.add("refused", f.n, f.first, f.last, f.says())
		a.lines = append(a.lines, f.lines...)
	}
	return e.abuseReport(a)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// abuseReport puts what was found in the order of the report.
func (e *Engine) abuseReport(a *abuseTally) (*abusemail.Evidence, error) {
	ev := a.ev
	if k := a.kinds["blocked"]; k != nil && len(a.kinds) == 1 && k.Count < abuseBlocks {
		delete(a.kinds, "blocked")
	}
	if len(a.kinds) == 0 && len(a.other) > 0 {
		return nil, fmt.Errorf("%w. AWS blames it for %s, which a report leaves out: it tells of what may have been got at here", ErrNoAbuse, strings.Join(a.other, ", "))
	}
	if len(a.kinds) == 0 {
		return nil, ErrNoAbuse
	}
	for _, k := range abuseKinds {
		got := a.kinds[k.key]
		if got == nil {
			continue
		}
		got.What = strings.Replace(k.what, "{}", strings.Join(a.says[k.key], ", "), 1)
		ev.Kinds = append(ev.Kinds, *got)
	}
	for key, k := range a.kinds {
		if strings.HasPrefix(key, "finding ") {
			k.Key = "finding"
			ev.Kinds = append(ev.Kinds, *k)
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
	for _, l := range a.lines[:min(len(a.lines), abuseLines)] {
		ev.Lines = append(ev.Lines, l.Line)
	}
	slices.SortStableFunc(ev.Lines, func(x, y abusemail.Line) int { return x.Time.Compare(y.Time) })
	hosts := make([]string, 0, len(a.hosts))
	for h := range a.hosts {
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(x, y string) int { return cmp.Or(cmp.Compare(a.hosts[y], a.hosts[x]), cmp.Compare(x, y)) })
	ev.Sites = hosts[:min(len(hosts), 3)]
	e.abuseNotes(a)
	return ev, nil
}

// abuseNotes are for the person who sends the report.
func (e *Engine) abuseNotes(a *abuseTally) {
	ev := a.ev
	note := func(format string, args ...any) { ev.Notes = append(ev.Notes, fmt.Sprintf(format, args...)) }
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
	if l, err := e.allowList(); err == nil && l != nil && l.Covers(ev.Client, e.allowLookup()) > 0 {
		note("This address is on your allowlist: somebody here knows it.")
	}
	if r := e.ranges(); r != nil {
		if c := r.Crawler(ev.Client); c != "" {
			note("This is one of the addresses %s publishes for its own crawler.", c)
		}
		if r.Tor(ev.Client) {
			note("This is a Tor exit: many people's traffic leaves there, and who runs it can't tell whose this was.")
		}
		if c := r.Cloud(ev.Client); c != "" {
			note("This is an address of %s. Clouds hand addresses on, so the times in the report matter, and it is best sent soon.", c)
		}
	}
	if age := time.Since(ev.Last); age > abuseOld {
		note("The newest of this is %d days old. Networks seldom look into what is older than a few days.", int(age.Hours()/24))
	}
}

func count(n int64) string { return fmt.Sprint(n) }

// abuseRequests adds what a log of requests has.
func (e *Engine) abuseRequests(ctx context.Context, t *tableSet, addr, inRange string, sites bool, a *abuseTally) error {
	tr, spec, waf := t.format.Trace, t.format.Dash, false
	if spec == nil { // the WAF's
		spec, waf = &logformat.Dash{Path: "uri", Status: "CAST(NULL AS INTEGER)", UserAgent: tr.UserAgent, Client: tr.Client}, true
	}
	// Another log has the same requests: here, only what was blocked.
	only := waf && a.ev.Requests > 0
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
	trap := e.trapSQL()
	fake := "CAST(NULL AS VARCHAR)"
	if e.crawlers() {
		fake = "CASE WHEN claim IS NOT NULL THEN fake_bot(claim, " + alb.SQLString(addr) + ") END"
	}
	blocked := "false"
	if waf {
		blocked = "coalesce(action = 'BLOCK', false)"
	}
	lit := func(v string) string { return alb.SQLString(v) }
	fields := strings.NewReplacer("{client}", spec.Client, "{status}", spec.Status, "{raw_path}", spec.Path,
		"{ua}", has(spec.UserAgent, "CAST(NULL AS VARCHAR)"), "{url}", urlSQL(tr, spec))
	from := fields.Replace(`WITH r AS MATERIALIZED (
  SELECT *, ` + fake + ` AS fake, attack IS NOT NULL AS attacking
  FROM (
    SELECT time, CAST(` + has(tr.Method, "NULL") + ` AS VARCHAR) AS method, CAST({raw_path} AS VARCHAR) AS path, CAST({url} AS VARCHAR) AS url, CAST({ua} AS VARCHAR) AS ua,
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
    FROM ` + t.name + `
    WHERE ` + clientMatch(&logformat.Peers{Columns: []string{tr.Client}}, addr, lit) + inRange + `
  )
)
`)
	type tally struct {
		n           int64
		first, last sql.NullTime
	}
	conds := []struct{ key, cond string }{
		{"attacks", "attacking"}, {"probes", "probe"}, {"logins", "login AND denied"}, {"tool", "tool IS NOT NULL"},
		{"fake", "fake IS NOT NULL"}, {"smuggling", "smuggle"}, {"blocked", "blocked"},
	}
	var all, peak, got, went int64
	var first, last sql.NullTime
	var kinds, tool, pretends sql.NullString
	cols := []string{"count(*)", "min(time)", "max(time)", "(SELECT max(n) FROM (SELECT count(*) AS n FROM r GROUP BY time_bucket(INTERVAL '1 minute', time)))",
		"count(*) FILTER (WHERE (probe OR attacking) AND got)", "count(*) FILTER (WHERE login AND went)",
		"array_to_string(list_sort(list_distinct(flatten(list(string_split(attack, ', ')) FILTER (WHERE attacking)))), ', ')",
		"string_agg(DISTINCT tool, ', ')", "string_agg(DISTINCT fake, ', ')"}
	var peaked sql.NullInt64
	dest := []any{&all, &first, &last, &peaked, &got, &went, &kinds, &tool, &pretends}
	tallies := make([]tally, len(conds))
	for i, c := range conds {
		cols = append(cols, "count(*) FILTER (WHERE "+c.cond+")", "min(time) FILTER (WHERE "+c.cond+")", "max(time) FILTER (WHERE "+c.cond+")")
		dest = append(dest, &tallies[i].n, &tallies[i].first, &tallies[i].last)
	}
	if err := e.db.QueryRowContext(ctx, from+"SELECT "+strings.Join(cols, ", ")+" FROM r").Scan(dest...); err != nil {
		return err
	}
	peak = peaked.Int64
	if all == 0 {
		return nil
	}
	var evidence []string
	for i, c := range conds {
		k := tallies[i]
		says := ""
		switch c.key {
		case "attacks":
			says = kinds.String
		case "tool":
			says = tool.String
		case "fake":
			says = pretends.String
		case "logins":
			if k.n < minLoginFails {
				continue
			}
			a.in += went
		}
		if k.n == 0 || only && c.key != "blocked" {
			continue
		}
		a.add(c.key, k.n, k.first, k.last, says)
		evidence = append(evidence, c.cond)
	}
	// One or two leftovers asked for are no search for a way in, unless
	// there is more.
	if k := a.kinds["probes"]; k != nil && k.Count < minProbes && len(a.kinds) == 1 {
		delete(a.kinds, "probes")
		evidence = nil
	}
	if !only {
		a.ev.Requests += all
		a.ev.Peak = max(a.ev.Peak, peak)
		a.got += got
		if peak >= floodPeak {
			a.add("flood", all, first, last)
			evidence = append(evidence, "true")
		}
	}
	if len(evidence) == 0 || only {
		return nil
	}
	if sites && tr.URL != "" {
		if err := e.eachRow(ctx, from+`SELECT lower(regexp_extract(url, '^[a-zA-Z]+://([A-Za-z0-9.-]{1,253}|\[[0-9a-fA-F:.]{2,45}\])(:[0-9]{1,5})?([/?#]|$)', 1)) AS host, count(*) AS n
FROM r
WHERE `+strings.Join(evidence, " OR ")+`
GROUP BY 1
HAVING host <> ''
ORDER BY n DESC, host
LIMIT 200`, nil, func(text func(string) string, num func(string) int64) {
			a.hosts[abusemail.Host(text("host"))] += num("n")
		}); err != nil {
			return err
		}
	}
	// Two of each path for each reason, so that no one of them is all.
	rows, err := e.db.QueryContext(ctx, from+`SELECT time, coalesce(method, ''), coalesce(path, ''), coalesce(url, ''), coalesce(ua, ''), coalesce(port, 0), what, nth
FROM (
  SELECT *, row_number() OVER (PARTITION BY what, path ORDER BY time) AS nth
  FROM (SELECT *, CASE WHEN attacking THEN 0 WHEN smuggle THEN 1 WHEN probe THEN 2 WHEN login AND denied THEN 3 WHEN blocked THEN 4 ELSE 5 END AS what
    FROM r
    WHERE `+strings.Join(evidence, " OR ")+`)
)
WHERE nth <= CASE WHEN what = 3 THEN 5 ELSE 2 END
ORDER BY what, nth, time
LIMIT `+fmt.Sprint(3*abuseLines))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var method, path, url, ua string
		var port, what, nth int
		if err := rows.Scan(&at, &method, &path, &url, &ua, &port, &what, &nth); err != nil {
			return err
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
	}
	return rows.Err()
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
	n, ports, hosts int64
	first, last     sql.NullTime
	lines           []abuseLine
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

func (e *Engine) abuseFlows(ctx context.Context, t *tableSet, addr, inRange string) (f abuseFlows, err error) {
	c := flowLogs[strings.ToLower(t.format.Name)]
	from := c.fill().Replace(`WITH r AS MATERIALIZED (
  SELECT time, CAST({dst} AS VARCHAR) AS dest, {dport} AS port, ` + c.sport + ` AS sport
  FROM ` + t.name + `
  WHERE lower(CAST({src} AS VARCHAR)) = ` + alb.SQLString(addr) + ` AND coalesce({stopped}, false) AND {started}` + inRange + `
)
`)
	if err = e.db.QueryRowContext(ctx, from+"SELECT count(*), count(DISTINCT port), count(DISTINCT dest), min(time), max(time) FROM r").
		Scan(&f.n, &f.ports, &f.hosts, &f.first, &f.last); err != nil {
		return f, err
	}
	if f.n < scanMany {
		f.n = 0
		return f, nil
	}
	err = e.eachRow(ctx, from+`SELECT epoch_us(min(time)) AS at, port, coalesce(arg_min(sport, time), 0) AS sport, count(*) AS n
FROM r
WHERE port IS NOT NULL
GROUP BY port
ORDER BY n DESC, port
LIMIT `+fmt.Sprint(abusePorts), nil, func(_ func(string) string, num func(string) int64) {
		l := abuseLine{first: 2, nth: 2, Line: abusemail.Line{Time: time.UnixMicro(num("at")).UTC(), Port: int(num("sport")), What: fmt.Sprintf("connection to port %d", num("port")), Why: "refused"}}
		if n := num("n"); n > 1 {
			l.Why = fmt.Sprintf("refused, the first of %d", n)
		}
		f.lines = append(f.lines, l)
	})
	return f, err
}

// abuseFound adds what GuardDuty or Security Hub blames the address for, by
// the types AWS gives them: their titles name what they were found on. A
// server of ours that contacted it is nothing it did.
func (e *Engine) abuseFound(ctx context.Context, t *tableSet, addr, inRange string, a *abuseTally) error {
	by, typ := "'GuardDuty'", "type"
	if t.format.Name == "securityhub" {
		by, typ = guardProduct, guardType
	}
	rows, err := e.db.QueryContext(ctx, `SELECT found_by, type, count(*), min(first), max(last)
FROM (
  SELECT `+by+` AS found_by, `+typ+` AS type, coalesce(first_seen, time) AS first, coalesce(last_seen, time) AS last
  FROM (
    SELECT * FROM `+e.findingsOnce(t.format.Name, t.name)+`
    WHERE coalesce(list_contains(remote_ips, `+alb.SQLString(addr)+`), false)`+inRange+`
    `+findingOnce+`
  )
  WHERE `+guardBlames+`
)
WHERE regexp_full_match(type, '[A-Za-z0-9]+:[A-Za-z0-9/.!&-]{1,100}')
GROUP BY 1, 2
ORDER BY 5 DESC, 2
LIMIT 50`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var by, typ string
		var n int64
		var first, last sql.NullTime
		if err := rows.Scan(&by, &typ, &n, &first, &last); err != nil {
			return err
		}
		i := slices.IndexFunc(abuseFindings, func(f struct {
			re   *regexp.Regexp
			what string
		}) bool {
			return f.re.MatchString(typ)
		})
		if i < 0 {
			if typ = by + " " + typ; !slices.Contains(a.other, typ) {
				a.other = append(a.other, typ)
			}
			continue
		}
		what := "AWS " + by + " reported it for " + abuseFindings[i].what
		a.add("finding "+what, n, first, last)
		if k := a.kinds["finding "+what]; k != nil {
			k.What = what
		}
	}
	return rows.Err()
}

// cleanReported is an address as an event has it, or "".
func cleanReported(s string) string {
	addr, ok := parseClient(s)
	if !ok {
		return ""
	}
	return addr
}

// AbuseReported are the reports sent about an address that were noted on the
// timeline, the newest first.
func (e *Engine) AbuseReported(client string) []Event {
	client = cleanReported(client)
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	var out []Event
	for _, ev := range e.uiEvents {
		if client != "" && ev.Reported == client {
			out = append(out, ev)
		}
	}
	slices.SortStableFunc(out, func(x, y Event) int { return y.t.Compare(x.t) })
	return out
}
