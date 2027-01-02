package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// A backtest replays alert rules (--alert, and each --slo's fast and slow
// burn) over the logs already loaded, as --follow would have checked them
// while the logs came in: once a minute of logs, each rule over its window
// up to then, with the same minimum of requests and the same quiet time.
// It says when each would have fired, for how long, and how often.
//
// Where it differs from a live check:
//   - checks fall on whole minutes of the logs' own time, not when files
//     arrive, and a minute with no new logs repeats the last measurement,
//     as a live check that finds nothing new does;
//   - percentiles come from a histogram in 2% steps, so are within 1%;
//   - an anomaly rule is checked once every 5 minutes, as each bucket of
//     logs closes (that's when its figures change);
//   - stale fires once a gap between log entries passes its threshold, up
//     to the newest entry;
//   - cost and the rules that tell of new things (suspects, newpaths,
//     walking, unhidden, …) are checked once per window, end to end, rather than once a minute over overlapping windows; the last
//     cost window ends with the logs.

var (
	// ErrBacktestTable is returned when there are no logs to test rules on.
	ErrBacktestTable = errors.New("alert rules are tested on HTTP logs (" + logformat.HTTPLogs + ")")
	// ErrBacktestCostTable is returned when there are no logs with a cost
	// estimate to test a cost rule on.
	ErrBacktestCostTable = errors.New("cost rules are tested on " + CostLogs + " logs")
	// ErrBacktestRange: the stretch to replay ends before it starts.
	ErrBacktestRange = errors.New("the stretch to test over ends before it starts")
)

const (
	maxBacktestRule     = 800
	maxBacktestEpisodes = 200
	// maxBacktestSpan: at most this much of the newest logs is replayed.
	maxBacktestSpan = 366 * 24 * time.Hour
	// maxSuspectChecks caps a suspects rule's checks (one query each); past
	// it, only the newest windows are replayed.
	maxSuspectChecks = 3000
	// maxCostChecks does the same for a cost rule, whose checks are each a
	// cost estimate: 30 days of hour windows.
	maxCostChecks = 720

	// The latency histogram: bin 0 holds anything under histBase seconds,
	// bin b ≥ 1 [histBase·histRatio^(b-1), histBase·histRatio^b).
	histBase  = 0.0001
	histRatio = 1.02
	histBins  = 1100
)

// BacktestOptions say what to replay.
type BacktestOptions struct {
	Table string // "" for every table with a dashboard
	// From and To: the stretch of logs to replay; zero for all of them.
	From, To time.Time
}

// A Backtest is how one rule would have done on one table's logs.
type Backtest struct {
	Rule  string `json:"rule"`
	Table string `json:"table"`
	// From and To: the logs replayed (RFC 3339).
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Checks: how many times it was checked, every EverySeconds; Unknown, of
	// those, the ones that couldn't judge (the rule stayed as it was), and
	// UnknownWhy, why.
	Checks       int    `json:"checks"`
	EverySeconds int    `json:"every_seconds"`
	Unknown      int    `json:"unknown"`
	UnknownWhy   string `json:"unknown_why,omitempty"`
	// Fired: how many times it would have started firing; FiringSeconds, for
	// how long in all.
	Fired         int     `json:"fired"`
	FiringSeconds float64 `json:"firing_seconds"`
	// Again: for suspects, newpaths and other rules that tell of new
	// things, the times it would have told of more while already firing.
	Again int `json:"again,omitempty"`
	// Silenced: of the times it fired, those that started in a maintenance
	// window (--maintenance), so would not have been sent.
	Silenced int `json:"silenced,omitempty"`
	// Episodes: each time it fired, oldest first (End "" if still firing at
	// the end); at most maxBacktestEpisodes, the newest. More counts the
	// earlier ones left out.
	Episodes []AlertEpisode `json:"episodes"`
	More     int            `json:"more,omitempty"`
	// Worst: the worst it measured, and when; how close it came, if it
	// never fired.
	Worst   string `json:"worst,omitempty"`
	WorstAt string `json:"worst_at,omitempty"`
	// Note says how it was measured where that isn't as a live check does.
	Note  string `json:"note,omitempty"`
	Error string `json:"error,omitempty"`
}

// ParseBacktestRule reads a rule to test: an alert rule as --alert takes
// it, or an objective as --slo does, whose fast and slow burns are tested.
func (e *Engine) ParseBacktestRule(s string) ([]AlertRule, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return nil, errors.New("give a rule to test: 5xx>2%, say, /checkout p95>500ms, or an objective such as availability=99.9%")
	case len(s) > maxBacktestRule:
		return nil, fmt.Errorf("a rule is at most %d bytes", maxBacktestRule)
	}
	if _, _, err := cutRoute(s, "rule"); err != nil {
		return nil, err
	}
	var rules []AlertRule
	if securityRe.MatchString(s) {
		var err error
		if rules, err = e.parseSecurityTest(s); err != nil {
			return nil, err
		}
	} else if objectiveRe.MatchString(s) {
		o, err := ParseSLO(s)
		if err != nil {
			return nil, err
		}
		rules = BurnRules([]SLO{o})
	} else {
		r, err := ParseAlertRule(s)
		if err != nil {
			return nil, err
		}
		rules = []AlertRule{r}
	}
	if err := e.checkBacktestRules(rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// objectiveRe finds an objective in what may be one, or a rule: the part of
// the logs either is for has an = too.
var objectiveRe = regexp.MustCompile(`(?i)(?:^|\s)(?:availability|latency)\s*=`)

// ruleRoute is the route a rule (or its objective) is for, "" for all.
func (r AlertRule) ruleRoute() string {
	if r.slo != nil {
		return r.slo.Route
	}
	return r.Route
}

func (e *Engine) checkBacktestRules(rules []AlertRule) error {
	for _, r := range rules {
		if route := r.ruleRoute(); route != "" {
			if err := checkRuleRoute(route, e.opts.Routes, e.HidePaths()); err != nil {
				return err
			}
		}
	}
	return e.checkRuleParts(rules)
}

// Backtest replays rules over the logs: each rule on each table with a
// dashboard (o.Table's alone, if given), in that order; a cost rule, on
// each table with a cost estimate. A rule that can't be tested on a table
// says why in its Error.
func (e *Engine) Backtest(ctx context.Context, rules []AlertRule, o BacktestOptions) ([]Backtest, error) {
	if len(rules) == 0 {
		return nil, errors.New("no rule to test")
	}
	if err := e.checkBacktestRules(rules); err != nil {
		return nil, err
	}
	if !o.From.IsZero() && !o.To.IsZero() && !o.To.After(o.From) {
		return nil, ErrBacktestRange
	}
	var costRules, others bool
	for _, r := range rules {
		if r.Metric == "cost" {
			costRules = true
		} else {
			others = true
		}
	}
	// takes is the rules t is tested on.
	takes := func(t *tableSet) []AlertRule {
		var out []AlertRule
		for _, r := range rules {
			// A table asked for by name is tested on whatever is in it.
			if r.watches(t) && (o.Table != "" || e.ruleIn(ctx, r, t)) {
				out = append(out, r)
			}
		}
		return out
	}
	var tables []*tableSet
	var costTables bool
	for _, t := range e.tablesNow() {
		if (o.Table == "" || t.name == o.Table) && len(takes(t)) > 0 {
			tables = append(tables, t)
			costTables = costTables || costable(t)
		}
	}
	noTable := ErrBacktestTable
	if !others || len(tables) > 0 {
		noTable = ErrBacktestCostTable
	}
	if len(tables) == 0 && others {
		if err := noBacktestTable(rules, e.tablesNow(), o.Table); err != nil {
			return nil, err
		}
	}
	if len(tables) == 0 || costRules && !costTables {
		if o.Table != "" {
			return nil, fmt.Errorf("%w; %s isn't one", noTable, o.Table)
		}
		return nil, fmt.Errorf("%w, and none are loaded", noTable)
	}
	var out []Backtest
	for _, t := range tables {
		res, err := e.backtestTable(ctx, t, takes(t), o)
		if err != nil {
			return nil, err
		}
		out = append(out, res...)
	}
	return out, nil
}

// btRun is the replay of every rule on one table.
type btRun struct {
	e     *Engine
	t     *tableSet
	rules []AlertRule
	quiet time.Duration
	// first: the table's first log entry; [from, to): the logs replayed.
	first, from, to time.Time
	// lookback: how much before from the windows reach.
	lookback time.Duration
	series   map[DashboardFilter]*minuteSeries // by route or part of the logs
	// thresholds: per route or part of the logs, the latency objectives'.
	thresholds map[DashboardFilter][]float64
}

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (e *Engine) backtestTable(ctx context.Context, t *tableSet, rules []AlertRule, o BacktestOptions) ([]Backtest, error) {
	out := make([]Backtest, len(rules))
	for i, r := range rules {
		out[i] = Backtest{Rule: r.Text, Table: t.name, EverySeconds: 60, Episodes: []AlertEpisode{}}
	}
	fail := func(msg string) []Backtest {
		for i := range out {
			out[i].Error = msg
		}
		return out
	}
	var lo, hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil {
		return nil, err
	}
	if lo == nil || hi == nil {
		return fail("no logs"), nil
	}
	b := &btRun{e: e, t: t, rules: rules, quiet: e.opts.AlertQuiet, first: lo.UTC(), series: map[DashboardFilter]*minuteSeries{}, thresholds: map[DashboardFilter][]float64{}}
	b.from, b.to = b.first, hi.UTC().Add(time.Microsecond)
	if !o.From.IsZero() && o.From.After(b.from) {
		b.from = o.From.UTC()
	}
	if !o.To.IsZero() && o.To.Before(b.to) {
		b.to = o.To.UTC()
	}
	var notes []string
	if b.to.Sub(b.from) > maxBacktestSpan {
		b.from = b.to.Add(-maxBacktestSpan)
		notes = append(notes, "over the newest 366 days of logs")
	}
	if !b.to.After(b.from) {
		return fail("no logs in that stretch"), nil
	}
	for i := range out {
		out[i].From, out[i].To = rfc(b.from), rfc(b.to.Add(-time.Microsecond))
	}
	// What the minute series must hold: every rule's window back from the
	// start, and each latency objective's threshold.
	for _, r := range rules {
		switch {
		case r.slo != nil:
			b.lookback = max(b.lookback, burnAlerts[r.burn].Long)
			if r.slo.Kind == "latency" && r.slo.Logs == "" {
				k := r.about()
				b.thresholds[k] = append(b.thresholds[k], r.slo.Threshold)
			}
		case r.Metric != "stale" && !r.tellsNew() && r.Metric != "anomaly" && r.Metric != "cost":
			b.lookback = max(b.lookback, r.Window)
		}
	}
	// Every request a minute, for the rules that count them.
	var all *minuteSeries
	for _, r := range rules {
		if r.slo != nil || !r.tellsNew() && r.Metric != "cost" {
			var err error
			if all, err = b.minutes(ctx, DashboardFilter{}); err != nil {
				return nil, err
			}
			break
		}
	}
	// Percentile rules are replayed together, a pass over the histogram of
	// each route or part of the logs.
	pct := map[DashboardFilter][]int{}
	for i, r := range rules {
		res := &out[i]
		res.Note = strings.Join(notes, "; ")
		var err error
		switch {
		case e.ruleLists(r) != nil:
			err = e.ruleLists(r)
		case r.Metric == "suspects":
			err = b.replaySuspects(ctx, r, res)
		case r.Metric == "newpaths":
			err = b.replayNewPaths(ctx, r, res)
		case r.Metric == "unhidden":
			err = b.replayUnhidden(ctx, r, res)
		case caughtRules[r.Metric] != nil:
			err = b.replayCaught(ctx, r, res)
		case r.Metric == "findings" || r.Metric == "newerrors":
			err = b.replayBoardFresh(ctx, r, res)
		case r.Metric == "cost":
			err = b.replayCost(ctx, r, res)
		case r.Metric == "anomaly":
			err = b.replayAnomaly(ctx, r, all, res)
		case r.Metric == "stale":
			var ms *minuteSeries
			if ms, err = b.minutes(ctx, r.about()); err == nil {
				b.replayStale(r, ms, res)
			}
		case r.slo != nil:
			var ms *minuteSeries
			if ms, err = b.minutes(ctx, r.about()); err == nil {
				b.replayBurn(r, ms, all, res)
			}
		case r.Metric == "p50" || r.Metric == "p95" || r.Metric == "p99":
			pct[r.about()] = append(pct[r.about()], i)
			addNote(res, "percentiles within 1%")
		default:
			var ms *minuteSeries
			if ms, err = b.minutes(ctx, r.about()); err == nil {
				b.replayCounts(r, ms, all, res)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			res.Error = err.Error()
		}
	}
	for about, idx := range pct {
		ms, err := b.minutes(ctx, about)
		if err == nil {
			err = b.replayPercentiles(ctx, about, rules, idx, ms, all, out)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			for _, i := range idx {
				out[i].Error = err.Error()
			}
		}
	}
	for i := range out {
		if out[i].Unknown > 0 && out[i].UnknownWhy == "" {
			out[i].UnknownWhy = "too few requests"
			if o := rules[i].slo; o != nil {
				unit, _, _ := o.words()
				out[i].UnknownWhy = "too few " + unit
			} else if b := boardRules[rules[i].Kind]; b != nil {
				out[i].UnknownWhy = "too few " + b.unit
				if m := b.metric(rules[i].Metric); m == nil {
					out[i].UnknownWhy = "too few " + b.latMany
				} else if m.of != "" {
					out[i].UnknownWhy = "too few " + m.ofMany
				}
			}
		}
	}
	return out, nil
}

// tellsNew says whether a rule tells of new things, rather than measures
// a figure.
func (r AlertRule) tellsNew() bool {
	switch r.Metric {
	case "suspects", "newpaths", "unhidden", "findings", "newerrors":
		return true
	}
	return caughtRules[r.Metric] != nil
}

func addNote(res *Backtest, s string) {
	if res.Note != "" {
		res.Note += "; "
	}
	res.Note += s
}

// ---- minute series ---------------------------------------------------------

// minuteSeries holds one route's figures, or those of every request, a
// minute at a time, as running totals: n[i] is the requests in the
// minutes before start+i.
type minuteSeries struct {
	start              int64 // index 0's minute, counted from the Unix epoch
	n, s5, s4, ok, nst []int64
	logins, loginFails []int64 // login attempts, and the failed ones
	// bad: per latency objective's threshold, timed requests slower.
	bad map[float64][]int64
	// lo and hi: each minute's first and last log entry, µs from the epoch
	// (0 for none).
	lo, hi []int64
	// boardOf and boardHits: for the rules with a Kind, by their text (or
	// their objective's), the rows a share is of and those the rule watches.
	boardOf, boardHits map[string][]int64
}

// runningTotals turns counts into the totals before each.
func runningTotals(v []int64) []int64 {
	p := make([]int64, len(v)+1)
	for i, x := range v {
		p[i+1] = p[i] + x
	}
	return p
}

func unixMinute(t time.Time) int64 { return floorDiv(t.UnixMicro(), 60e6) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

func minuteTime(m int64) time.Time { return time.Unix(m*60, 0).UTC() }

// sum is p's total over the minutes [a, b).
func (m *minuteSeries) sum(p []int64, a, b int64) int64 {
	clamp := func(x int64) int64 { return min(max(x-m.start, 0), int64(len(p)-1)) }
	return p[clamp(b)] - p[clamp(a)]
}

// has says whether minute x has logs.
func (m *minuteSeries) has(x int64) bool { return m.sum(m.n, x, x+1) > 0 }

// minutes reads the minute series of the requests about picks (a route's,
// one load balancer's; all of them when it is empty), once. A board's holds
// the counts of each rule for the same.
func (b *btRun) minutes(ctx context.Context, about DashboardFilter) (*minuteSeries, error) {
	if ms := b.series[about]; ms != nil {
		return ms, nil
	}
	if b.t.format.Dash == nil {
		ms, err := b.boardMinutes(ctx, about)
		if err == nil {
			b.series[about] = ms
		}
		return ms, err
	}
	spec := b.t.format.Dash
	from := b.from.Add(-b.lookback)
	if from.Before(b.first) {
		from = b.first
	}
	ms := &minuteSeries{start: unixMinute(from), bad: map[float64][]int64{}}
	last := unixMinute(b.to.Add(-time.Microsecond))
	size := last - ms.start + 1
	thr := b.thresholds[about]
	cols := []string{"epoch_ms(time) // 60000", "count(*)", "count(*) FILTER (WHERE ({status}) >= 500)",
		"count(*) FILTER (WHERE ({status}) BETWEEN 400 AND 499)", "count(*) FILTER (WHERE ({lat}) >= 0)",
		"count(*) FILTER (WHERE ({status}) IS NOT NULL)", "{logins}"}
	for _, x := range thr {
		cols = append(cols, "count(*) FILTER (WHERE ({lat}) >= 0 AND ({lat}) > "+strconv.FormatFloat(x, 'f', -1, 64)+")")
	}
	cols = append(cols, "epoch_us(min(time))", "epoch_us(max(time))")
	// The rule may have come in a request: what it names is bound.
	var args sqlArgs
	conds, err := b.e.filterConds(spec, nil, b.t.name, about, args.bind)
	if err != nil {
		return nil, err
	}
	where := strings.Join(append([]string{"time >= " + tsLiteral(from), "time < " + tsLiteral(b.to)}, conds...), " AND ")
	q := strings.NewReplacer("{t}", b.t.name, "{status}", spec.Status, "{lat}", spec.Latency).Replace("SELECT "+strings.Join(cols, ", ")+"\nFROM {t}") +
		"\nWHERE " + where + "\nGROUP BY 1 ORDER BY 1"
	// Last, so nothing the login paths bring in is read as a placeholder.
	q = strings.Replace(q, "{logins}", b.e.loginCountsSQL(b.t), 1)
	raw := make([][]int64, 7+len(thr))
	for i := range raw {
		raw[i] = make([]int64, size)
	}
	ms.lo, ms.hi = make([]int64, size), make([]int64, size)
	rows, err := b.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	vals := make([]int64, 1+len(raw)+2)
	dest := make([]any, len(vals))
	for i := range dest {
		dest[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		i := vals[0] - ms.start
		if i < 0 || i >= size {
			continue
		}
		for k := range raw {
			raw[k][i] = vals[1+k]
		}
		ms.lo[i], ms.hi[i] = vals[1+len(raw)], vals[2+len(raw)]
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ms.n, ms.s5, ms.s4, ms.ok, ms.nst = runningTotals(raw[0]), runningTotals(raw[1]), runningTotals(raw[2]), runningTotals(raw[3]), runningTotals(raw[4])
	ms.logins, ms.loginFails = runningTotals(raw[5]), runningTotals(raw[6])
	for k, x := range thr {
		ms.bad[x] = runningTotals(raw[7+k])
	}
	b.series[about] = ms
	return ms, nil
}

// checks is the first and last minute a rule over w is checked at: a check
// at minute s covers the minutes [s-w, s), so the first one has a whole
// window of logs before it, and the last follows the newest.
func (b *btRun) checks(w time.Duration) (s0, s1 int64) {
	s0 = max(unixMinute(b.from)+1, unixMinute(b.first)+int64(w/time.Minute))
	s1 = unixMinute(b.to.Add(-time.Microsecond)) + 1
	return s0, s1
}

func tooShort(res *Backtest, w time.Duration) {
	res.Error = "the logs replayed are shorter than its " + fmtWindow(w) + " window"
}

// ---- replaying a rule ---------------------------------------------------

// A measurement is one check's value.
type measurement struct {
	v    float64
	text string
	ok   bool
}

// btState keeps a rule's state through a replay, as checkAlerts keeps an
// alertState: firing or not, the quiet time, the episode it's in.
type btState struct {
	r          AlertRule
	quiet      time.Duration
	res        *Backtest
	firing     bool
	clearSince time.Time
	ep         *AlertEpisode
	peak       float64
	worst      float64
	hasWorst   bool
	// maint: the maintenance windows, which silence what starts in them.
	maint []Maintenance
}

func newBTState(r AlertRule, quiet time.Duration, res *Backtest) *btState {
	return &btState{r: r, quiet: quiet, res: res}
}

// state is a new btState for r, with the run's quiet time and maintenance.
func (b *btRun) state(r AlertRule, res *Backtest) *btState {
	st := newBTState(r, b.quiet, res)
	st.maint = b.e.opts.Maintenance
	return st
}

// worse says whether v is worse than than: higher for a > rule.
func (s *btState) worse(v, than float64) bool {
	if s.r.Above {
		return v > than
	}
	return v < than
}

// step applies one check, made at now.
func (s *btState) step(now time.Time, m measurement) {
	s.res.Checks++
	if !m.ok {
		s.res.Unknown++
		return
	}
	if !s.hasWorst || s.worse(m.v, s.worst) {
		s.worst, s.hasWorst = m.v, true
		s.res.Worst, s.res.WorstAt = m.text, rfc(now)
	}
	firing := s.worse(m.v, s.r.Threshold)
	switch {
	case firing && s.firing:
		if !s.clearSince.IsZero() {
			s.ep.Flaps++ // back within the quiet time: the same alert
		}
		s.clearSince = time.Time{}
		if s.worse(m.v, s.peak) {
			s.peak, s.ep.Peak = m.v, m.text
		}
	case !firing && s.firing && s.quiet > 0:
		if s.clearSince.IsZero() {
			s.clearSince = now
		}
		if now.Sub(s.clearSince) < s.quiet {
			firing = true
		}
	}
	if firing == s.firing {
		return
	}
	s.firing, s.clearSince = firing, time.Time{}
	if firing {
		s.start(now, m.v, m.text)
		return
	}
	s.end(now, true)
}

func (s *btState) start(now time.Time, v float64, text string) {
	s.ep = &AlertEpisode{Rule: s.r.Text, Table: s.res.Table, Start: rfc(now), Value: text, Peak: text, start: now}
	s.peak = v
	s.res.Fired++
	for _, m := range s.maint {
		if _, ok := m.At(now); ok {
			s.ep.Silenced = "maintenance window " + m.Text
			s.res.Silenced++
			break
		}
	}
}

// end ends the episode at at: resolved then, or still firing when the
// logs end.
func (s *btState) end(at time.Time, resolved bool) {
	ep := s.ep
	if resolved {
		ep.End = rfc(at)
	}
	ep.Seconds = at.Sub(ep.start).Seconds()
	s.res.FiringSeconds += ep.Seconds
	s.res.Episodes = append(s.res.Episodes, *ep)
	if len(s.res.Episodes) > maxBacktestEpisodes {
		s.res.Episodes = append(s.res.Episodes[:0], s.res.Episodes[1:]...)
		s.res.More++
	}
	s.ep = nil
}

// finish ends the replay at at.
func (s *btState) finish(at time.Time) {
	if s.firing && s.ep != nil {
		s.end(at, false)
	}
}

// replayCounts replays a 5xx, 4xx or requests rule.
func (b *btRun) replayCounts(r AlertRule, ms, all *minuteSeries, res *Backtest) {
	w := int64(r.Window / time.Minute)
	s0, s1 := b.checks(r.Window)
	if s0 > s1 {
		tooShort(res, r.Window)
		return
	}
	st := b.state(r, res)
	var prev measurement
	have := false
	for s := s0; s <= s1; s++ {
		now := minuteTime(s)
		// No new logs: a live check measures the same window again.
		if have && !all.has(s-1) {
			st.step(now, prev)
			continue
		}
		var ws windowStats
		if r.Kind != "" {
			ws.of, ws.hits = ms.sum(ms.boardOf[r.Text], s-w, s), ms.sum(ms.boardHits[r.Text], s-w, s)
		} else {
			ws = windowStats{requests: ms.sum(ms.n, s-w, s), s5xx: ms.sum(ms.s5, s-w, s), s4xx: ms.sum(ms.s4, s-w, s), ok: ms.sum(ms.ok, s-w, s),
				logins: ms.sum(ms.logins, s-w, s), loginFails: ms.sum(ms.loginFails, s-w, s)}
		}
		v, text, _, ok := r.measure(ws, now)
		prev, have = measurement{v, text, ok}, true
		st.step(now, prev)
	}
	st.finish(minuteTime(s1))
}

// replayBurn replays an objective's fast or slow burn.
func (b *btRun) replayBurn(r AlertRule, ms, all *minuteSeries, res *Backtest) {
	ba := burnAlerts[r.burn]
	long, short := int64(ba.Long/time.Minute), int64(ba.Short/time.Minute)
	eligible, bad := ms.nst, ms.s5
	if r.slo.Logs != "" {
		eligible, bad = ms.boardOf[r.slo.Text], ms.boardHits[r.slo.Text]
	} else if r.slo.Kind == "latency" {
		eligible, bad = ms.ok, ms.bad[r.slo.Threshold]
	}
	budget := 1 - r.slo.Target/100
	s0, s1 := b.checks(ba.Long)
	if s0 > s1 {
		tooShort(res, ba.Long)
		return
	}
	st := b.state(r, res)
	var prev measurement
	have := false
	for s := s0; s <= s1; s++ {
		now := minuteTime(s)
		if have && !all.has(s-1) {
			st.step(now, prev)
			continue
		}
		ss := SLOStatus{SLO: *r.slo, Burn: []Burn{
			newBurn(ba.Long, ms.sum(eligible, s-long, s), ms.sum(bad, s-long, s), budget),
			newBurn(ba.Short, ms.sum(eligible, s-short, s), ms.sum(bad, s-short, s), budget),
		}}
		v, text, _, ok := r.measureBurn(ss)
		prev, have = measurement{v, text, ok}, true
		st.step(now, prev)
	}
	st.finish(minuteTime(s1))
}

// histBinSQL is SQL for the histogram bin of a latency, lat (as histBin).
func histBinSQL(lat string) string {
	return fmt.Sprintf(`CASE WHEN %[1]s < %[2]g THEN 0
            ELSE CAST(least(%[3]d, 1 + floor(ln(greatest(%[1]s, %[2]g) / %[2]g) / ln(%[4]g))) AS INTEGER) END`,
		lat, histBase, histBins-1, histRatio)
}

// histBin is the histogram bin of a latency, as histBinSQL works it out.
func histBin(sec float64) int {
	if sec < histBase {
		return 0
	}
	return int(min(histBins-1, 1+math.Floor(math.Log(sec/histBase)/math.Log(histRatio))))
}

// histValue is the value a bin stands for: the middle of its range, on a
// log scale, so within 1% of anything in it.
func histValue(bin int) float64 {
	if bin == 0 {
		return histBase / 2
	}
	return histBase * math.Pow(histRatio, float64(bin)-0.5)
}

// histQuantile is the q quantile of the n values in h, interpolated as
// quantile_cont does.
func histQuantile(h []int64, n int64, q float64) float64 {
	pos := q * float64(n-1)
	k := int64(math.Floor(pos))
	frac := pos - float64(k)
	var cum int64
	x0, x1 := -1.0, -1.0
	for bin, c := range h {
		if c == 0 {
			continue
		}
		cum += c
		if x0 < 0 && cum > k {
			x0 = histValue(bin)
		}
		if cum > k+1 {
			x1 = histValue(bin)
			break
		}
	}
	if x1 < 0 || frac == 0 {
		return x0
	}
	return x0 + frac*(x1-x0)
}

type histEntry struct {
	bin int
	n   int64
}

// replayPercentiles replays the percentile rules on one route or part of
// the logs together, reading its latency histogram a minute at a time.
func (b *btRun) replayPercentiles(ctx context.Context, about DashboardFilter, rules []AlertRule, idx []int, ms, all *minuteSeries, out []Backtest) error {
	type pRule struct {
		r      AlertRule
		res    *Backtest
		w      int64
		q      float64
		s0, s1 int64
		hist   []int64
		st     *btState
		prev   measurement
		have   bool
	}
	var ps []*pRule
	var maxW, end int64
	for _, i := range idx {
		r := rules[i]
		p := &pRule{r: r, res: &out[i], w: int64(r.Window / time.Minute), q: map[string]float64{"p50": 0.5, "p95": 0.95, "p99": 0.99}[r.Metric],
			hist: make([]int64, histBins)}
		p.s0, p.s1 = b.checks(r.Window)
		if p.s0 > p.s1 {
			tooShort(p.res, r.Window)
			continue
		}
		p.st = b.state(r, p.res)
		maxW, end = max(maxW, p.w), max(end, p.s1)
		ps = append(ps, p)
	}
	if len(ps) == 0 {
		return nil
	}
	spec := b.t.format.Dash
	if spec == nil {
		spec = &logformat.Dash{Latency: boardRules[strings.ToLower(b.t.format.Name)].lat}
	}
	lat := "(" + spec.Latency + ")"
	from := minuteTime(ms.start)
	var args sqlArgs
	and, err := b.e.andAbout(b.t, about, args.bind)
	if err != nil {
		return err
	}
	q := fmt.Sprintf(`SELECT epoch_ms(time) // 60000, %s, count(*)
FROM %s
WHERE %s >= 0 AND time >= %s AND time < %s%s
GROUP BY 1, 2 ORDER BY 1, 2`, histBinSQL(lat), b.t.name, lat, tsLiteral(from), tsLiteral(b.to), and)
	rows, err := b.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var nm, nn int64
	var nb int
	more := rows.Next()
	if more {
		if err := rows.Scan(&nm, &nb, &nn); err != nil {
			return err
		}
	}
	// ring: the minutes still inside some window.
	ring := map[int64][]histEntry{}
	for s := ms.start + 1; s <= end; s++ {
		m := s - 1
		var cur []histEntry
		for more && nm <= m {
			if nm == m {
				cur = append(cur, histEntry{min(max(nb, 0), histBins-1), nn})
			}
			if more = rows.Next(); more {
				if err := rows.Scan(&nm, &nb, &nn); err != nil {
					return err
				}
			}
		}
		if len(cur) > 0 {
			ring[m] = cur
		}
		for _, p := range ps {
			for _, h := range cur {
				p.hist[h.bin] += h.n
			}
			for _, h := range ring[m-p.w] {
				p.hist[h.bin] -= h.n
			}
		}
		delete(ring, m-maxW)
		for _, p := range ps {
			if s < p.s0 || s > p.s1 {
				continue
			}
			now := minuteTime(s)
			if p.have && !all.has(m) {
				p.st.step(now, p.prev)
				continue
			}
			ws := windowStats{ok: ms.sum(ms.ok, s-p.w, s)}
			if ws.ok >= minAlertRequests {
				v := histQuantile(p.hist, ws.ok, p.q)
				switch p.r.Metric {
				case "p50":
					ws.p50 = &v
				case "p95":
					ws.p95 = &v
				default:
					ws.p99 = &v
				}
			}
			v, text, _, ok := p.r.measure(ws, now)
			p.prev, p.have = measurement{v, text, ok}, true
			p.st.step(now, p.prev)
		}
		if s%1024 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range ps {
		p.st.finish(minuteTime(p.s1))
	}
	return nil
}

// replayStale replays a stale rule from the gaps between log entries: it
// fires once a gap passes its threshold and clears when logs come again. A
// part of the logs may have gone quiet before the rest of them: that gap
// reaches to the newest.
func (b *btRun) replayStale(r AlertRule, all *minuteSeries, res *Backtest) {
	thr := time.Duration(r.Threshold)
	addNote(res, "from the gaps between log entries, up to the newest")
	first, last := unixMinute(b.from), unixMinute(b.to.Add(-time.Microsecond))
	res.Checks = int(last - first + 1)
	st := b.state(r, res)
	var prevEnd time.Time // the last entry before the gap
	var lastClear time.Time
	longest := time.Duration(-1)
	text := func(d time.Duration) string { return "no new logs for " + fmtAge(d) }
	for x := all.start; x <= last; x++ {
		i := x - all.start
		if i >= int64(len(all.lo)) || all.lo[i] == 0 {
			continue
		}
		lo, hi := time.UnixMicro(all.lo[i]).UTC(), time.UnixMicro(all.hi[i]).UTC()
		if !prevEnd.IsZero() && !lo.Before(b.from) {
			gap := lo.Sub(prevEnd)
			if gap > longest {
				longest = gap
				res.Worst, res.WorstAt = text(gap), rfc(prevEnd)
			}
			if gap > thr {
				fire := prevEnd.Add(thr)
				switch {
				case st.firing && fire.Sub(lastClear) < b.quiet:
					st.ep.Flaps++ // back within the quiet time: the same alert
				default:
					if st.firing {
						st.end(lastClear.Add(b.quiet), true)
						st.firing = false
					}
					st.firing = true
					st.start(fire, float64(thr), text(thr))
				}
				if float64(gap) > st.peak {
					st.peak, st.ep.Peak = float64(gap), text(gap)
				}
				lastClear = lo
			}
		}
		prevEnd = hi
	}
	end := b.to.Add(-time.Microsecond)
	quiet := end.Sub(prevEnd)
	switch {
	case r.about() == (DashboardFilter{}):
	case prevEnd.IsZero():
		res.Error = "no logs" + r.of() + " in that stretch"
		return
	case quiet > longest:
		res.Worst, res.WorstAt = text(quiet), rfc(prevEnd)
		fallthrough
	default:
		if quiet <= thr {
			break
		}
		fire := prevEnd.Add(thr)
		if st.firing && fire.Sub(lastClear) >= b.quiet {
			st.end(lastClear.Add(b.quiet), true)
			st.firing = false
		}
		if st.firing {
			st.ep.Flaps++
		} else {
			st.firing = true
			st.start(fire, float64(thr), text(thr))
		}
		if float64(quiet) > st.peak {
			st.peak, st.ep.Peak = float64(quiet), text(quiet)
		}
		st.end(end, false)
		st.firing = false
	}
	if st.firing {
		st.end(lastClear.Add(b.quiet), true)
	}
}

// bucketOf is the 5-minute bucket t falls in, counted from the Unix epoch,
// and bucketStart when bucket j starts.
func bucketOf(t time.Time) int64 {
	return floorDiv(t.UnixMicro(), int64(anomalyBucket/time.Microsecond))
}

func bucketStart(j int64) time.Time {
	return time.UnixMicro(j * int64(anomalyBucket/time.Microsecond)).UTC()
}

// replayAnomaly replays an anomaly rule, a check each 5 minutes, on the
// same buckets and normal ranges a live check reads.
func (b *btRun) replayAnomaly(ctx context.Context, r AlertRule, all *minuteSeries, res *Backtest) error {
	res.EverySeconds = int(anomalyBucket / time.Second)
	res.UnknownWhy = fmt.Sprintf("no normal range yet (it needs logs from %d earlier days at those times)", minBaselineDays)
	addNote(res, "as each 5 minutes of logs closes")
	bk := int64(anomalyBucket / time.Minute)
	nw := int64(r.Window / anomalyBucket)
	// Checks: a check in bucket e reads the buckets [e-nw, e).
	e0 := max(bucketOf(b.from)+1, bucketOf(b.first)+nw)
	e1 := bucketOf(b.to.Add(-time.Microsecond))
	if e0 > e1 {
		tooShort(res, r.Window)
		return nil
	}
	var measure func(e int64) measurement
	if r.Kind != "" {
		var err error
		if measure, err = b.replayBoardAnomaly(ctx, r, e0, nw, e1); err != nil {
			return err
		}
	} else {
		stats, statsFrom, err := b.anomalyBuckets(ctx, r.about(), e0-nw, e1)
		if err != nil {
			return err
		}
		measure = func(e int64) measurement {
			v, text, _, ok := r.measureAnomaly(anomalyStats{buckets: stats[e-nw-statsFrom : e-statsFrom]})
			return measurement{v, text, ok}
		}
	}
	// A bucket of the table with logs in it: what moves a live check on.
	hasLogs := func(e int64) bool { return all.sum(all.n, e*bk, (e+1)*bk) > 0 }
	st := b.state(r, res)
	var prev measurement
	have := false
	for e := e0; e <= e1; e++ {
		now := bucketStart(e)
		if have && !hasLogs(e) {
			st.step(now, prev)
			continue
		}
		prev, have = measure(e), true
		st.step(now, prev)
	}
	st.finish(bucketStart(e1))
	if st.worst <= 0 {
		// Never outside the normal range: nothing to say how close it came.
		res.Worst, res.WorstAt = "", ""
	}
	return nil
}

// anomalyBuckets reads the 5-minute buckets [from, to) of the logs about
// picks (counted from the Unix epoch), each with its normal range, as
// anomalyStats works them out: the same bucket on each earlier day the
// logs reach back to. It returns them and from.
func (b *btRun) anomalyBuckets(ctx context.Context, about DashboardFilter, from, to int64) ([]anomalyBucketStats, int64, error) {
	day := int64(24 * time.Hour / anomalyBucket)
	base := max(from-baselineDays*day, bucketOf(b.first))
	size := to - base + 1
	n, n5 := make([]int64, size), make([]int64, size)
	p95 := make([]*float64, size)
	spec := b.t.format.Dash
	var args sqlArgs
	and, err := b.e.andAbout(b.t, about, args.bind)
	if err != nil {
		return nil, 0, err
	}
	q := strings.Replace(strings.NewReplacer("{t}", b.t.name, "{status}", spec.Status, "{lat}", spec.Latency,
		"{from}", tsLiteral(bucketStart(base)), "{to}", tsLiteral(b.to),
		"{ms}", strconv.FormatInt(int64(anomalyBucket/time.Millisecond), 10)).Replace(`SELECT epoch_ms(time) // {ms}, count(*),
       count(*) FILTER (WHERE ({status}) >= 500),
       quantile_cont(({lat}), 0.95) FILTER (WHERE ({lat}) >= 0)
FROM {t}
WHERE time >= {from} AND time < {to}{about}
GROUP BY 1`), "{about}", and, 1)
	rows, err := b.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var j, c, c5 int64
		var p sql.NullFloat64
		if err := rows.Scan(&j, &c, &c5, &p); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if i := j - base; i >= 0 && i < size {
			n[i], n5[i] = c, c5
			if p.Valid {
				v := p.Float64
				p95[i] = &v
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	stats := make([]anomalyBucketStats, to-from)
	for j := from; j < to; j++ {
		i := j - base
		bs := anomalyBucketStats{start: bucketStart(j), requests: n[i], s5xx: n5[i], p95: p95[i]}
		first := true
		for k := int64(1); k <= baselineDays; k++ {
			jk := j - k*day
			if bucketStart(jk).Before(b.first) {
				continue
			}
			var c, c5 int64
			var p *float64
			if ik := jk - base; ik >= 0 && ik < size {
				c, c5, p = n[ik], n5[ik], p95[ik]
			}
			bs.days++
			cf := float64(c)
			if first {
				bs.reqLo, bs.reqHi, first = cf, cf, false
			}
			bs.reqLo, bs.reqHi = math.Min(bs.reqLo, cf), math.Max(bs.reqHi, cf)
			if c > 0 {
				r5 := 100 * float64(c5) / cf
				if bs.r5Hi == nil || r5 > *bs.r5Hi {
					bs.r5Hi = &r5
				}
			}
			if p != nil && (bs.p95Hi == nil || *p > *bs.p95Hi) {
				v := *p
				bs.p95Hi = &v
			}
		}
		bs.outsideNormal()
		stats[j-from] = bs
	}
	return stats, from, nil
}

// suspectWindows says which windows of w from start, up to the end of the
// replay, may hold a client the suspects rule flags: one with a scanning
// tool's user agent, minProbes probe paths, or (when fake crawlers are
// looked for) a crawler's user agent. Only those are read in full: one
// query each.
func (b *btRun) suspectWindows(ctx context.Context, start time.Time, w time.Duration) (map[int64]bool, error) {
	spec := b.t.format.Dash
	claims := "0"
	if b.e.crawlers() {
		claims = "count(*) FILTER (WHERE regexp_extract(lower(coalesce({ua}, '')), " + alb.SQLString(ipranges.ClaimPattern) + ", 1) <> '')"
	}
	q := strings.NewReplacer("{claims}", claims).Replace(`SELECT k
FROM (
  SELECT (epoch_us(time) - {origin}) // {w} AS k,
         CAST({client} AS VARCHAR) AS client,
         count(*) FILTER (WHERE regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), {probes})) AS probes,
         count(*) FILTER (WHERE regexp_extract(lower(coalesce({ua}, '')), {agents}, 1) <> '') AS tools,
         {claims} AS claims
  FROM {t}
  WHERE time >= {from} AND time < {to}
  GROUP BY 1, 2
)
GROUP BY 1
HAVING max(probes) >= {min} OR sum(tools) > 0 OR sum(claims) > 0`)
	q = strings.NewReplacer("{client}", spec.Client, "{raw_path}", spec.Path, "{ua}", spec.UserAgent).Replace(q)
	q = strings.NewReplacer("{probes}", alb.SQLString(probePaths), "{agents}", alb.SQLString(scannerAgents), "{min}", strconv.Itoa(minProbes)).Replace(q)
	return b.windowsOf(ctx, q, start, w)
}

// windowsOf reads the windows of w from start that a query finds something
// in: it counts them from {origin}, in {w}, both microseconds, over
// [{from}, {to}) of {t}.
func (b *btRun) windowsOf(ctx context.Context, q string, start time.Time, w time.Duration, args ...any) (map[int64]bool, error) {
	q = strings.NewReplacer("{t}", b.t.name, "{from}", tsLiteral(start), "{to}", tsLiteral(b.to),
		"{origin}", strconv.FormatInt(start.UnixMicro(), 10), "{w}", strconv.FormatInt(w.Microseconds(), 10)).Replace(q)
	rows, err := b.e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var k int64
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out[k] = true
	}
	return out, rows.Err()
}

// replaySuspects replays a suspects rule, a check per window, end to end.
func (b *btRun) replaySuspects(ctx context.Context, r AlertRule, res *Backtest) error {
	w := r.Window
	res.EverySeconds = int(w / time.Second)
	addNote(res, "windows end to end, not overlapping")
	// Windows [lo, lo+w) on the clock (15 minutes: :00, :15, …), each
	// checked as it ends.
	start := b.from.Truncate(w)
	if n := int64((b.to.Sub(start) + w - 1) / w); n > maxSuspectChecks {
		start = start.Add(time.Duration(n-maxSuspectChecks) * w)
		addNote(res, fmt.Sprintf("over the newest %d windows", maxSuspectChecks))
		res.From = rfc(start)
	}
	maybe, err := b.suspectWindows(ctx, start, w)
	if err != nil {
		return err
	}
	return b.replayFresh(r, res, start, func(k int64, lo, at time.Time) ([]newItem, error) {
		if !maybe[k] {
			return nil, nil
		}
		// suspectsIn reads (from, to].
		list, err := b.e.suspectsIn(ctx, b.t, lo.Add(-time.Microsecond), at.Add(-time.Microsecond), true)
		return suspectItems(list), err
	}, suspectsText)
}

// replayFresh replays a rule that tells of new things, over windows
// [lo, lo+w) from start, each checked as it ends: found lists what the
// k-th window, [lo, at), holds, and the ones not told of in the day
// before are new.
func (b *btRun) replayFresh(r AlertRule, res *Backtest, start time.Time, found func(k int64, lo, at time.Time) ([]newItem, error),
	describe func([]newItem) string) error {
	w := r.Window
	st := b.state(r, res)
	seen := map[string]time.Time{}
	var at time.Time
	for k, lo := int64(0), start; lo.Before(b.to); k, lo = k+1, lo.Add(w) {
		at = lo.Add(w)
		list, err := found(k, lo, at)
		if err != nil {
			return err
		}
		for c, t := range seen {
			if at.Sub(t) > suspectsForget {
				delete(seen, c)
			}
		}
		var fresh []newItem
		for _, s := range list {
			if _, ok := seen[s.key]; !ok {
				fresh = append(fresh, s)
			}
			seen[s.key] = at
		}
		if len(seen) > maxSuspectsSeen {
			forgetOldest(seen, len(seen)-maxSuspectsSeen)
		}
		res.Checks++
		n := float64(len(fresh))
		text := describe(fresh)
		if n > st.worst || !st.hasWorst {
			st.worst, st.hasWorst = n, true
			res.Worst, res.WorstAt = text, rfc(at)
		}
		firing := n > 0
		switch {
		case firing && st.firing:
			// More of them while it fires: told of too.
			res.Again++
			st.clearSince = time.Time{}
			if n > st.peak {
				st.peak, st.ep.Peak = n, text
			}
			continue
		case !firing && st.firing && b.quiet > 0:
			if st.clearSince.IsZero() {
				st.clearSince = at
			}
			if at.Sub(st.clearSince) < b.quiet {
				firing = true
			}
		}
		if firing == st.firing {
			continue
		}
		st.firing, st.clearSince = firing, time.Time{}
		if firing {
			st.start(at, n, text)
		} else {
			st.end(at, true)
		}
	}
	st.finish(at)
	if st.worst <= 0 {
		res.Worst, res.WorstAt = "", ""
	}
	return nil
}

// replayCost replays a cost rule, a check per window, end to end, each a
// cost estimate as the live check makes it; the last window ends with the
// logs, as a live check's does, and a window that starts before them can't
// be judged.
func (b *btRun) replayCost(ctx context.Context, r AlertRule, res *Backtest) error {
	w := r.Window
	res.EverySeconds = int(w / time.Second)
	addNote(res, "windows end to end, not overlapping")
	start := b.from.Truncate(w)
	if n := int64((b.to.Sub(start) + w - 1) / w); n > maxCostChecks {
		start = start.Add(time.Duration(n-maxCostChecks) * w)
		addNote(res, fmt.Sprintf("over the newest %d windows", maxCostChecks))
		res.From = rfc(start)
	}
	st := b.state(r, res)
	var at time.Time
	for lo := start; lo.Before(b.to); lo = lo.Add(w) {
		// The window is [end-w, end), checked at at: its end, or the newest
		// log line for the last.
		end := lo.Add(w)
		at = end
		if end.After(b.to) {
			end, at = b.to, b.to.Add(-time.Microsecond)
		}
		if end.Add(-w).Before(b.first) {
			st.step(at, measurement{})
			res.UnknownWhy = "a window that starts before the logs can't be judged"
			continue
		}
		c, err := b.e.costWindow(ctx, b.t, end, w, r.about())
		if err != nil {
			return err
		}
		v, text, _ := r.measureCost(c)
		st.step(at, measurement{v: v, text: text, ok: true})
	}
	st.finish(at)
	return nil
}
