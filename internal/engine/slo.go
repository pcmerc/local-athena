package engine

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// An SLO is an objective for a table's requests over a rolling period that
// ends at the newest log entry: "availability=99.9%" (99.9% of requests
// don't get a 5xx, over 30 days) or "latency=p95<500ms/7d" (95% of timed
// requests take under 500 ms, over 7 days). With a route before it,
// "/checkout latency=p95<500ms", it counts that route's requests alone;
// with a kind of log before it, "nlb availability=99.9%", it is for those
// logs (boardslo.go); and "cloudwatch function=checkout availability=99%" is
// for a part of them (slopart.go).
type SLO struct {
	Text  string `json:"slo"`             // as given, tidied: availability=99.9%/30d
	Name  string `json:"name"`            // "availability 99.9%", "latency p95 < 500 ms"
	Logs  string `json:"logs,omitempty"`  // the kind of log it is for: nlb; "" for HTTP logs
	Route string `json:"route,omitempty"` // a path as the dashboard groups it; "" for every request
	// Filter is the part of the logs it is for, and For says it: "function
	// checkout". Empty for all of them.
	Filter    DashboardFilter `json:"filter,omitzero"`
	For       string          `json:"for,omitempty"`
	Kind      string          `json:"kind"` // availability or latency
	Target    float64         `json:"target"`
	Threshold float64         `json:"threshold_seconds,omitempty"`
	// PeriodDays is the rolling period, in days.
	PeriodDays float64       `json:"period_days"`
	Period     time.Duration `json:"-"`
}

const defaultSLOPeriod = 30 * 24 * time.Hour

var sloRe = regexp.MustCompile(`^\s*([A-Za-z]+)\s*=\s*(?:[pP]([0-9]+(?:\.[0-9]+)?)|([0-9]+(?:\.[0-9]+)?)\s*%)\s*(?:<\s*([0-9]*\.?[0-9]+)\s*(ms|s))?\s*(?:/\s*([0-9]+)\s*(d|h))?\s*$`)

// ParseSLO reads an objective such as availability=99.9%,
// availability=99.5%/7d or latency=p95<500ms (also latency=95%<500ms). A
// route may come first, with a space: /checkout latency=p95<500ms; or a
// kind of log: nlb availability=99.9%; and after either, the part of the
// logs it is for: nlb group=net/api/50dc6c495c0c9188 availability=99.9%.
func ParseSLO(s string) (SLO, error) {
	if o, ok, err := parseBoardSLO(s); ok || err != nil {
		return o, err
	}
	route, rest, err := cutRoute(s, "slo")
	if err != nil {
		return SLO{}, err
	}
	if route == "" {
		return parsePartSLO("", s)
	}
	o, err := parsePartSLO("", rest)
	if err != nil {
		return SLO{}, fmt.Errorf("%s: %w", route, err)
	}
	o.Route, o.Text, o.Name = route, route+" "+o.Text, route+" "+o.Name
	return o, nil
}

// parsePartSLO reads an objective with the part of a kind of log it is for,
// if any, before it.
func parsePartSLO(kind, s string) (SLO, error) {
	f, text, name, rest, err := cutParts("slo", kind, s)
	if err != nil {
		return SLO{}, err
	}
	o, err := parseSLO(rest)
	if err != nil || text == "" {
		return o, err
	}
	o.Filter, o.For, o.Text, o.Name = f, name, text+" "+o.Text, name+" "+o.Name
	return o, nil
}

func parseSLO(s string) (SLO, error) {
	m := sloRe.FindStringSubmatch(s)
	if m == nil {
		return SLO{}, fmt.Errorf("slo %q: write it as availability=99.9%% or latency=p95<500ms, with /7d after it for a period other than 30 days, and before it a kind of log other than HTTP (%s), a route, or a part of the logs such as function=checkout", short(s), strings.Join(sloKinds(), ", "))
	}
	bad := func(why string) (SLO, error) { return SLO{}, fmt.Errorf("slo %q: %s", s, why) }
	o := SLO{Kind: strings.ToLower(m[1]), Period: defaultSLOPeriod}
	pct := m[3]
	if m[2] != "" {
		pct = m[2]
	}
	target, err := strconv.ParseFloat(pct, 64)
	if err != nil || target <= 0 || target >= 100 {
		return bad("the target is a percentage above 0 and below 100 (100% leaves no error budget)")
	}
	o.Target = target
	switch o.Kind {
	case "availability":
		if m[2] != "" || m[4] != "" {
			return bad("give availability as a percentage of requests without a 5xx, e.g. availability=99.9%")
		}
		o.Name = "availability " + pct + "%"
	case "latency":
		if m[4] == "" {
			return bad("say how fast, e.g. latency=p95<500ms: 95% of requests under 500 ms")
		}
		v, err := strconv.ParseFloat(m[4], 64)
		if err != nil || v <= 0 || math.IsInf(v, 0) {
			return bad("the time must be above 0")
		}
		if m[5] == "ms" {
			v /= 1000
		}
		o.Threshold = v
		o.Name = "latency p" + pct + " < " + fmtSeconds(v)
	default:
		return bad("the objectives are availability and latency")
	}
	if m[6] != "" {
		n, _ := strconv.Atoi(m[6])
		o.Period = time.Duration(n) * map[string]time.Duration{"d": 24 * time.Hour, "h": time.Hour}[m[7]]
		if o.Period < 24*time.Hour || o.Period > 90*24*time.Hour {
			return bad("the period is from 1d to 90d")
		}
	}
	o.PeriodDays = o.Period.Hours() / 24
	o.Text = o.Kind + "=" + strings.TrimSpace(strings.SplitN(s, "=", 2)[1])
	if m[6] == "" {
		o.Text += "/30d"
	}
	o.Text = strings.Join(strings.Fields(o.Text), "")
	return o, nil
}

// burnAlerts are the standard multiwindow burn-rate alerts: fast is 2% of a
// 30-day budget spent in an hour, slow 5% in 6 hours. Each needs its short
// window burning too, so it ends soon after the burning does.
var burnAlerts = []struct {
	Name        string
	Long, Short time.Duration
	Rate        float64
}{
	{"fast burn", time.Hour, 5 * time.Minute, 14.4},
	{"slow burn", 6 * time.Hour, 30 * time.Minute, 6},
}

// burnWindows are the windows SLOStatus reports a burn rate over.
var burnWindows = []time.Duration{5 * time.Minute, 30 * time.Minute, time.Hour, 6 * time.Hour}

// BurnRules are the alert rules for objectives: a fast and a slow burn for
// each, checked with the other --alert rules.
func BurnRules(slos []SLO) []AlertRule {
	var out []AlertRule
	for i := range slos {
		for b, ba := range burnAlerts {
			out = append(out, AlertRule{Text: slos[i].Name + " " + ba.Name, Kind: slos[i].Logs, Metric: "burn", Above: true,
				Threshold: ba.Rate, Window: ba.Long, slo: &slos[i], burn: b})
		}
	}
	return out
}

// A Burn is how fast the error budget went over one window: 1 is as fast as
// lasts exactly the period, 14.4 spends 2% of a 30-day budget in an hour.
type Burn struct {
	Window   string   `json:"window"` // "1 h"
	Seconds  int      `json:"seconds"`
	Requests int64    `json:"requests"`
	Bad      int64    `json:"bad"`
	Rate     *float64 `json:"rate"` // null with too few requests to say
}

// SLOStatus is how an objective stands on one table.
type SLOStatus struct {
	SLO
	Table string `json:"table"`
	// From and To: the logs the period covers, from the first entry in it
	// to the newest; the period may hold less than PeriodDays of logs.
	From           string  `json:"from,omitempty"`
	To             string  `json:"to,omitempty"`
	CoveredSeconds float64 `json:"covered_seconds"`
	// Requests the objective counts (timed ones, for latency) and the bad
	// ones: a 5xx, or slower than the threshold. Unit is what they are
	// where they aren't requests (connections, Lambda runs), and GoodIs what
	// a good one is: "without a 5xx".
	Unit     string   `json:"unit"`
	GoodIs   string   `json:"good_is"`
	Requests int64    `json:"requests"`
	Bad      int64    `json:"bad"`
	Good     *float64 `json:"good"`    // percent good
	Allowed  float64  `json:"allowed"` // bad requests the budget allows, for these requests
	// BudgetLeft: percent of the error budget left; below 0 when overspent.
	BudgetLeft *float64 `json:"budget_left"`
	Burn       []Burn   `json:"burn"`
	// State: ok, slow burn, fast burn, exhausted, or unknown (too few
	// requests to say).
	State string `json:"state"`
	at    time.Time
}

func (s SLO) eligibleBad(spec *logformat.Dash) (eligible, bad string) {
	if s.Kind == "latency" {
		return "(" + spec.Latency + ") >= 0", "(" + spec.Latency + ") > " + strconv.FormatFloat(s.Threshold, 'f', -1, 64)
	}
	return "(" + spec.Status + ") IS NOT NULL", "(" + spec.Status + ") >= 500"
}

// sloStatus works out how an objective stands on a table, as of its newest
// log entry. The dashboard's filters don't apply: an objective is for the
// whole table, or its own part of it.
func (e *Engine) sloStatus(ctx context.Context, t *tableSet, s SLO) (SLOStatus, error) {
	return e.sloStatusAt(ctx, t, s, time.Time{})
}

// sloStatusAt is sloStatus as it was at a time: of the logs before it, all
// of them for the zero time.
func (e *Engine) sloStatusAt(ctx context.Context, t *tableSet, s SLO, at time.Time) (SLOStatus, error) {
	st := SLOStatus{SLO: s, Table: t.name, State: "unknown", Burn: []Burn{}}
	st.Unit, st.GoodIs, _ = s.words()
	if !s.watches(t) {
		return st, nil
	}
	// rows is what is read, of the rows counted, and bad the bad ones.
	var rows, of, bad string
	if s.Logs != "" {
		of, bad = s.boardRows()
		rows = "((" + of + ") OR (" + bad + "))"
	} else {
		of = "true"
		rows, bad = s.eligibleBad(t.format.Dash)
	}
	if about := s.about(); about != (DashboardFilter{}) {
		conds, err := e.filterConds(t.format.Dash, boards[s.Logs], t.name, about, quote)
		if err != nil {
			return st, err
		}
		rows = strings.Join(append([]string{rows}, conds...), " AND ")
	}
	cols := []string{"count(*) FILTER (WHERE " + of + ")", "count(*) FILTER (WHERE " + bad + ")", "min(time)", "any_value(hi)"}
	for _, w := range burnWindows {
		in := fmt.Sprintf("time > hi - INTERVAL '%d seconds'", int(w/time.Second))
		cols = append(cols, "count(*) FILTER (WHERE "+in+" AND "+of+")", "count(*) FILTER (WHERE "+in+" AND "+bad+")")
	}
	before := ""
	if !at.IsZero() {
		before = " WHERE time < " + tsLiteral(at)
	}
	q := fmt.Sprintf(`WITH newest AS (SELECT max(time) AS hi FROM %s)
SELECT %s
FROM %s, newest
WHERE time > hi - INTERVAL '%d seconds' AND time <= hi AND %s`,
		t.name+before, strings.Join(cols, ",\n       "), t.name, int(s.Period/time.Second), rows)
	var first, newest *time.Time
	counts := make([]int64, 2*len(burnWindows))
	dest := []any{&st.Requests, &st.Bad, &first, &newest}
	for i := range counts {
		dest = append(dest, &counts[i])
	}
	if err := e.db.QueryRowContext(ctx, q).Scan(dest...); err != nil {
		return st, err
	}
	if first != nil && newest != nil {
		st.at = newest.UTC()
		st.From, st.To = first.UTC().Format(time.RFC3339), st.at.Format(time.RFC3339)
		st.CoveredSeconds = newest.Sub(*first).Seconds()
	}
	budget := 1 - s.Target/100
	for i, w := range burnWindows {
		st.Burn = append(st.Burn, newBurn(w, counts[2*i], counts[2*i+1], budget))
	}
	if st.Requests == 0 {
		return st, nil
	}
	good := 100 * float64(st.Requests-st.Bad) / float64(st.Requests)
	st.Good = &good
	st.Allowed = budget * float64(st.Requests)
	left := 100 * (1 - float64(st.Bad)/st.Allowed)
	st.BudgetLeft = &left
	if st.Requests < minAlertRequests {
		return st, nil
	}
	st.State = "ok"
	if left <= 0 {
		st.State = "exhausted"
	}
	for i := len(burnAlerts) - 1; i >= 0; i-- {
		if long, short, ok := st.burnPair(i); ok && long >= burnAlerts[i].Rate && short >= burnAlerts[i].Rate {
			st.State = burnAlerts[i].Name
		}
	}
	return st, nil
}

// newBurn is the burn rate over a window that held requests, bad of them,
// against an error budget (a fraction of requests); no rate with too few
// requests to say.
func newBurn(w time.Duration, requests, bad int64, budget float64) Burn {
	b := Burn{Window: fmtWindow(w), Seconds: int(w / time.Second), Requests: requests, Bad: bad}
	if requests >= minAlertRequests {
		r := float64(bad) / float64(requests) / budget
		b.Rate = &r
	}
	return b
}

// burnPair is the long and short window burn rates of burn alert i.
func (st SLOStatus) burnPair(i int) (long, short float64, ok bool) {
	var l, s *float64
	for _, b := range st.Burn {
		switch time.Duration(b.Seconds) * time.Second {
		case burnAlerts[i].Long:
			l = b.Rate
		case burnAlerts[i].Short:
			s = b.Rate
		}
	}
	if l == nil || s == nil {
		return 0, 0, false
	}
	return *l, *s, true
}

// measureBurn is a burn rule's value: the slower of its two windows' burn
// rates, since both must be over the rate for it to fire.
func (r AlertRule) measureBurn(st SLOStatus) (v float64, text, detail string, ok bool) {
	ba := burnAlerts[r.burn]
	long, short, ok := st.burnPair(r.burn)
	var lb Burn
	for _, b := range st.Burn {
		if time.Duration(b.Seconds)*time.Second == ba.Long {
			lb = b
		}
	}
	reqs, _, what := r.slo.words()
	if r.slo.Route != "" {
		reqs += " to " + r.slo.Route
	}
	if r.slo.For != "" {
		reqs += " of " + r.slo.For
	}
	detail = fmt.Sprintf("%d of %d %s %s in the newest %s of logs", lb.Bad, lb.Requests, reqs, what, fmtWindow(ba.Long))
	if !ok {
		return 0, "", detail, false
	}
	text = fmt.Sprintf("error budget burning %sx over %s, %sx over %s", fmtRate(long), fmtWindow(ba.Long), fmtRate(short), fmtWindow(ba.Short))
	return math.Min(long, short), text, detail, true
}

func fmtRate(r float64) string {
	if r >= 10 {
		return strconv.FormatFloat(math.Round(r), 'f', -1, 64)
	}
	return strconv.FormatFloat(math.Round(r*10)/10, 'f', -1, 64)
}

// SLOs returns how every objective stands on table (every table it is for,
// if table is "").
func (e *Engine) SLOs(ctx context.Context, table string) ([]SLOStatus, error) {
	return e.slosAt(ctx, table, time.Time{})
}

// slosAt is SLOs as they stood at a time (sloStatusAt).
func (e *Engine) slosAt(ctx context.Context, table string, at time.Time) ([]SLOStatus, error) {
	if len(e.opts.SLOs) == 0 {
		return nil, nil
	}
	out := []SLOStatus{}
	for _, t := range e.tablesNow() {
		if table != "" && t.name != table {
			continue
		}
		for _, s := range e.slosOf(t) {
			if !e.sloIn(ctx, s, t) {
				continue
			}
			st, err := e.sloStatusAt(ctx, t, s, at)
			if err != nil {
				return nil, fmt.Errorf("slo %s on %s: %w", s.Text, t.name, err)
			}
			out = append(out, st)
		}
	}
	return out, nil
}
