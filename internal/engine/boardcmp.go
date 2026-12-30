package engine

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/alb"
)

// Before and after a moment on a board: the figures its alert rules know,
// each as a share of what it is of, either side of a rule change, a deploy
// or any event on the charts; what changed most; and for CloudWatch and
// CloudTrail, what came up after that never had before.
//
// More failures is worse. More of what the logs' own rules turned away
// (WAF's blocked requests, a VPC's rejected flows) is neither worse nor
// better: after a rule change it may be what was meant. The verdict is then
// that it changed, and how.

// CompareFigure is one of a board's figures either side of the moment.
type CompareFigure struct {
	Key    string       `json:"key"`
	Name   string       `json:"name"` // blocked requests
	Of     string       `json:"of"`   // what its share is of: requests
	Before CompareCount `json:"before"`
	After  CompareCount `json:"after"`
	// Change: clearly more after (1), clearly fewer (-1), or neither (0).
	Change int `json:"change"`
	// Bad: more of it is worse, and fewer better.
	Bad   bool `json:"bad"`
	m     *boardMetric
	whoIs string // what most of those after share
}

// CompareCount is a figure's count, and that of what it is a share of.
type CompareCount struct {
	N  int64 `json:"n"`
	Of int64 `json:"of"`
}

// CompareList is one of a board's dimensions either side: each rule, path
// or function, with how many before and after, the most changed first.
type CompareList struct {
	Title  string          `json:"title"`
	Filter string          `json:"filter"` // the dashboard filter a row sets
	Panel  *DashboardPanel `json:"panel"`
}

// compareLists are the dimensions (of boardDims) listed for each kind.
var compareLists = map[string][]struct {
	key, title string
	times      bool // and the times each took
}{
	"waf":         {{"rule", "Rules", false}, {"path", "Paths", false}},
	"vpc":         {{"port", "Ports", false}, {"client_ip", "Sources", false}},
	"tgw":         {{"dest", "Destinations", false}, {"attachment", "Attachments", false}},
	"netfw":       {{"rule", "Signatures", false}, {"client_ip", "Sources", false}},
	"resolver":    {{"domain", "Domains", false}, {"client_ip", "Clients", false}},
	"nlb":         {{"host", "Server names", true}, {"dest", "Targets", true}},
	"alb-conn":    {{"error", "Why handshakes failed", false}, {"client_ip", "Clients", false}},
	"alb-health":  {{"target", "Targets", true}, {"error", "Why checks failed", false}},
	"cloudtrail":  {{"event", "Calls", false}, {"actor", "Who called", false}},
	"guardduty":   {{"event", "Kinds of finding", false}, {"client_ip", "Addresses in them", false}},
	"securityhub": {{"event", "Kinds of finding", false}, {"resource", "Resources in them", false}},
	"cloudwatch":  {{"pattern", "Errors and warnings", false}, {"function", "Functions", true}},
}

const (
	// compareExtra: how many more (or fewer) than expected are worth telling.
	compareExtra = 5
	// compareNewErrors: new error messages logged this often between them
	// are worse, not just new.
	compareNewErrors = 5
	compareListRows  = 15
)

// withoutOutcome is f without the filters on how a row came out, which
// would decide the comparison.
func (f DashboardFilter) withoutOutcome() DashboardFilter {
	f.Action, f.Rcode, f.Level, f.Error = "", "", "", ""
	return f
}

// compareBoard fills in out for a board, comparing [from, at) with [at, to).
func (e *Engine) compareBoard(ctx context.Context, sc *dashScope, out *DeployComparison, from, at, to time.Time, redacted bool) error {
	b, t := sc.board, sc.tbl.name
	rules, bad, times := boardRules[b.kind], boardBad[b.kind], boardTimes[b.kind]
	out.Kind, out.Unit, out.TimeName = b.kind, rules.unit, times.name
	span := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	// The lists show their SQL, so it quotes the filters' values, as the
	// board's panels do; the queries that only run here bind them.
	where := strings.Join(append([]string{span}, sc.conds...), "\n  AND ")
	var args sqlArgs
	conds, err := e.filterConds(nil, b, t, sc.filter, args.bind)
	if err != nil {
		return err
	}
	whereBound := strings.Join(append([]string{span}, conds...), "\n  AND ")

	fields := strings.NewReplacer("{path}", e.pathSQL(b.path), "{group}", b.group, "{bad}", bad.sql, "{zone}", parentZone)
	// Filled last, so a filter's value is never read as a placeholder.
	cur := fmt.Sprintf("(time >= %s)", tsLiteral(at))
	fill := strings.NewReplacer("{t}", onePer(b.kind, t, span, cur), "{where}", where, "{prev_where}", where, "{at}", tsLiteral(at), "{cur}", cur)
	q := func(s string) string { return fill.Replace(fields.Replace(s)) }

	asked := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       = e.newQueryGroup()
		mu       sync.Mutex
		firstErr error
	)
	run := func(name string, f func() error) {
		wg.Go(func() {
			if err := f(); err != nil {
				mu.Lock()
				defer mu.Unlock()
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", name, err)
					cancel()
				}
			}
		})
	}
	var before, after DeploySide
	run("sides", func() error {
		var err error
		before, after, out.Figures, err = e.compareSides(ctx, b.kind, onePer(b.kind, t, span, cur), whereBound, args, at)
		return err
	})
	panel := func(sql string) (*DashboardPanel, error) {
		sql = q(sql)
		res, err := e.Query(ctx, sql, 100, "")
		if err != nil {
			return nil, err
		}
		return &DashboardPanel{SQL: sql + ";", Result: res}, nil
	}
	if c := boardChangesSQL(b.kind, sc.filter, e.geoDB() != nil && b.client != "", e.severalSources()); c != "" {
		run("what changed", func() (err error) {
			out.Changed, err = panel(c)
			return err
		})
	}
	out.Lists = make([]CompareList, len(compareLists[b.kind]))
	for i, l := range compareLists[b.kind] {
		dim := dimOf(boardDims[b.kind], l.key)
		lat := ""
		if l.times {
			lat = times.sql
		}
		out.Lists[i] = CompareList{Title: l.title, Filter: l.key}
		run(l.key, func() (err error) {
			out.Lists[i].Panel, err = panel(compareListSQL(b.kind, dim, bad, lat))
			return err
		})
	}
	var newErrs []newError
	var found, foundBefore []finding
	switch b.kind {
	case "cloudwatch":
		run("new errors", func() (err error) {
			newErrs, err = e.errorsIn(ctx, t, at, to, true, freshLimit, conds, args...)
			return err
		})
	case "cloudtrail", "guardduty", "securityhub":
		run("findings", func() (err error) {
			found, err = e.findingsIn(ctx, b.kind, t, at, to, freshLimit, conds, args...)
			return err
		})
		run("findings before", func() (err error) {
			foundBefore, err = e.findingsIn(ctx, b.kind, t, from, at, freshLimit, conds, args...)
			return err
		})
	}
	wg.Wait()
	if firstErr != nil {
		return explainErr(asked, firstErr)
	}
	before.Key, before.Name, before.From, before.To = "before", "Before", from.Format(time.RFC3339), at.Format(time.RFC3339)
	after.Key, after.Name, after.From, after.To = "after", "After", at.Format(time.RFC3339), to.Format(time.RFC3339)
	out.Sides = []DeploySide{before, after}
	known := map[string]bool{}
	for _, f := range foundBefore {
		known[f.key()] = true
	}
	var fresh []finding
	for _, f := range found {
		if !known[f.key()] {
			fresh = append(fresh, f)
		}
	}
	if redacted {
		redactComparison(e.opts.Redactor, out, newErrs, fresh)
	}
	out.judgeBoard(at.Sub(from), to.Sub(at), times.many, newErrs, fresh)
	return nil
}

func dimOf(dims []changeDim, key string) changeDim {
	for _, d := range dims {
		if d.key == key {
			return d
		}
	}
	return changeDim{}
}

// compareSides reads a kind's figures before at and from it on.
func (e *Engine) compareSides(ctx context.Context, kind, t, where string, args sqlArgs, at time.Time) (before, after DeploySide, figures []CompareFigure, err error) {
	b := boardRules[kind]
	lat := "CAST(NULL AS DOUBLE)"
	if tm, ok := boardTimes[kind]; ok {
		lat = "(" + tm.sql + ")"
	}
	timed := " FILTER (WHERE " + lat + " >= 0)"
	cols := []string{"time < " + tsLiteral(at), countOf(kind), "count(" + lat + ")" + timed,
		"quantile_cont(" + lat + ", 0.50)" + timed, "quantile_cont(" + lat + ", 0.95)" + timed, "quantile_cont(" + lat + ", 0.99)" + timed}
	for i := range b.plain() {
		m := &b.metrics[i]
		of, hits := AlertRule{Kind: kind, Metric: m.key}.boardCols()
		who := "CAST(NULL AS VARCHAR)"
		if m.who != "" {
			who = "mode(" + fmt.Sprintf(boardWho, m.who) + ") FILTER (WHERE " + m.cond + ")"
		}
		cols = append(cols, of, hits, who)
		f := CompareFigure{Key: m.key, Name: m.many, Of: m.ofMany, Bad: !m.quiet && !m.byRule, m: m}
		if f.Of == "" {
			f.Of = b.unit
		}
		figures = append(figures, f)
	}
	rows, err := e.db.QueryContext(ctx, "SELECT "+strings.Join(cols, ",\n       ")+"\nFROM "+t+"\nWHERE "+where+"\nGROUP BY 1", args...)
	if err != nil {
		return before, after, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var isBefore bool
		var s DeploySide
		counts := make([]CompareCount, len(figures))
		who := make([]*string, len(figures))
		dest := []any{&isBefore, &s.Requests, &s.Timed, &s.P50, &s.P95, &s.P99}
		for i := range figures {
			dest = append(dest, &counts[i].Of, &counts[i].N, &who[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return before, after, nil, err
		}
		for i := range figures {
			if isBefore {
				figures[i].Before = counts[i]
				continue
			}
			figures[i].After = counts[i]
			if who[i] != nil {
				figures[i].whoIs = *who[i]
			}
		}
		if isBefore {
			before = s
		} else {
			after = s
		}
	}
	return before, after, figures, rows.Err()
}

// compareListSQL is a dimension's values either side of {at}. Where a
// dimension's values have their own rate of what is turned away or failed
// (a path's blocked requests), that is what is compared, else (the rule
// that decided, an error) how many there were; against what there would be
// with as many as before, for the rows either side. lat, if given, is the
// time to compare as well.
func compareListSQL(kind string, d changeDim, bad boardMeasure, lat string) string {
	name, what := bad.name, bad.name
	if kind == "cloudwatch" {
		what = "errors"
	}
	id := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
	got, usual, more, fewer, rates := "n_b", "coalesce(n_a * b / nullif(a, 0), 0)", "more", "fewer", ""
	if d.rates {
		got = "e_b"
		usual = fmt.Sprintf("CASE WHEN n_a >= %d THEN e_a * n_b / n_a ELSE coalesce(e_a * b / nullif(a, 0), 0) END", minPrev)
		more, fewer = "more "+what, "fewer "+what
		rates = `,
       round(100.0 * e_a / nullif(n_a, 0), 1) AS ` + id(name+" % before") + `,
       round(100.0 * e_b / nullif(n_b, 0), 1) AS ` + id(name+" % after")
	}
	latCol, latAgg, latCase, latOut := "", "", "", ""
	if lat != "" {
		latCol = ",\n         CASE WHEN (" + lat + ") >= 0 THEN " + lat + " END AS lat"
		latAgg = `,
         count(lat) FILTER (WHERE before) AS t_a, count(lat) FILTER (WHERE NOT before) AS t_b,
         quantile_cont(lat, 0.95) FILTER (WHERE before) AS p_a, quantile_cont(lat, 0.95) FILTER (WHERE NOT before) AS p_b`
		latCase = `,
         CASE WHEN t_a >= 20 AND t_b >= 20 AND p_b >= 1.25 * p_a AND p_b - p_a >= 0.02 THEN 'slower' END,
         CASE WHEN t_a >= 20 AND t_b >= 20 AND p_a >= 1.25 * p_b AND p_a - p_b >= 0.02 THEN 'faster' END`
		latOut = `,
       round(1000 * p_a, 1) AS "p95 ms before", round(1000 * p_b, 1) AS "p95 ms after"`
	}
	return strings.NewReplacer("{expr}", d.expr, "{value}", id(strings.ToLower(d.label)), "{got}", got, "{usual}", usual,
		"{more}", alb.SQLString(more), "{fewer}", alb.SQLString(fewer), "{rates}", rates, "{unit}", boardRules[kind].unit,
		"{lat_col}", latCol, "{lat_agg}", latAgg, "{lat_case}", latCase, "{lat_out}", latOut,
		"{extra}", fmt.Sprint(compareExtra), "{limit}", fmt.Sprint(compareListRows)).Replace(`WITH r AS (
  SELECT CAST({expr} AS VARCHAR) AS v, time < {at} AS before, coalesce({bad}, false) AS bad{lat_col}
  FROM {t}
  WHERE {where}
), whole AS (
  SELECT count(*) FILTER (WHERE before) AS a, count(*) FILTER (WHERE NOT before) AS b FROM r
), x AS (
  SELECT v,
         count(*) FILTER (WHERE before) AS n_a, count(*) FILTER (WHERE NOT before) AS n_b,
         count(*) FILTER (WHERE before AND bad) AS e_a, count(*) FILTER (WHERE NOT before AND bad) AS e_b{lat_agg}
  FROM r
  WHERE v IS NOT NULL
  GROUP BY v
), y AS (
  -- got: how many there were after; usual: how many the rate before gives
  SELECT x.*, {got} AS got, {usual} AS usual, n_b - coalesce(n_a * b / nullif(a, 0), 0) AS extra
  FROM x, whole
)
SELECT v AS {value},
       concat_ws(', ',
         CASE WHEN n_a = 0 THEN 'new' END,
         CASE WHEN n_b = 0 AND -extra >= {extra} THEN 'none after' END,
         CASE WHEN n_a > 0 AND got >= {extra} AND got - usual >= {extra} AND got >= 1.5 * usual THEN {more} END,
         CASE WHEN n_b > 0 AND usual >= {extra} AND usual - got >= {extra} AND usual >= 1.5 * got THEN {fewer} END{lat_case}) AS change,
       n_a AS "{unit} before", n_b AS "{unit} after"{rates}{lat_out}
FROM y
ORDER BY abs(got - usual) DESC, got - usual DESC, abs(extra) DESC, n_a + n_b DESC, v
LIMIT {limit}`)
}

// shareChange says whether a figure's share is clearly above before (1) or
// below it (-1): a two-proportion z-test at 3 standard errors, one at least
// 1.5 times the other, and a few more (or fewer) than before would give.
// How many there were a minute must have moved as well, by a fifth: the
// same failures beside half the traffic, or beside debug logging someone
// turned on, are no change. ma and mb are the minutes either side.
func shareChange(a, b CompareCount, ma, mb float64) int {
	if a.Of < minAlertRequests || b.Of < minAlertRequests || ma <= 0 || mb <= 0 {
		return 0
	}
	pa, pb := float64(a.N)/float64(a.Of), float64(b.N)/float64(b.Of)
	p := float64(a.N+b.N) / float64(a.Of+b.Of)
	se := math.Sqrt(p * (1 - p) * (1/float64(a.Of) + 1/float64(b.Of)))
	if se == 0 || math.IsNaN(se) {
		return 0
	}
	z, extra := (pb-pa)/se, float64(b.N)-pa*float64(b.Of)
	ra, rb := float64(a.N)/ma, float64(b.N)/mb
	switch {
	case z >= 3 && pb >= 1.5*pa && extra >= compareExtra && rb >= 1.2*ra:
		return 1
	case z <= -3 && pa >= 1.5*pb && extra <= -compareExtra && ra >= 1.2*rb:
		return -1
	}
	return 0
}

// countChange says whether there were far more rows a minute after (1), or
// far fewer (-1): twice as many or half, and by more than chance.
func countChange(na, nb int64, ma, mb float64) int {
	if ma <= 0 || mb <= 0 {
		return 0
	}
	usual, got := float64(na)*mb/ma, float64(nb)
	least := math.Max(minAlertRequests, 3*math.Sqrt(math.Max(usual, got)))
	switch {
	case got >= 2*usual && got-usual >= least:
		return 1
	case usual >= 2*got && usual-got >= least:
		return -1
	}
	return 0
}

// judgeBoard works out a board's verdict and the sentences behind it.
// beforeFor and afterFor are how long each side is, and timed what takes
// the time compared (Lambda runs).
func (c *DeployComparison) judgeBoard(beforeFor, afterFor time.Duration, timed string, newErrs []newError, found []finding) {
	a, b := c.Sides[0], c.Sides[1]
	ma, mb := beforeFor.Minutes(), afterFor.Minutes()
	c.CountChange = countChange(a.Requests, b.Requests, ma, mb)
	counts := fmt.Sprintf("%s: %s before, %s after", upperFirst(c.Unit), commas(a.Requests), commas(b.Requests))
	if ma > 0 && mb > 0 && math.Abs(ma-mb) > 0.05*math.Max(ma, mb) {
		counts += fmt.Sprintf(" (%s and %s a minute: the logs don't cover as long either side)", perMinute(float64(a.Requests)/ma), perMinute(float64(b.Requests)/mb))
	}
	c.Findings = append(c.Findings, counts+".")
	few := a.Requests < minCompareRequests || b.Requests < minCompareRequests
	if few && c.CountChange == 0 {
		c.Verdict, c.Headline = "unknown", "Too few "+c.Unit+" to tell"
		c.Findings[0] = fmt.Sprintf("%s %s before and %s after: it takes %d either side.", commas(a.Requests), unitOf(a.Requests, c.Unit), commas(b.Requests), minCompareRequests)
		c.addNew(newErrs, found)
		return
	}
	var worse, better, changed []string
	note := func(change int, bad bool, more, fewer string) {
		what := more
		if change < 0 {
			what = fewer
		}
		switch {
		case change == 0:
		case !bad:
			changed = append(changed, what)
		case change > 0:
			worse = append(worse, what)
		default:
			better = append(better, what)
		}
	}
	var still []string
	for i := range c.Figures {
		f := &c.Figures[i]
		if !few {
			f.Change = shareChange(f.Before, f.After, ma, mb)
		}
		if f.Before.N == 0 && f.After.N == 0 {
			continue
		}
		note(f.Change, f.Bad, "more "+f.Name, "fewer "+f.Name)
		was, is := fmt.Sprintf("no %s before", f.Of), fmt.Sprintf("no %s after", f.Of)
		if n := f.Before; n.Of > 0 {
			was = fmt.Sprintf("%s of %s before (%s of %s)", pct(n.N, n.Of), f.Of, commas(n.N), commas(n.Of))
		}
		if n := f.After; n.Of > 0 {
			is = fmt.Sprintf("%s after (%s of %s)", pct(n.N, n.Of), commas(n.N), commas(n.Of))
		}
		s := fmt.Sprintf("%s: %s, %s", upperFirst(f.Name), was, is)
		if f.Change == 0 {
			still = append(still, s+".")
			continue
		}
		if f.Change > 0 {
			s += f.m.most(f.whoIs)
		}
		c.Findings = append(c.Findings, s+".")
	}
	if !few {
		c.LatChange = latChange(a, b)
	}
	note(c.LatChange, true, "slower "+timed, "faster "+timed)
	if a.P95 != nil || b.P95 != nil {
		s := fmt.Sprintf("p95 %s: %s before, %s after.", c.TimeName, p95Text(a), p95Text(b))
		if c.LatChange != 0 {
			c.Findings = append(c.Findings, s)
		} else {
			still = append(still, s)
		}
	}
	note(c.CountChange, false, "far more "+c.Unit, "far fewer "+c.Unit)
	if n := c.addNew(newErrs, found); n >= compareNewErrors && !few {
		worse = append(worse, plural(int64(len(newErrs)), "new error message"))
	}
	c.Findings = append(c.Findings, still...)

	var aside []string
	switch {
	case len(worse) > 0:
		c.Verdict, c.Headline = "worse", "Worse after: "+listAnd(worse)
		if len(better) > 0 {
			aside = append(aside, "but "+listAnd(better))
		}
		if len(changed) > 0 {
			aside = append(aside, "also "+listAnd(changed))
		}
	case len(better) > 0:
		c.Verdict, c.Headline = "better", "Better after: "+listAnd(better)
		if len(changed) > 0 {
			aside = append(aside, "also "+listAnd(changed))
		}
	case len(changed) > 0:
		c.Verdict, c.Headline = "changed", "Changed after: "+listAnd(changed)
	default:
		c.Verdict, c.Headline = "same", "No clear change after"
	}
	if len(aside) > 0 {
		c.Headline += " (" + strings.Join(aside, "; ") + ")"
	}
}

// addNew tells of the errors no earlier log line has, and the calls worth
// a look that weren't made before; it returns how often those errors were
// logged.
func (c *DeployComparison) addNew(newErrs []newError, found []finding) (logged int64) {
	for _, n := range newErrs {
		logged += n.events
	}
	if len(newErrs) > 0 {
		c.Findings = append(c.Findings, upperFirst(freshText(newErrorItems(newErrs), "error message", "", freshListed))+", in no earlier log line.")
	}
	if len(found) > 0 {
		c.Findings = append(c.Findings, upperFirst(freshText(findingItems(found), "call", "", freshListed))+", worth a look and not made in the time before.")
	}
	return logged
}

// perMinute writes a rate: 12.5, or 1,200.
func perMinute(v float64) string {
	if v >= 100 {
		return commas(int64(math.Round(v)))
	}
	return fmt.Sprintf("%.1f", v)
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

// listAnd is a list as a sentence has it: a, b and c.
func listAnd(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}
