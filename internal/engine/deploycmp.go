package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// DeployCompareRequest asks how requests (or a board's flows, calls or
// events) went either side of a moment: a deploy found in the logs, or any
// event on the charts.
type DeployCompareRequest struct {
	Table string `json:"table"`
	// Filter: the dashboard's filters, but for status and response time,
	// which would decide the answer.
	Filter DashboardFilter `json:"filter"`
	At     string          `json:"at"`               // the moment, RFC 3339
	Window int             `json:"window,omitempty"` // minutes each side: 5 to 1440, 30 by default
	// Redact: as a copy to share, with every value redacted by its column's
	// role before anything is said of it, and no SQL.
	Redact bool `json:"redact,omitempty"`
}

// A DeploySide is one set of requests compared.
type DeploySide struct {
	// Key: before; after (on the new targets, when the moment brought new
	// ones, else every request after); others (the other targets after).
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Requests int64    `json:"requests"`
	S4xx     int64    `json:"s4xx"`
	S5xx     int64    `json:"s5xx"`
	Timed    int64    `json:"timed"` // requests with a response time
	P50      *float64 `json:"p50"`   // seconds; null with none timed
	P95      *float64 `json:"p95"`
	P99      *float64 `json:"p99"`
}

// DeployComparison is what /api/deploy-compare returns.
type DeployComparison struct {
	// Kind: http, or a board's (boardcmp.go), whose sides count its Unit
	// (flows, calls) and not requests by status.
	Kind   string `json:"kind"`
	Unit   string `json:"unit"`
	Table  string `json:"table"`
	At     string `json:"at"`
	Window int    `json:"window"` // minutes each side
	// ByTarget: servers started taking requests at the moment, and the
	// requests after are theirs; otherwise every request after.
	ByTarget   bool     `json:"by_target"`
	NewTargets []string `json:"new_targets"` // the first few, sorted
	NNew       int      `json:"n_new"`
	// Sides: before and after, then the other targets after when any
	// served then (the same hours' traffic on the old version).
	Sides []DeploySide `json:"sides"`
	// Verdict is worse, better, same or unknown (too few requests), or on a
	// board changed (neither worse nor better in itself), with a headline
	// and the sentences behind it.
	Verdict  string   `json:"verdict"`
	Headline string   `json:"headline"`
	Findings []string `json:"findings"`
	// ErrChange and LatChange: whether the 5xx rate and p95 after are
	// clearly above before (1), below it (-1), or neither (0).
	ErrChange int `json:"err_change"`
	LatChange int `json:"lat_change"`
	// Paths compares before and after per path, the most extra 5xx first;
	// Targets lists the targets either side (null when the logs' targets
	// aren't servers).
	Paths   *DashboardPanel `json:"paths"`
	Targets *DashboardPanel `json:"targets"`
	// TimeName is what the times are of: target time.
	TimeName string `json:"time_name,omitempty"`
	// For a board: its figures either side, whether there were far more of
	// its Unit after (1) or far fewer (-1), what changed most, and its
	// rules, paths or functions either side.
	Figures     []CompareFigure `json:"figures,omitempty"`
	CountChange int             `json:"count_change,omitempty"`
	Changed     *DashboardPanel `json:"changed,omitempty"`
	Lists       []CompareList   `json:"lists,omitempty"`
	ElapsedMS   float64         `json:"elapsed_ms"`
}

const (
	defaultCompareWindow = 30   // minutes
	maxCompareWindow     = 1440 // a day
	minCompareWindow     = 5
	// minCompareRequests: fewer on either side and there is no verdict.
	minCompareRequests = 50
	maxNewListed       = 10
)

// DeployCompare compares the requests in the window before req.At with
// those after it: on the targets that started at that moment, if any did,
// else all of them.
func (e *Engine) DeployCompare(ctx context.Context, req DeployCompareRequest) (*DeployComparison, error) {
	started := time.Now()
	if req.Redact && e.opts.Redactor == nil {
		return nil, ErrNoRedact
	}
	at, err := ParseTime(req.At)
	if err != nil {
		return nil, err
	}
	at = at.Truncate(time.Second)
	win := req.Window
	if win == 0 {
		win = defaultCompareWindow
	}
	if win < minCompareWindow || win > maxCompareWindow {
		return nil, fmt.Errorf("the window must be %d to %d minutes", minCompareWindow, maxCompareWindow)
	}
	w := time.Duration(win) * time.Minute
	// The answer is about errors and response times: filtering on them
	// would decide it.
	f := req.Filter
	f.Status, f.Latency = "", ""
	ask := DashboardRequest{Table: req.Table, From: at.Add(-w).Format(time.RFC3339), To: at.Add(w).Format(time.RFC3339), Filter: f}
	sc, err := e.scope(ctx, ask)
	if err != nil {
		return nil, err
	}
	if sc.board != nil && f != f.withoutOutcome() {
		ask.Filter = f.withoutOutcome()
		if sc, err = e.scope(ctx, ask); err != nil {
			return nil, err
		}
	}
	if !at.After(sc.dataFrom) || !at.Before(sc.dataTo) {
		return nil, fmt.Errorf("%s is outside the logs (%s to %s)", at.Format(time.RFC3339),
			sc.dataFrom.Format(time.RFC3339), sc.dataTo.Format(time.RFC3339))
	}
	from, to := sc.from, sc.to
	if from.Before(sc.dataFrom) {
		from = sc.dataFrom
	}
	if to.After(sc.dataTo) {
		to = sc.dataTo
	}
	out := &DeployComparison{Kind: "http", Unit: "requests", Table: sc.tbl.name, At: at.Format(time.RFC3339), Window: win, NewTargets: []string{}, Findings: []string{}}
	if sc.board != nil {
		if err := e.compareBoard(ctx, sc, out, from, at, to, req.Redact); err != nil {
			return nil, err
		}
		out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
		return out, nil
	}
	spec, t := sc.spec, sc.tbl.name
	span := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	// The paths and targets tables show their SQL, so it quotes the
	// filters' values, as the dashboard's panels do; the queries that only
	// run here bind them as parameters (whereArgs, ntArgs).
	where := strings.Join(append([]string{span}, sc.conds...), "\n  AND ")
	var whereArgs, ntArgs sqlArgs
	// sc.filter, not f: a redacted link's labels turned back into values,
	// as in sc.conds, so both kinds of query count the same requests.
	bound, err := e.httpConds(spec, t, sc.filter, whereArgs.bind)
	if err != nil {
		return nil, err
	}
	whereBound := strings.Join(append([]string{span}, bound...), "\n  AND ")

	// New targets: servers whose first request in the window is at the
	// moment or after. Only the load balancer and source filters apply, as
	// for deploy marks: a path filter would make targets seem new.
	cte, cteBound, side := "", "", fmt.Sprintf("CASE WHEN time < %s THEN 'before' ELSE 'after' END", tsLiteral(at))
	var cteArgs sqlArgs
	if spec.Backend != "" {
		ntSQL := func(lit func(string) string) (string, error) {
			tconds, err := DashboardFilter{Group: req.Filter.Group}.where(spec, t, false, e.opts.Routes != nil, lit)
			if err != nil {
				return "", err
			}
			if tconds, err = e.sourceCond(tconds, req.Filter.Source, lit); err != nil {
				return "", err
			}
			ntWhere := strings.Join(append([]string{span, "(" + spec.Backend + ") IS NOT NULL"}, tconds...), "\n    AND ")
			return fmt.Sprintf("nt AS (\n  SELECT CAST(%s AS VARCHAR) AS b FROM %s\n  WHERE %s\n  GROUP BY 1\n  HAVING min(time) >= %s\n)",
				spec.Backend, t, ntWhere, tsLiteral(at)), nil
		}
		nt, err := ntSQL(quote)
		if err != nil {
			return nil, err
		}
		ntBound, err := ntSQL(ntArgs.bind)
		if err != nil {
			return nil, err
		}
		rows, err := e.db.QueryContext(ctx, "WITH "+ntBound+"\nSELECT b FROM nt ORDER BY b", ntArgs...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var b string
			if err := rows.Scan(&b); err != nil {
				rows.Close()
				return nil, err
			}
			out.NNew++
			if len(out.NewTargets) < maxNewListed {
				out.NewTargets = append(out.NewTargets, b)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if out.NNew > 0 {
			out.ByTarget = true
			cte, cteBound, cteArgs = "WITH "+nt+",\n", "WITH "+ntBound+",\n", ntArgs
			side = fmt.Sprintf("CASE WHEN time < %s THEN 'before' WHEN CAST(%s AS VARCHAR) IN (SELECT b FROM nt) THEN 'after' ELSE 'others' END",
				tsLiteral(at), spec.Backend)
		}
	}
	isNew := "false"
	if cte == "" {
		cte, cteBound = "WITH ", "WITH "
	} else {
		isNew = "b IN (SELECT b FROM nt)"
	}
	fields := strings.NewReplacer(
		"{status}", spec.Status, "{lat}", spec.Latency, "{ok}", "("+spec.Latency+") >= 0",
		"{path}", e.pathSQL(spec.Path), "{backend}", spec.Backend,
		"{target_col}", snake(spec.Labels.Target),
	)
	fill := strings.NewReplacer("{t}", t, "{where}", where, "{side}", side, "{at}", tsLiteral(at), "{cte}", cte, "{is_new}", isNew)
	q := func(s string) string { return fill.Replace(fields.Replace(s)) }
	fillBound := strings.NewReplacer("{t}", t, "{where}", whereBound, "{side}", side, "{at}", tsLiteral(at), "{cte}", cteBound, "{is_new}", isNew)
	// The sides' query names nt's placeholders, then the filters'.
	sidesArgs := append(append([]any{}, cteArgs...), whereArgs...)

	sidesQ := fillBound.Replace(fields.Replace(`{cte}r AS (
  SELECT {side} AS side, {status} AS status, CASE WHEN {ok} THEN {lat} END AS lat
  FROM {t}
  WHERE {where}
)
SELECT side, count(*), count(*) FILTER (WHERE status BETWEEN 400 AND 499),
       count(*) FILTER (WHERE status >= 500), count(lat),
       quantile_cont(lat, 0.50), quantile_cont(lat, 0.95), quantile_cont(lat, 0.99)
FROM r
GROUP BY side`))
	pathsQ := q(`{cte}r AS (
  SELECT {path} AS path, {side} AS side, {status} AS status, CASE WHEN {ok} THEN {lat} END AS lat
  FROM {t}
  WHERE {where}
), x AS (
  SELECT path,
         count(*) FILTER (WHERE side = 'before') AS n_a,
         count(*) FILTER (WHERE side = 'after') AS n_b,
         count(*) FILTER (WHERE side = 'before' AND status >= 500) AS e_a,
         count(*) FILTER (WHERE side = 'after' AND status >= 500) AS e_b,
         quantile_cont(lat, 0.95) FILTER (WHERE side = 'before') AS p_a,
         quantile_cont(lat, 0.95) FILTER (WHERE side = 'after') AS p_b
  FROM r
  WHERE side <> 'others'
  GROUP BY path
), y AS (
  -- extra: 5xx after past what the rate before would give
  SELECT *, e_b - CASE WHEN n_a > 0 THEN e_a * n_b / n_a ELSE 0 END AS extra FROM x
)
SELECT path,
       concat_ws(', ',
         CASE WHEN n_a = 0 THEN 'new path' END,
         CASE WHEN n_b = 0 THEN 'none after' END,
         CASE WHEN n_a > 0 AND n_b > 0 AND e_b >= 5 AND 100.0 * e_b / n_b - 100.0 * e_a / n_a >= 1 THEN 'more 5xx' END,
         CASE WHEN n_a > 0 AND n_b > 0 AND e_a >= 5 AND 100.0 * e_a / n_a - 100.0 * e_b / n_b >= 1 THEN 'fewer 5xx' END,
         CASE WHEN n_a >= 20 AND n_b >= 20 AND p_b >= 1.25 * p_a AND p_b - p_a >= 0.02 THEN 'slower' END,
         CASE WHEN n_a >= 20 AND n_b >= 20 AND p_a >= 1.25 * p_b AND p_a - p_b >= 0.02 THEN 'faster' END) AS change,
       n_a AS requests_before, n_b AS requests_after,
       round(100.0 * e_a / nullif(n_a, 0), 2) AS "5xx % before",
       round(100.0 * e_b / nullif(n_b, 0), 2) AS "5xx % after",
       round(extra) AS extra_5xx,
       round(p_a, 3) AS p95_s_before, round(p_b, 3) AS p95_s_after
FROM y
ORDER BY extra DESC, (coalesce(p_b, 0) - coalesce(p_a, 0)) * n_b DESC, n_a + n_b DESC, path
LIMIT 25`)
	queries := map[string]string{"paths": pathsQ}
	if spec.Backend != "" {
		queries["targets"] = q(`{cte}r AS (
  SELECT CAST({backend} AS VARCHAR) AS b, {side} AS side, {status} AS status, CASE WHEN {ok} THEN {lat} END AS lat
  FROM {t}
  WHERE {where}
    AND ({backend}) IS NOT NULL
)
SELECT b AS {target_col},
       CASE WHEN {is_new} THEN 'new'
            WHEN count(*) FILTER (WHERE side <> 'before') = 0 THEN 'gone'
            ELSE 'kept' END AS change,
       count(*) FILTER (WHERE side = 'before') AS requests_before,
       count(*) FILTER (WHERE side <> 'before') AS requests_after,
       count(*) FILTER (WHERE side <> 'before' AND status >= 500) AS "5xx after",
       round(100.0 * count(*) FILTER (WHERE side <> 'before' AND status >= 500) / nullif(count(*) FILTER (WHERE side <> 'before'), 0), 2) AS "5xx % after",
       round(quantile_cont(lat, 0.95) FILTER (WHERE side <> 'before'), 3) AS p95_s_after
FROM r
GROUP BY b, {is_new}
ORDER BY "5xx after" DESC, requests_after DESC, b
LIMIT 25`)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		sides    = map[string]*DeploySide{}
	)
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		rows, err := e.db.QueryContext(ctx, sidesQ, sidesArgs...)
		if err != nil {
			fail(fmt.Errorf("sides: %w", err))
			return
		}
		defer rows.Close()
		for rows.Next() {
			s := &DeploySide{}
			if err := rows.Scan(&s.Key, &s.Requests, &s.S4xx, &s.S5xx, &s.Timed, &s.P50, &s.P95, &s.P99); err != nil {
				fail(err)
				return
			}
			mu.Lock()
			sides[s.Key] = s
			mu.Unlock()
		}
		if err := rows.Err(); err != nil {
			fail(err)
		}
	}()
	for name, sq := range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.Query(ctx, sq, 1000, "")
			if err != nil {
				fail(fmt.Errorf("%s: %w", name, err))
				return
			}
			mu.Lock()
			defer mu.Unlock()
			p := &DashboardPanel{SQL: sq + ";", Result: res}
			if name == "paths" {
				out.Paths = p
			} else {
				out.Targets = p
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		if errors.Is(firstErr, ErrCancelled) {
			return nil, ErrCancelled
		}
		return nil, firstErr
	}

	after := "After"
	if out.ByTarget {
		after = "New " + strings.ToLower(spec.Labels.Target) + "s"
	}
	for _, k := range []struct{ key, name string }{{"before", "Before"}, {"after", after}, {"others", "Other " + strings.ToLower(spec.Labels.Target) + "s after"}} {
		s := sides[k.key]
		if s == nil {
			if k.key == "others" {
				continue
			}
			s = &DeploySide{Key: k.key}
		}
		s.Name = k.name
		s.From, s.To = at.Format(time.RFC3339), to.Format(time.RFC3339)
		if k.key == "before" {
			s.From, s.To = from.Format(time.RFC3339), at.Format(time.RFC3339)
		}
		out.Sides = append(out.Sides, *s)
	}
	if req.Redact {
		redactComparison(e.opts.Redactor, out, nil, nil)
	}
	if out.TimeName = spec.Labels.Latency; out.TimeName == "" {
		out.TimeName = "response time"
	}
	out.judge(strings.ToLower(spec.Labels.Target))
	out.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return out, nil
}

// errChange says whether b's 5xx rate is clearly above a's (1) or below
// it (-1): a two-proportion z-test at 3 standard errors, at least half a
// percentage point apart, and one at least 1.5 times the other.
func errChange(a, b DeploySide) int {
	if a.Requests == 0 || b.Requests == 0 {
		return 0
	}
	pa, pb := float64(a.S5xx)/float64(a.Requests), float64(b.S5xx)/float64(b.Requests)
	p := float64(a.S5xx+b.S5xx) / float64(a.Requests+b.Requests)
	se := math.Sqrt(p * (1 - p) * (1/float64(a.Requests) + 1/float64(b.Requests)))
	if se == 0 {
		return 0
	}
	z := (pb - pa) / se
	switch {
	case z >= 3 && pb-pa >= 0.005 && pb >= 1.5*pa:
		return 1
	case z <= -3 && pa-pb >= 0.005 && pa >= 1.5*pb:
		return -1
	}
	return 0
}

// latChange: whether b's p95 is clearly above a's (1) or below it (-1),
// by a quarter and at least 20 ms, with enough timed requests either side.
func latChange(a, b DeploySide) int {
	if a.P95 == nil || b.P95 == nil || a.Timed < minCompareRequests || b.Timed < minCompareRequests {
		return 0
	}
	x, y := *a.P95, *b.P95
	switch {
	case y >= 1.25*x && y-x >= 0.02:
		return 1
	case x >= 1.25*y && x-y >= 0.02:
		return -1
	}
	return 0
}

func pct(n, of int64) string {
	if of == 0 {
		return "-"
	}
	v := 100 * float64(n) / float64(of)
	if v != 0 && v < 0.1 {
		return fmt.Sprintf("%.2f%%", v)
	}
	return fmt.Sprintf("%.1f%%", v)
}

func p95Text(s DeploySide) string {
	if s.P95 == nil {
		return "-"
	}
	return fmtSeconds(*s.P95)
}

// judge works out the verdict and the sentences behind it.
func (c *DeployComparison) judge(target string) {
	var a, b DeploySide
	var others *DeploySide
	for i := range c.Sides {
		switch c.Sides[i].Key {
		case "before":
			a = c.Sides[i]
		case "after":
			b = c.Sides[i]
		case "others":
			others = &c.Sides[i]
		}
	}
	where := "after"
	if c.ByTarget {
		where = "on the new " + target + "s"
	}
	if a.Requests < minCompareRequests || b.Requests < minCompareRequests {
		c.Verdict, c.Headline = "unknown", "Too few requests to tell"
		c.Findings = append(c.Findings, fmt.Sprintf("%s before and %s %s: it takes %d either side.",
			plural(a.Requests, "request"), plural(b.Requests, "request"), where, minCompareRequests))
		return
	}
	ec, lc := errChange(a, b), latChange(a, b)
	c.ErrChange, c.LatChange = ec, lc
	c.Findings = append(c.Findings,
		fmt.Sprintf("5xx errors: %s of requests before (%d of %d), %s %s (%d of %d).",
			pct(a.S5xx, a.Requests), a.S5xx, a.Requests, pct(b.S5xx, b.Requests), where, b.S5xx, b.Requests))
	if a.P95 != nil || b.P95 != nil {
		c.Findings = append(c.Findings, fmt.Sprintf("p95 %s: %s before, %s %s.", c.TimeName, p95Text(a), p95Text(b), where))
	}

	// Where the extra errors are: the path with the most, and with several
	// new targets, one that answered most of them. Worth saying when the
	// rise is clear, or when there are a few more than before.
	more := ec > 0 || b.S5xx >= 10 && float64(b.S5xx)/float64(b.Requests) > float64(a.S5xx)/float64(a.Requests)
	if more && c.Paths != nil && c.Paths.Result != nil && len(c.Paths.Result.Rows) > 0 {
		r := c.Paths.Result
		path, _ := cell(r, 0, "path").(string)
		extra, _ := asFloat(cell(r, 0, "extra_5xx"))
		before, _ := asFloat(cell(r, 0, "5xx % before"))
		after, _ := asFloat(cell(r, 0, "5xx % after"))
		if path != "" && extra > 0 {
			c.Findings = append(c.Findings, fmt.Sprintf("The most extra 5xx are on %s: %.1f%% before, %.1f%% %s.", path, before, after, where))
		}
	}
	if more && c.ByTarget && c.NNew > 1 && c.Targets != nil && c.Targets.Result != nil {
		r := c.Targets.Result
		for i := range r.Rows {
			if ch, _ := cell(r, i, "change").(string); ch != "new" {
				continue
			}
			n, _ := asFloat(cell(r, i, "5xx after"))
			share, _ := asFloat(cell(r, i, "5xx % after"))
			if b.S5xx > 0 && n >= 0.6*float64(b.S5xx) {
				name, _ := cell(r, i, r.Columns[0]).(string)
				c.Findings = append(c.Findings, fmt.Sprintf("One new %s answered %.0f of the %d: %s, with 5xx on %.1f%% of its requests.",
					target, n, b.S5xx, name, share))
			}
			break // the rows are by 5xx after, most first
		}
	}
	// The old version in the same hours tells a bad deploy from a bad hour.
	if others != nil && others.Requests >= minCompareRequests && (ec > 0 || lc > 0) {
		oe, ol := errChange(a, *others), latChange(a, *others)
		switch {
		case ec > 0 && oe > 0 || lc > 0 && ol > 0:
			c.Findings = append(c.Findings, fmt.Sprintf("The other %ss got worse too (5xx %s, p95 %s), so the cause may be something other than the deploy.",
				target, pct(others.S5xx, others.Requests), p95Text(*others)))
		default:
			c.Findings = append(c.Findings, fmt.Sprintf("The other %ss serving at the same time stayed as they were (5xx %s, p95 %s): the change is on the new ones.",
				target, pct(others.S5xx, others.Requests), p95Text(*others)))
		}
	}

	var worse, better []string
	switch ec {
	case 1:
		worse = append(worse, "more 5xx errors")
	case -1:
		better = append(better, "fewer 5xx errors")
	}
	switch lc {
	case 1:
		worse = append(worse, "slower")
	case -1:
		better = append(better, "faster")
	}
	switch {
	case len(worse) > 0:
		c.Verdict = "worse"
		c.Headline = "Worse " + where + ": " + strings.Join(worse, " and ")
		if len(better) > 0 {
			c.Headline += " (but " + strings.Join(better, " and ") + ")"
		}
	case len(better) > 0:
		c.Verdict = "better"
		c.Headline = "Better " + where + ": " + strings.Join(better, " and ")
	default:
		c.Verdict = "same"
		c.Headline = "No clear change " + where
	}
	if c.ByTarget {
		sort.Strings(c.NewTargets)
	}
}

// cell is row i's value in the named column, or nil.
func cell(r *Result, i int, name string) any {
	if i >= len(r.Rows) {
		return nil
	}
	return cellOf(r, r.Rows[i], name)
}

// cellOf is the value in one of r's rows in the named column, or nil.
func cellOf(r *Result, row []any, name string) any {
	for j, c := range r.Columns {
		if c == name {
			return row[j]
		}
	}
	return nil
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case int:
		return float64(x), true
	}
	return 0, false
}
