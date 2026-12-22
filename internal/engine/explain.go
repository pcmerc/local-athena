package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Explaining a spike: a stretch of the dashboard's range (dragged across on
// a chart) against the rest of the range, with the same filters, by the
// "what changed" panel's measure. A short spike gets hours of baseline, so
// what is out of the ordinary in it stands out. Requests are compared as
// shares of all requests, as the two periods differ in length.

// ExplainRequest is a dashboard (its table, range and filters) and the
// stretch of its range to explain, [SelFrom, SelTo).
type ExplainRequest struct {
	DashboardRequest
	SelFrom string `json:"sel_from"`
	SelTo   string `json:"sel_to"`
}

// Explanation is what stands out in the stretch against the rest of the
// range.
type Explanation struct {
	// Kind is the dashboard's: http, or a board's (waf, vpc). A board's
	// figures count Unit (requests, flows) and those turned away, BadName
	// (blocked, rejected), in place of errors and latency.
	Kind      string `json:"kind"`
	Unit      string `json:"unit,omitempty"`
	BadName   string `json:"bad_name,omitempty"`
	Table     string `json:"table"`
	From      string `json:"from"` // the stretch
	To        string `json:"to"`
	RangeFrom string `json:"range_from"` // the dashboard's range: the rest of it is the baseline
	RangeTo   string `json:"range_to"`
	// The stretch's figures, and the rest of the range's.
	Selected ExplainFigures `json:"selected"`
	Rest     ExplainFigures `json:"rest"`
	// Result has the what changed panel's columns: what, value, change,
	// before (the rest of the range), now (the stretch), impact, filter_key.
	Result *Result `json:"result"`
	SQL    string  `json:"sql"`
	// Few is what the stretch's errors have in common, when it has only a
	// few of them.
	Few *ExplainFew `json:"few,omitempty"`
	// Health is how the load balancer's targets did in their health checks
	// in the stretch; nil without logs of any made then.
	Health  *ExplainHealth `json:"health,omitempty"`
	Elapsed float64        `json:"elapsed_ms"`
}

// ExplainFigures are a period's requests, their rate per minute, 5xx and
// 4xx rates (%) and p95 (seconds); nil where there is nothing to measure.
// On a board, Bad is the share turned away (%) instead.
type ExplainFigures struct {
	Requests int64    `json:"requests"`
	PerMin   float64  `json:"per_min"`
	R5       *float64 `json:"r5"`
	R4       *float64 `json:"r4"`
	P95      *float64 `json:"p95"`
	Bad      *float64 `json:"bad,omitempty"`
}

// ErrExplainRange is a stretch Explain can't compare with the rest.
var ErrExplainRange = errors.New("explain")

// Explain compares the stretch of a dashboard's range with the rest of it.
func (e *Engine) Explain(ctx context.Context, req ExplainRequest) (*Explanation, error) {
	started := time.Now()
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	sf, err := ParseTime(req.SelFrom)
	if err != nil {
		return nil, err
	}
	st, err := ParseTime(req.SelTo)
	if err != nil {
		return nil, err
	}
	if sf.Before(sc.from) {
		sf = sc.from
	}
	if st.After(sc.to) {
		st = sc.to
	}
	switch {
	case !st.After(sf):
		return nil, fmt.Errorf("%w: pick a stretch of time inside the range", ErrExplainRange)
	case !sf.After(sc.from) && !st.Before(sc.to):
		return nil, fmt.Errorf("%w: the stretch is the whole range, which leaves nothing to compare it with; widen the range first", ErrExplainRange)
	}
	if sc.board != nil {
		return e.explainBoard(ctx, sc, req, sf, st, started)
	}
	t, spec := sc.tbl.name, sc.spec
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))
	sel := fmt.Sprintf("(time >= %s AND time < %s)", tsLiteral(sf), tsLiteral(st))
	fields := strings.NewReplacer(
		"{status}", spec.Status, "{lat}", spec.Latency, "{path}", e.pathSQL(spec.Path),
		"{target}", spec.Target, "{group}", spec.Group, "{client}", spec.Client, "{ua}", spec.UserAgent,
	)
	// The list shows its SQL, to run again from the SQL view, so it quotes
	// the filters' values, as the dashboard's panels do; the totals only run
	// here, so they bind them as parameters, as Before/after's do.
	where := strings.Join(append([]string{inRange}, sc.conds...), "\n  AND ")
	var args sqlArgs
	bound, err := e.httpConds(spec, t, sc.filter, args.bind)
	if err != nil {
		return nil, err
	}
	whereBound := strings.Join(append([]string{inRange}, bound...), "\n  AND ")
	// Filled last, so a filter's value is never read as a placeholder.
	fill := func(where string) *strings.Replacer {
		return strings.NewReplacer("{t}", t, "{prev_where}", where, "{cur}", sel)
	}
	q := func(s string) string { return fill(where).Replace(fields.Replace(s)) }

	x := &Explanation{Kind: "http", Table: t, From: FormatTime(sf, "TIMESTAMP"), To: FormatTime(st, "TIMESTAMP"),
		RangeFrom: FormatTime(sc.from, "TIMESTAMP"), RangeTo: FormatTime(sc.to, "TIMESTAMP")}
	var n, bn, n5, bn5, n4, bn4 int64
	var p95, bp95 sql.NullFloat64
	err = e.db.QueryRowContext(ctx, fill(whereBound).Replace(fields.Replace(`SELECT
  count(*) FILTER (WHERE {cur}), count(*) FILTER (WHERE NOT {cur}),
  count(*) FILTER (WHERE {cur} AND {status} >= 500), count(*) FILTER (WHERE NOT {cur} AND {status} >= 500),
  count(*) FILTER (WHERE {cur} AND {status} BETWEEN 400 AND 499), count(*) FILTER (WHERE NOT {cur} AND {status} BETWEEN 400 AND 499),
  quantile_cont({lat}, 0.95) FILTER (WHERE {cur} AND ({lat}) >= 0),
  quantile_cont({lat}, 0.95) FILTER (WHERE NOT {cur} AND ({lat}) >= 0)
FROM {t}
WHERE {prev_where}`)), args...).Scan(&n, &bn, &n5, &bn5, &n4, &bn4, &p95, &bp95)
	if err != nil {
		return nil, explainErr(ctx, err)
	}
	selMin := st.Sub(sf).Minutes()
	restMin := sc.to.Sub(sc.from).Minutes() - selMin
	x.Selected = figures(n, n5, n4, p95, selMin)
	x.Rest = figures(bn, bn5, bn4, bp95, restMin)

	sources := e.severalSources()
	if c := changesSQL(spec, req.Filter, e.opts.GeoIP != nil, sources, true); c != "" && n > 0 && bn > 0 {
		x.SQL = q(c)
		if x.Result, err = e.Query(ctx, x.SQL, 100, ""); err != nil {
			return nil, explainErr(ctx, err)
		}
	}
	// The few 5xx; without any, the few 4xx.
	few, rest, class, cond := n5, bn5, "5xx", "{status} >= 500"
	if n5 == 0 {
		few, rest, class, cond = n4, bn4, "4xx", "{status} BETWEEN 400 AND 499"
	}
	if x.Few, err = e.explainFew(ctx, few, rest, class+" "+unitOf(few, "responses"), "requests", cond,
		httpDims(spec, e.opts.GeoIP != nil, sources), httpFiltered(req.Filter), q); err != nil {
		return nil, explainErr(ctx, err)
	}
	if x.Health, err = e.explainHealth(ctx, sc.tbl, sc.filter, sc.from, sc.to, sf, st); err != nil {
		return nil, explainErr(ctx, err)
	}
	x.Elapsed = float64(time.Since(started).Microseconds()) / 1000
	return x, nil
}

func figures(n, n5, n4 int64, p95 sql.NullFloat64, minutes float64) ExplainFigures {
	f := ExplainFigures{Requests: n}
	if minutes > 0 {
		f.PerMin = float64(n) / minutes
	}
	if n > 0 {
		r5, r4 := 100*float64(n5)/float64(n), 100*float64(n4)/float64(n)
		f.R5, f.R4 = &r5, &r4
	}
	if p95.Valid {
		f.P95 = &p95.Float64
	}
	return f
}

func explainErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ErrCancelled
	}
	return err
}
