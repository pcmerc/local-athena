package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ExplainHealth is what the health check logs say of an ALB dashboard's
// targets in the stretch to explain.
type ExplainHealth struct {
	Table string `json:"table"`
	// Checked and Failing count the targets: those checked in the stretch,
	// and those of them with an outage in it.
	Checked int64 `json:"checked"`
	Failing int64 `json:"failing"`
	// With any failing, Bad is the stretch's 5xx responses, and FailingBad
	// those of them to requests sent to a failing target.
	Bad        int64 `json:"bad"`
	FailingBad int64 `json:"failing_bad"`
	// Requests is all of them, with any failing.
	Requests int64 `json:"requests"`
	// Outages are the stretches of failed checks that went on in it, the
	// one whose target answered most of the 5xx first. Each may have begun
	// before the stretch, and ended after it.
	Outages []ExplainOutage `json:"outages"`
}

// ExplainOutage is an outage, and how many requests its target had in the
// stretch to explain: all of them, and the 5xx.
type ExplainOutage struct {
	HealthOutage
	Requests int64 `json:"requests"`
	Bad      int64 `json:"bad"`
	// Filter is the target as the dashboard filters by it, when it had
	// requests in the stretch.
	Filter string `json:"filter,omitempty"`
}

// explainHealth says which of t's targets that f picks were failing their
// health checks in [sf, st), and how many of the 5xx then were for requests
// sent to them; an outage is followed back to from, and on to to. nil when
// there are no logs of checks then.
func (e *Engine) explainHealth(ctx context.Context, t *tableSet, f DashboardFilter, from, to, sf, st time.Time) (*ExplainHealth, error) {
	out := &ExplainHealth{Table: e.healthTable(t.format), Outages: []ExplainOutage{}}
	if out.Table == "" {
		return nil, nil
	}
	var args sqlArgs
	where := healthWhere(f.Group, f.Target, sf, st, &args)
	if err := e.db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(DISTINCT (%s, %s)) FROM %s WHERE %s", healthGroup, healthTarget, out.Table, where), args...).Scan(&out.Checked); err != nil {
		return nil, err
	}
	if out.Checked == 0 {
		return nil, nil
	}
	hs, err := e.healthOutages(ctx, t.format, f.Group, f.Target, from, to, sf, st)
	if err != nil || len(hs) == 0 {
		return out, err
	}
	failing := map[[2]string]bool{}
	for _, h := range hs {
		failing[[2]string{h.Group, h.Target}] = true
		out.Outages = append(out.Outages, ExplainOutage{HealthOutage: h})
	}
	out.Failing = int64(len(failing))

	// The requests sent to each target then, by the dashboard's filters.
	args = nil
	spec := t.format.Dash
	conds, err := e.httpConds(spec, t.name, f, args.bind)
	if err != nil {
		return nil, err
	}
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf("SELECT %s, count(*), count(*) FILTER (WHERE %s >= 500) FROM %s WHERE %s GROUP BY 1",
		spec.Target, spec.Status, t.name, strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sf), tsLiteral(st))}, conds...), " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var target string
		var n, bad int64
		if err := rows.Scan(&target, &n, &bad); err != nil {
			return nil, err
		}
		out.Requests += n
		out.Bad += bad
		hit := false
		for i := range out.Outages {
			if o := &out.Outages[i]; o.addr == target {
				o.Requests, o.Bad, o.Filter, hit = n, bad, target, true
			}
		}
		if hit {
			out.FailingBad += bad
		}
	}
	// Those with none in common stay in order of time.
	slices.SortStableFunc(out.Outages, func(a, b ExplainOutage) int { return int(b.Bad - a.Bad) })
	return out, rows.Err()
}
