package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// A Deploy is a change in which servers answered, read from the logs: new
// targets that started taking requests and old ones that stopped, close
// together in time. Most are deploys (rolling or blue/green) or scaling;
// some are targets failing their health checks.
type Deploy struct {
	Time    string   `json:"time"`
	Label   string   `json:"label"`
	Group   string   `json:"group,omitempty"` // the load balancer
	Added   []string `json:"added"`           // the first few, sorted
	Removed []string `json:"removed"`
	NAdded  int      `json:"n_added"`
	NRemove int      `json:"n_removed"`
	t       time.Time
}

const (
	// deployQuiet is the least time without a request from a target, before
	// its first or after its last, for that to count as it coming or going.
	deployQuiet = 30 * time.Minute
	// deployQuietRequests: and at least this many of its own usual gaps, so
	// a target that gets a request now and then doesn't come and go.
	deployQuietRequests = 10
	// deployMinRequests is how many requests a target needs in the window.
	deployMinRequests = 10
	// deployGap: changes closer than this are one deploy.
	deployGap       = 15 * time.Minute
	maxDeploys      = 50
	maxDeployListed = 20
)

// deploys finds the target changes in [from, to): targets whose first or
// last request in a wider window falls in the range, with the quiet time
// around it to show that it really started or stopped then. Only the
// load balancer filter applies: a status or path filter would make
// targets seem to come and go.
func (e *Engine) deploys(ctx context.Context, t string, spec *logformat.Dash, group string, from, to, dataFrom, dataTo time.Time) ([]Deploy, error) {
	if spec.Backend == "" {
		return nil, nil
	}
	margin := to.Sub(from)
	if margin < 2*time.Hour {
		margin = 2 * time.Hour
	}
	lookFrom, lookTo := from.Add(-margin), to.Add(margin)
	if lookFrom.Before(dataFrom) {
		lookFrom = dataFrom
	}
	if lookTo.After(dataTo) {
		lookTo = dataTo
	}
	where := fmt.Sprintf("time >= %s AND time < %s AND (%s) IS NOT NULL", tsLiteral(lookFrom), tsLiteral(lookTo), spec.Backend)
	var args []any
	if group != "" {
		// The filter comes from the request: a bind parameter, never SQL text.
		where += fmt.Sprintf(" AND CAST(%s AS VARCHAR) = ?", spec.Group)
		args = append(args, group)
	}
	// Requests per target and minute, then each target's gaps: a start is a
	// minute with nothing from that target for the quiet time before it (in
	// the window), an end one with nothing for the quiet time after it. The
	// quiet time is at least deployQuietRequests of the target's average
	// gap, so one asked now and then doesn't come and go.
	q := fmt.Sprintf(`WITH m AS (
  SELECT CAST(%s AS VARCHAR) AS b, coalesce(CAST(%s AS VARCHAR), '') AS g,
         time_bucket(INTERVAL '1 minute', time) AS minute, min(time) AS first, max(time) AS last, count(*) AS n
  FROM %s
  WHERE %s
  GROUP BY 1, 2, 3
), s AS (
  SELECT *,
         lag(last) OVER w AS prev_last, lead(first) OVER w AS next_first,
         sum(n) OVER t AS total, min(first) OVER t AS t_first, max(last) OVER t AS t_last
  FROM m
  WINDOW w AS (PARTITION BY b, g ORDER BY minute), t AS (PARTITION BY b, g)
), q AS (
  SELECT *, greatest(%d, least(86400, epoch(t_last - t_first) / greatest(total - 1, 1) * %d)) AS quiet
  FROM s
  WHERE total >= %d
)
SELECT b, g, first AS at, true AS added FROM q
WHERE first >= %s AND first < %s
  AND epoch(first - coalesce(prev_last, %s)) >= quiet
UNION ALL
SELECT b, g, last, false FROM q
WHERE last >= %s AND last < %s
  AND epoch(coalesce(next_first, %s) - last) >= quiet`,
		spec.Backend, spec.Group, t, where, int(deployQuiet.Seconds()), deployQuietRequests, deployMinRequests,
		tsLiteral(from), tsLiteral(to), tsLiteral(lookFrom),
		tsLiteral(from), tsLiteral(to), tsLiteral(lookTo))
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type change struct {
		at      time.Time
		group   string
		backend string
		added   bool
	}
	var changes []change
	for rows.Next() {
		var c change
		if err := rows.Scan(&c.backend, &c.group, &c.at, &c.added); err != nil {
			return nil, err
		}
		c.at = c.at.UTC()
		changes = append(changes, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].group != changes[j].group {
			return changes[i].group < changes[j].group
		}
		return changes[i].at.Before(changes[j].at)
	})

	groups := map[string]bool{}
	for _, c := range changes {
		groups[c.group] = true
	}
	var out []Deploy
	var cur *Deploy
	var last time.Time
	for _, c := range changes {
		if cur == nil || c.group != cur.Group || c.at.Sub(last) > deployGap {
			out = append(out, Deploy{Group: c.group, t: c.at.Truncate(time.Second), Added: []string{}, Removed: []string{}})
			cur = &out[len(out)-1]
		}
		last = c.at
		if c.added {
			cur.NAdded++
			if len(cur.Added) < maxDeployListed {
				cur.Added = append(cur.Added, c.backend)
			}
		} else {
			cur.NRemove++
			if len(cur.Removed) < maxDeployListed {
				cur.Removed = append(cur.Removed, c.backend)
			}
		}
	}
	if out == nil {
		out = []Deploy{}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].t.Before(out[j].t) })
	if len(out) > maxDeploys {
		out = out[len(out)-maxDeploys:]
	}
	for i := range out {
		d := &out[i]
		d.Time = d.t.Format(time.RFC3339)
		sort.Strings(d.Added)
		sort.Strings(d.Removed)
		switch {
		case d.NAdded > 0 && d.NRemove > 0:
			d.Label = fmt.Sprintf("Deploy? %s in, %d out", plural(int64(d.NAdded), "target"), d.NRemove)
		case d.NAdded > 0:
			d.Label = "Targets added: " + fmt.Sprint(d.NAdded)
		default:
			d.Label = "Targets gone: " + fmt.Sprint(d.NRemove)
		}
		if len(groups) > 1 && d.Group != "" {
			d.Label += " (" + d.Group + ")"
		}
		if l, err := CleanEventLabel(d.Label); err == nil {
			d.Label = l // the load balancer's name is from the logs
		}
	}
	return out, nil
}
