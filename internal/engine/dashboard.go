package engine

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
)

// DashboardFilter narrows the dashboard. Empty fields match everything.
type DashboardFilter struct {
	ELB       string `json:"elb,omitempty"`
	Path      string `json:"path,omitempty"`   // a path pattern, as the panels show it
	Target    string `json:"target,omitempty"` // ip:port, or "(no target)"
	ClientIP  string `json:"client_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Status    string `json:"status,omitempty"` // 502, 4xx or 5xx
}

// DashboardRequest picks the time range [From, To) and filters. Last, in
// seconds, instead means the newest Last seconds of logs (-1: all of them).
// With neither: the last 24 hours of logs, or all of them if they span less.
type DashboardRequest struct {
	From   string          `json:"from"`
	To     string          `json:"to"`
	Last   int             `json:"last"`
	Filter DashboardFilter `json:"filter"`
}

// DashboardPanel is one of the dashboard's queries and its result.
type DashboardPanel struct {
	SQL    string  `json:"sql"`
	Result *Result `json:"result"`
}

// Dashboard is everything the incident view draws.
type Dashboard struct {
	From          string                     `json:"from"`
	To            string                     `json:"to"`
	DataFrom      string                     `json:"data_from"`
	DataTo        string                     `json:"data_to"`
	BucketSeconds int                        `json:"bucket_seconds"`
	Filter        DashboardFilter            `json:"filter"`
	Panels        map[string]*DashboardPanel `json:"panels"`
	ELBs          []string                   `json:"elbs"`
	ElapsedMS     float64                    `json:"elapsed_ms"`
}

// bucketSizes are the chart resolutions, smallest first.
var bucketSizes = []int{60, 300, 600, 900, 1800, 3600, 10800, 21600, 43200, 86400}

// bucketFor picks the smallest bucket that keeps a chart to ~180 bars.
func bucketFor(span time.Duration) int {
	for _, b := range bucketSizes {
		if span <= time.Duration(b)*180*time.Second {
			return b
		}
	}
	return bucketSizes[len(bucketSizes)-1]
}

const dashTimeLayout = "2006-01-02 15:04:05.999999"

func tsLiteral(t time.Time) string {
	return "TIMESTAMP " + alb.SQLString(t.UTC().Format(dashTimeLayout))
}

// parseDashTime reads the times the UI sends: RFC 3339, or a bare UTC
// timestamp with a space or a T.
func parseDashTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", dashTimeLayout, "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot read the time %q", s)
}

// pathPattern groups request paths, with numeric segments as {n} and UUIDs
// as {uuid}, so /orders/123 and /orders/456 count as one path.
const pathPattern = `regexp_replace(regexp_replace(regexp_replace(` +
	`coalesce(url_extract_path(request_url), ''), ` +
	`'/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(/|$)', '/{uuid}\1', 'g'), ` +
	`'/[0-9]+(/|$)', '/{n}\1', 'g'), '/[0-9]+(/|$)', '/{n}\1', 'g')`

const targetExpr = `CASE WHEN target_ip IS NULL THEN '(no target)' ELSE target_ip || ':' || coalesce(CAST(target_port AS VARCHAR), '') END`

func (f DashboardFilter) where() ([]string, error) {
	var w []string
	if f.ELB != "" {
		w = append(w, "elb = "+alb.SQLString(f.ELB))
	}
	if f.Path != "" {
		w = append(w, pathPattern+" = "+alb.SQLString(f.Path))
	}
	if f.Target != "" {
		w = append(w, targetExpr+" = "+alb.SQLString(f.Target))
	}
	if f.ClientIP != "" {
		w = append(w, "client_ip = "+alb.SQLString(f.ClientIP))
	}
	if f.UserAgent != "" {
		w = append(w, "user_agent = "+alb.SQLString(f.UserAgent))
	}
	switch s := strings.ToLower(strings.TrimSpace(f.Status)); {
	case s == "":
	case len(s) == 3 && s[1:] == "xx" && s[0] >= '1' && s[0] <= '5':
		lo := int(s[0]-'0') * 100
		w = append(w, fmt.Sprintf("elb_status_code BETWEEN %d AND %d", lo, lo+99))
	default:
		n, err := strconv.Atoi(s)
		if err != nil || n < 100 || n > 999 {
			return nil, fmt.Errorf("status filter %q: use a code such as 502, or 4xx / 5xx", f.Status)
		}
		w = append(w, fmt.Sprintf("elb_status_code = %d", n))
	}
	return w, nil
}

// Dashboard runs the incident view's queries for one time range.
func (e *Engine) Dashboard(ctx context.Context, req DashboardRequest) (*Dashboard, error) {
	started := time.Now()
	t := e.opts.Table

	var minT, maxT *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t).Scan(&minT, &maxT); err != nil {
		return nil, err
	}
	if minT == nil || maxT == nil {
		return nil, errors.New("no log lines with a time to chart")
	}
	dataFrom := minT.UTC().Truncate(time.Second)
	dataTo := maxT.UTC().Truncate(time.Second).Add(time.Second) // exclusive

	from, to := dataTo.Add(-24*time.Hour), dataTo
	if from.Before(dataFrom) {
		from = dataFrom
	}
	var err error
	switch {
	case req.Last < 0:
		from = dataFrom
	case req.Last > 0:
		from = dataTo.Add(-time.Duration(req.Last) * time.Second)
	}
	if req.Last == 0 && req.From != "" {
		if from, err = parseDashTime(req.From); err != nil {
			return nil, err
		}
	}
	if req.Last == 0 && req.To != "" {
		if to, err = parseDashTime(req.To); err != nil {
			return nil, err
		}
	}
	if !to.After(from) {
		return nil, errors.New("the end of the time range must come after its start")
	}
	span := to.Sub(from)
	bucket := bucketFor(span)

	conds, err := req.Filter.where()
	if err != nil {
		return nil, err
	}
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	where := strings.Join(append([]string{inRange}, conds...), "\n  AND ")
	// The window just before, as long as this one, for the "vs before" figures.
	prevWhere := strings.Join(append([]string{
		fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from.Add(-span)), tsLiteral(to)),
	}, conds...), "\n  AND ")
	interval := fmt.Sprintf("INTERVAL '%d seconds'", bucket)
	cur := fmt.Sprintf("time >= %s", tsLiteral(from))
	const ok = "target_processing_time >= 0"

	queries := map[string]string{
		"totals": fmt.Sprintf(`SELECT
  count(*) FILTER (WHERE %[3]s) AS requests,
  count(*) FILTER (WHERE %[3]s AND elb_status_code BETWEEN 400 AND 499) AS s4xx,
  count(*) FILTER (WHERE %[3]s AND elb_status_code >= 500) AS s5xx,
  count(*) FILTER (WHERE %[3]s AND elb_status_code >= 500 AND target_status_code IS NULL) AS elb_5xx,
  quantile_cont(target_processing_time, 0.50) FILTER (WHERE %[3]s AND %[4]s) AS p50,
  quantile_cont(target_processing_time, 0.95) FILTER (WHERE %[3]s AND %[4]s) AS p95,
  quantile_cont(target_processing_time, 0.99) FILTER (WHERE %[3]s AND %[4]s) AS p99,
  sum(sent_bytes) FILTER (WHERE %[3]s) AS sent_bytes,
  count(DISTINCT client_ip) FILTER (WHERE %[3]s) AS clients,
  count(*) FILTER (WHERE NOT (%[3]s)) AS prev_requests,
  count(*) FILTER (WHERE NOT (%[3]s) AND elb_status_code BETWEEN 400 AND 499) AS prev_s4xx,
  count(*) FILTER (WHERE NOT (%[3]s) AND elb_status_code >= 500) AS prev_s5xx,
  quantile_cont(target_processing_time, 0.95) FILTER (WHERE NOT (%[3]s) AND %[4]s) AS prev_p95,
  quantile_cont(target_processing_time, 0.99) FILTER (WHERE NOT (%[3]s) AND %[4]s) AS prev_p99,
  count(DISTINCT client_ip) FILTER (WHERE NOT (%[3]s)) AS prev_clients
FROM %[1]s
WHERE %[2]s`, t, prevWhere, cur, ok),

		"series": fmt.Sprintf(`WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket(%[3]s, %[4]s), %[5]s - INTERVAL '1 microsecond', %[3]s)
), agg AS (
  SELECT time_bucket(%[3]s, time) AS bucket,
         count(*) AS requests,
         count(*) FILTER (WHERE elb_status_code < 300) AS s2xx,
         count(*) FILTER (WHERE elb_status_code BETWEEN 300 AND 399) AS s3xx,
         count(*) FILTER (WHERE elb_status_code BETWEEN 400 AND 499) AS s4xx,
         count(*) FILTER (WHERE elb_status_code >= 500) AS s5xx,
         count(*) FILTER (WHERE elb_status_code >= 500 AND target_status_code IS NULL) AS elb_5xx,
         quantile_cont(target_processing_time, 0.50) FILTER (WHERE %[6]s) AS p50,
         quantile_cont(target_processing_time, 0.95) FILTER (WHERE %[6]s) AS p95,
         quantile_cont(target_processing_time, 0.99) FILTER (WHERE %[6]s) AS p99
  FROM %[1]s
  WHERE %[2]s
  GROUP BY 1
)
SELECT bucket, coalesce(requests, 0) AS requests, coalesce(s2xx, 0) AS s2xx,
       coalesce(s3xx, 0) AS s3xx, coalesce(s4xx, 0) AS s4xx, coalesce(s5xx, 0) AS s5xx,
       coalesce(elb_5xx, 0) AS elb_5xx, p50, p95, p99
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`, t, where, interval, tsLiteral(from), tsLiteral(to), ok),

		"errors": fmt.Sprintf(`SELECT elb_status_code AS status,
       coalesce(CAST(target_status_code AS VARCHAR), '-') AS target_status,
       coalesce(error_reason, '') AS error_reason,
       count(*) AS requests,
       strftime(min(time), '%%b %%d %%H:%%M:%%S') AS first_seen,
       strftime(max(time), '%%b %%d %%H:%%M:%%S') AS last_seen
FROM %[1]s
WHERE %[2]s
  AND elb_status_code >= 400
GROUP BY ALL
ORDER BY requests DESC
LIMIT 10`, t, where),

		"paths": fmt.Sprintf(`SELECT %[3]s AS path,
       count(*) AS requests,
       count(*) FILTER (WHERE elb_status_code >= 500) AS "5xx",
       count(*) FILTER (WHERE elb_status_code BETWEEN 400 AND 499) AS "4xx",
       round(100.0 * count(*) FILTER (WHERE elb_status_code >= 500) / count(*), 2) AS "5xx %%",
       round(quantile_cont(target_processing_time, 0.95) FILTER (WHERE %[4]s), 3) AS p95_s
FROM %[1]s
WHERE %[2]s
GROUP BY 1
ORDER BY "5xx" DESC, "4xx" DESC, requests DESC
LIMIT 10`, t, where, pathPattern, ok),

		"slow_paths": fmt.Sprintf(`SELECT %[3]s AS path,
       count(*) AS requests,
       round(quantile_cont(target_processing_time, 0.50), 3) AS p50_s,
       round(quantile_cont(target_processing_time, 0.95), 3) AS p95_s,
       round(quantile_cont(target_processing_time, 0.99), 3) AS p99_s
FROM %[1]s
WHERE %[2]s
  AND %[4]s
GROUP BY 1
HAVING count(*) >= 5
ORDER BY p95_s DESC
LIMIT 10`, t, where, pathPattern, ok),

		"targets": fmt.Sprintf(`SELECT %[3]s AS target,
       count(*) AS requests,
       count(*) FILTER (WHERE target_status_code >= 500) AS target_5xx,
       count(*) FILTER (WHERE elb_status_code >= 500 AND target_status_code IS NULL) AS elb_5xx,
       round(quantile_cont(target_processing_time, 0.95) FILTER (WHERE %[4]s), 3) AS p95_s
FROM %[1]s
WHERE %[2]s
GROUP BY 1
ORDER BY target_5xx + elb_5xx DESC, requests DESC
LIMIT 10`, t, where, targetExpr, ok),

		"clients": fmt.Sprintf(`SELECT client_ip,
       count(*) AS requests,
       round(100.0 * count(*) / sum(count(*)) OVER (), 2) AS "share %%",
       count(*) FILTER (WHERE elb_status_code BETWEEN 400 AND 499) AS "4xx",
       count(*) FILTER (WHERE elb_status_code >= 500) AS "5xx"
FROM %[1]s
WHERE %[2]s
GROUP BY 1
ORDER BY requests DESC
LIMIT 10`, t, where),

		"user_agents": fmt.Sprintf(`SELECT coalesce(user_agent, '') AS user_agent,
       count(*) AS requests,
       count(DISTINCT client_ip) AS clients,
       count(*) FILTER (WHERE elb_status_code BETWEEN 400 AND 499) AS "4xx",
       count(*) FILTER (WHERE elb_status_code >= 500) AS "5xx"
FROM %[1]s
WHERE %[2]s
GROUP BY 1
ORDER BY requests DESC
LIMIT 10`, t, where),

		// Every load balancer in range, unfiltered, for the picker.
		"elbs": fmt.Sprintf(`SELECT elb, count(*) AS requests
FROM %[1]s
WHERE %[2]s AND elb IS NOT NULL
GROUP BY 1
ORDER BY requests DESC
LIMIT 50`, t, inRange),
	}

	d := &Dashboard{
		From:          from.Format(time.RFC3339),
		To:            to.Format(time.RFC3339),
		DataFrom:      dataFrom.Format(time.RFC3339),
		DataTo:        dataTo.Format(time.RFC3339),
		BucketSeconds: bucket,
		Filter:        req.Filter,
		Panels:        make(map[string]*DashboardPanel, len(queries)),
		ELBs:          []string{},
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for name, q := range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.Query(ctx, q, 10000, "")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", name, err)
					cancel()
				}
				return
			}
			d.Panels[name] = &DashboardPanel{SQL: q + ";", Result: res}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		if errors.Is(firstErr, ErrCancelled) {
			return nil, ErrCancelled
		}
		return nil, firstErr
	}
	for _, r := range d.Panels["elbs"].Result.Rows {
		if s, ok := r[0].(string); ok {
			d.ELBs = append(d.ELBs, s)
		}
	}
	delete(d.Panels, "elbs")
	d.ElapsedMS = float64(time.Since(started).Microseconds()) / 1000
	return d, nil
}
