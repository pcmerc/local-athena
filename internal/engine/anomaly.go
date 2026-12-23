package engine

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The anomaly alert rule compares the newest logs with the normal range
// the dashboard draws: the same time of day on each of the previous
// baselineDays days. It splits its window (15 minutes unless given) into
// 5-minute buckets, and fires when a figure stays outside the range the
// bad way in every one of them, by the margins the dashboard marks a
// bucket out with:
//
//   - anomaly: the 5xx rate or p95 above the range, or requests below it
//     (traffic lost upstream, DNS, a broken client); spikes in traffic
//     alone don't fire.
//   - anomaly:5xx, anomaly:p95: that figure above the range.
//   - anomaly:requests: requests outside it, below or above.
//
// Buckets are whole 5 minutes, up to the newest log entry, so a bucket
// whose logs are still coming in isn't a drop. With logs from fewer than
// minBaselineDays earlier days at that time, there is no range and the
// rule stays quiet.

var anomalyRe = regexp.MustCompile(`(?i)^\s*anomaly\s*(?::\s*(5xx|p95|requests)\s*)?(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

const (
	defaultAnomalyWindow = 15 * time.Minute
	anomalyBucket        = 5 * time.Minute
)

// anomalyMetrics are what each anomaly rule watches.
var anomalyMetrics = map[string][]string{"": {"5xx", "p95", "requests"}, "5xx": {"5xx"}, "p95": {"p95"}, "requests": {"requests"}}

func parseAnomalyRule(s string) (AlertRule, bool, error) {
	m := anomalyRe.FindStringSubmatch(s)
	if m == nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "anomaly") {
			if hint := boardRuleHint(s); hint != "" {
				return AlertRule{}, true, fmt.Errorf("alert %q: %s", s, hint)
			}
			return AlertRule{}, true, fmt.Errorf("alert %q: write it as anomaly, anomaly:5xx, anomaly:p95 or anomaly:requests, with /30m or /1h for how long", s)
		}
		return AlertRule{}, false, nil
	}
	which := strings.ToLower(m[1])
	r := AlertRule{Text: "anomaly", Metric: "anomaly", Above: true, Window: defaultAnomalyWindow, anomaly: which}
	if which != "" {
		r.Text += ":" + which
	}
	if m[2] != "" {
		var ok bool
		r.Window, ok = ruleWindow(m[2], m[3])
		if !ok || r.Window < anomalyBucket || r.Window%anomalyBucket != 0 {
			return AlertRule{}, true, fmt.Errorf("alert %q: give how long in 5-minute steps, from 5m to 24h", s)
		}
		if r.Window != defaultAnomalyWindow {
			r.Text += "/" + m[2] + strings.ToLower(m[3])
		}
	}
	return r, true, nil
}

// anomalyBucketStats is one 5-minute bucket of the newest logs and the
// normal range for it.
type anomalyBucketStats struct {
	start          time.Time
	requests, s5xx int64
	p95            *float64
	// days: earlier days the range is drawn from; reqLo…p95Hi, the range.
	days                  int
	reqLo, reqHi          float64
	r5Hi, p95Hi           *float64
	r5                    *float64 // 5xx rate in percent, nil without requests
	reqOut, r5Out, p95Out string   // "above", "below" or ""
}

// anomalyStats are the buckets of the newest window of one table's logs.
type anomalyStats struct {
	buckets []anomalyBucketStats
	newest  time.Time
}

// anomalyStats reads the newest window of t's logs in 5-minute buckets,
// each with its normal range.
func (e *Engine) anomalyStats(ctx context.Context, t *tableSet, window time.Duration, about DashboardFilter) (anomalyStats, error) {
	var st anomalyStats
	and, err := e.andAbout(t, about, quote)
	if err != nil {
		return st, err
	}
	var minT, maxT *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&minT, &maxT); err != nil || maxT == nil {
		return st, err
	}
	st.newest = maxT.UTC()
	dataFrom := minT.UTC()
	end := st.newest.Truncate(anomalyBucket)
	start := end.Add(-window)
	spec := t.format.Dash
	fill := strings.NewReplacer("{t}", t.name, "{status}", spec.Status, "{lat}", spec.Latency, "{ok}", "("+spec.Latency+") >= 0",
		"{start}", tsLiteral(start), "{end}", tsLiteral(end), "{data_from}", tsLiteral(dataFrom),
		"{bucket}", fmt.Sprintf("INTERVAL '%d seconds'", int(anomalyBucket/time.Second)))
	// Each earlier day's same minutes, read on their own so the table's
	// time order skips the rest; moved forward onto the window.
	var days []string
	for k := 1; k <= baselineDays; k++ {
		back := time.Duration(k) * 24 * time.Hour
		days = append(days, fmt.Sprintf(`SELECT time_bucket({bucket}, time + INTERVAL %[1]d DAY, {start}) AS bucket, %[1]d AS k,
         count(*) AS n, count(*) FILTER (WHERE {status} >= 500) AS n5,
         quantile_cont({lat}, 0.95) FILTER (WHERE {ok}) AS p95
  FROM {t}
  WHERE time >= %[2]s AND time < %[3]s{about}
  GROUP BY 1`, k, tsLiteral(start.Add(-back)), tsLiteral(end.Add(-back))))
	}
	q := strings.ReplaceAll(fill.Replace(`WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series({start}, {end} - INTERVAL '1 microsecond', {bucket})
), cur AS (
  SELECT time_bucket({bucket}, time, {start}) AS bucket,
         count(*) AS n, count(*) FILTER (WHERE {status} >= 500) AS n5,
         quantile_cont({lat}, 0.95) FILTER (WHERE {ok}) AS p95
  FROM {t}
  WHERE time >= {start} AND time < {end}{about}
  GROUP BY 1
), hist AS (
  `+strings.Join(days, "\n  UNION ALL\n  ")+`
), grid AS (
  SELECT bucket, d.k
  FROM buckets, range(1, `+strconv.Itoa(baselineDays+1)+`) d(k)
  WHERE bucket - to_days(CAST(d.k AS INTEGER)) >= {data_from}
), g AS (
  SELECT grid.bucket, coalesce(h.n, 0) AS n,
         CASE WHEN h.n > 0 THEN 100.0 * h.n5 / h.n END AS r5, h.p95
  FROM grid LEFT JOIN hist h USING (bucket, k)
), band AS (
  SELECT bucket, count(*) AS days, min(n) AS req_lo, max(n) AS req_hi, max(r5) AS r5_hi, max(p95) AS p95_hi
  FROM g
  GROUP BY 1
)
SELECT bucket, coalesce(cur.n, 0), coalesce(cur.n5, 0), cur.p95,
       coalesce(band.days, 0), coalesce(req_lo, 0), coalesce(req_hi, 0), r5_hi, p95_hi
FROM buckets LEFT JOIN cur USING (bucket) LEFT JOIN band USING (bucket)
ORDER BY bucket`), "{about}", and) // last, so nothing in it is read as a placeholder
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var b anomalyBucketStats
		if err := rows.Scan(&b.start, &b.requests, &b.s5xx, &b.p95, &b.days, &b.reqLo, &b.reqHi, &b.r5Hi, &b.p95Hi); err != nil {
			return st, err
		}
		b.start = b.start.UTC()
		b.outsideNormal()
		st.buckets = append(st.buckets, b)
	}
	return st, rows.Err()
}

// outsideNormal marks which of b's figures are outside its normal range,
// as the dashboard's charts do: a bucket must clear a margin for the noise
// in its own count, two standard errors for a rate, twice the square root
// for a count, a quarter for a percentile.
func (b *anomalyBucketStats) outsideNormal() {
	if b.requests > 0 {
		r5 := 100 * float64(b.s5xx) / float64(b.requests)
		b.r5 = &r5
	}
	if b.days < minBaselineDays {
		return
	}
	n := float64(b.requests)
	switch {
	case n > math.Max(b.reqHi*1.1, b.reqHi+2*math.Sqrt(b.reqHi)) && n-b.reqHi >= 5:
		b.reqOut = "above"
	case n < math.Min(b.reqLo/1.1, b.reqLo-2*math.Sqrt(b.reqLo)) && b.reqLo-n >= 5:
		b.reqOut = "below"
	}
	if b.r5 != nil && b.r5Hi != nil && b.requests >= minAlertRequests && b.s5xx >= 3 {
		h := math.Max(*b.r5Hi, 0.5) / 100
		if *b.r5 > 100*(h+2*math.Sqrt(h*(1-h)/n)) {
			b.r5Out = "above"
		}
	}
	if b.p95 != nil && b.p95Hi != nil && b.requests >= minAlertRequests && *b.p95 > *b.p95Hi*1.25 {
		b.p95Out = "above"
	}
}

// measureAnomaly works out an anomaly rule's value: how far out the
// figures that stayed out were (0 when none did), what they were, and the
// normal range. ok is false when there is no normal range to go by.
func (r AlertRule) measureAnomaly(st anomalyStats) (v float64, text, detail string, ok bool) {
	win := fmtWindow(r.Window)
	if len(st.buckets) == 0 {
		return 0, "", "no logs", false
	}
	for _, b := range st.buckets {
		if b.days < minBaselineDays {
			return 0, "", fmt.Sprintf("no normal range for this time of day yet: it needs logs from %d earlier days at these times", minBaselineDays), false
		}
	}
	var n, n5 int64
	worstP95, hiP95, hiR5 := 0.0, 0.0, 0.0
	lo, hi := 0.0, 0.0
	for _, b := range st.buckets {
		n += b.requests
		n5 += b.s5xx
		if b.p95 != nil {
			worstP95 = math.Max(worstP95, *b.p95)
		}
		if b.p95Hi != nil {
			hiP95 = math.Max(hiP95, *b.p95Hi)
		}
		if b.r5Hi != nil {
			hiR5 = math.Max(hiR5, *b.r5Hi)
		}
		lo, hi = lo+b.reqLo, hi+b.reqHi
	}
	// stayed: every bucket out the given way.
	stayed := func(out func(anomalyBucketStats) string, way string) bool {
		for _, b := range st.buckets {
			if out(b) != way {
				return false
			}
		}
		return true
	}
	var parts []string
	for _, m := range anomalyMetrics[r.anomaly] {
		switch m {
		case "5xx":
			if stayed(func(b anomalyBucketStats) string { return b.r5Out }, "above") {
				rate := 100 * float64(n5) / float64(n)
				v = math.Max(v, rate/math.Max(hiR5, 0.5))
				parts = append(parts, fmt.Sprintf("5xx %.1f%% (normal up to %.1f%%)", rate, hiR5))
			}
		case "p95":
			if stayed(func(b anomalyBucketStats) string { return b.p95Out }, "above") && hiP95 > 0 {
				v = math.Max(v, worstP95/hiP95)
				parts = append(parts, fmt.Sprintf("p95 up to %s (normal up to %s)", fmtSeconds(worstP95), fmtSeconds(hiP95)))
			}
		case "requests":
			switch {
			case stayed(func(b anomalyBucketStats) string { return b.reqOut }, "below"):
				v = math.Max(v, (lo+1)/(float64(n)+1))
				parts = append(parts, fmt.Sprintf("%d requests (normal %.0f-%.0f)", n, lo, hi))
			case r.anomaly == "requests" && stayed(func(b anomalyBucketStats) string { return b.reqOut }, "above"):
				v = math.Max(v, (float64(n)+1)/(hi+1))
				parts = append(parts, fmt.Sprintf("%d requests (normal %.0f-%.0f)", n, lo, hi))
			}
		}
	}
	whose := ""
	if r.For != "" {
		whose = " of " + r.For
	}
	detail = fmt.Sprintf("the newest %s of logs%s, to %s UTC, against the same time on the previous %d days", win, whose,
		st.buckets[len(st.buckets)-1].start.Add(anomalyBucket).Format("15:04"), baselineDays)
	if len(parts) == 0 {
		return 0, fmt.Sprintf("%d requests, within the normal range", n), detail, true
	}
	return v, strings.Join(parts, ", "), detail, true
}
