package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The dashboard's queries over per-minute summaries. A range rarely
// starts and ends on whole minutes, so each reads the summaries for the
// whole minutes inside it and the table itself for the cut minutes at its
// ends: counts come out exactly as the table's. The placeholders are the
// dashboard's, plus {rconds}: its filters on the summaries.

// rollupLongRange is how long a range must be for the dashboard to read
// summaries; shorter ones read the table, where p50/p95/p99 are exact.
const rollupLongRange = 3 * time.Hour

// rollupFilter says whether the summaries can answer a filter: they keep
// the load balancer (bucket, distribution) and the source, nothing else.
func rollupFilter(f DashboardFilter) bool {
	f.Group, f.Source = "", ""
	return f == DashboardFilter{}
}

// rollupConds is the filter as conditions on the summaries.
func rollupConds(f DashboardFilter) []string {
	var c []string
	if f.Group != "" {
		c = append(c, "grp = "+logformat.SQLString(f.Group))
	}
	if f.Source != "" {
		c = append(c, "src = "+logformat.SQLString(f.Source))
	}
	return c
}

// splitMinutes splits [from, to) into the whole minutes inside it, if
// any, and the cut ones at its ends.
func splitMinutes(from, to time.Time) (whole [2]time.Time, ok bool, cut [][2]time.Time) {
	a := from.Truncate(time.Minute)
	if a.Before(from) {
		a = a.Add(time.Minute)
	}
	b := to.Truncate(time.Minute)
	if !a.Before(b) {
		return whole, false, [][2]time.Time{{from, to}}
	}
	if from.Before(a) {
		cut = append(cut, [2]time.Time{from, a})
	}
	if b.Before(to) {
		cut = append(cut, [2]time.Time{b, to})
	}
	return [2]time.Time{a, b}, true, cut
}

// rollupRanges is SQL for which summary minutes and which table rows the
// ranges take; "" for none.
func rollupRanges(ranges [][2]time.Time) (minutes, rows string) {
	var m, r []string
	for _, rg := range ranges {
		whole, ok, cut := splitMinutes(rg[0], rg[1])
		if ok {
			m = append(m, fmt.Sprintf("(minute >= %s AND minute < %s)", tsLiteral(whole[0]), tsLiteral(whole[1])))
		}
		for _, c := range cut {
			r = append(r, fmt.Sprintf("(time >= %s AND time < %s)", tsLiteral(c[0]), tsLiteral(c[1])))
		}
	}
	return strings.Join(m, " OR "), strings.Join(r, " OR ")
}

// rollupAggs are the per-minute sums, over a format's rows.
func rollupAggs(spec *logformat.Dash) string {
	s := `count(*) AS requests,
       count(*) FILTER (WHERE {status} < 300) AS s2xx,
       count(*) FILTER (WHERE {status} BETWEEN 300 AND 399) AS s3xx,
       count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS s4xx,
       count(*) FILTER (WHERE {status} >= 500) AS s5xx,
       count(*) FILTER (WHERE {own}) AS own_5xx,
       sum({bytes}) AS bytes`
	if len(spec.Phases) > 0 {
		ok := phasesOK(spec)
		s += fmt.Sprintf(",\n       count(*) FILTER (WHERE %s) AS ph_n", ok)
		for i, ph := range spec.Phases {
			s += fmt.Sprintf(",\n       sum(%s) FILTER (WHERE %s) AS ph%d", ph.SQL, ok, i)
		}
	}
	return s
}

// rollupMinutes is SQL for the per-minute sums of the ranges, as
// (minute, cur, requests, …), cur saying whether a minute is in [curFrom,
// curTo): the summaries' whole minutes and the table's cut ones.
func rollupMinutes(t string, spec *logformat.Dash, ranges [][2]time.Time, curFrom, curTo time.Time) string {
	minutes, rows := rollupRanges(ranges)
	var parts []string
	if minutes != "" {
		parts = append(parts, fmt.Sprintf(`SELECT * EXCLUDE (grp, src), (minute >= %s AND minute < %s) AS cur
  FROM %s
  WHERE (%s) AND {rconds}`, tsLiteral(curFrom), tsLiteral(curTo), rollupTable(t), minutes))
	}
	if rows != "" {
		parts = append(parts, fmt.Sprintf(`SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, (time >= %s AND time < %s) AS cur,
       %s
  FROM {t}
  WHERE (%s) AND {conds}
  GROUP BY 1, 2`, tsLiteral(curFrom), tsLiteral(curTo), rollupAggs(spec), rows))
	}
	if len(parts) == 0 {
		parts = []string{"SELECT * EXCLUDE (grp, src), false AS cur FROM " + rollupTable(t) + " WHERE false"}
	}
	return strings.Join(parts, "\n  UNION ALL BY NAME\n  ")
}

// rollupHist is SQL for the response-time histogram of the ranges, as
// (minute, cur, bin, n, n5).
func rollupHist(t string, ranges [][2]time.Time, curFrom, curTo time.Time) string {
	minutes, rows := rollupRanges(ranges)
	var parts []string
	if minutes != "" {
		parts = append(parts, fmt.Sprintf(`SELECT minute, (minute >= %s AND minute < %s) AS cur, bin, n, n5
  FROM %s
  WHERE (%s) AND {rconds}`, tsLiteral(curFrom), tsLiteral(curTo), rollhistTable(t), minutes))
	}
	if rows != "" {
		parts = append(parts, fmt.Sprintf(`SELECT minute, cur, %s AS bin, count(*) AS n, count(*) FILTER (WHERE s >= 500) AS n5
  FROM (
    SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, (time >= %s AND time < %s) AS cur, ({lat}) AS x, {status} AS s
    FROM {t}
    WHERE (%s) AND {ok} AND {conds}
  )
  GROUP BY ALL`, latencyBinSQL("x"), tsLiteral(curFrom), tsLiteral(curTo), rows))
	}
	if len(parts) == 0 {
		parts = []string{"SELECT minute, false AS cur, bin, n, n5 FROM " + rollhistTable(t) + " WHERE false"}
	}
	return strings.Join(parts, "\n  UNION ALL\n  ")
}

// rollupPct is SQL for p50, p95 and p99 per key, from hq's histogram rows
// (key…, bin, n). As quantile_cont does, a percentile p is read at rank
// h = 1 + p × (requests - 1), between the requests at the ranks either
// side of it. Each of those is taken to be where it stands among its
// band's requests, spread evenly through the band on a log scale.
func rollupPct(hq, key string) string {
	// at is the time of the request at rank r.
	at := func(r string) string {
		f := fmt.Sprintf("(%s - (cum - n) - 0.5) / n", r)
		return fmt.Sprintf("max(CASE WHEN lo = 0 THEN hi * %[2]s ELSE lo * pow(hi / lo, %[2]s) END) FILTER (WHERE cum - n < %[1]s AND cum >= %[1]s)", r, f)
	}
	pick := func(p string) string {
		h := func(tot string) string { return fmt.Sprintf("(1 + %s * (%s - 1))", p, tot) }
		below, above := at("floor("+h("tot")+")"), at("ceil("+h("tot")+")")
		frac := fmt.Sprintf("(%[1]s - floor(%[1]s))", h("any_value(tot)"))
		return fmt.Sprintf("%[1]s + %[3]s * (%[2]s - %[1]s)", below, above, frac)
	}
	return `SELECT ` + key + `,
         ` + pick("0.50") + ` AS p50,
         ` + pick("0.95") + ` AS p95,
         ` + pick("0.99") + ` AS p99
  FROM (
    SELECT ` + key + `, n, b.lo, b.hi,
           sum(n) OVER (PARTITION BY ` + key + ` ORDER BY bin) AS cum,
           sum(n) OVER (PARTITION BY ` + key + `) AS tot
    FROM ` + hq + ` JOIN ` + latencyBinsTable + ` b USING (bin)
  )
  GROUP BY ` + key
}

// rollupSeriesSQL is the series panel, from summaries.
func rollupSeriesSQL(t string, spec *logformat.Dash, from, to time.Time) string {
	rg := [][2]time.Time{{from, to}}
	var phases, phaseCols string
	for i := range spec.Phases {
		phases += fmt.Sprintf(",\n         sum(ph%[1]d) / nullif(sum(ph_n), 0) AS ph%[1]d", i)
		phaseCols += fmt.Sprintf(", ph%d", i)
	}
	return `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), m AS (
  ` + rollupMinutes(t, spec, rg, from, to) + `
), h AS (
  ` + rollupHist(t, rg, from, to) + `
), agg AS (
  SELECT time_bucket({interval}, minute) AS bucket,
         CAST(sum(requests) AS BIGINT) AS requests,
         CAST(sum(s2xx) AS BIGINT) AS s2xx,
         CAST(sum(s3xx) AS BIGINT) AS s3xx,
         CAST(sum(s4xx) AS BIGINT) AS s4xx,
         CAST(sum(s5xx) AS BIGINT) AS s5xx,
         CAST(sum(own_5xx) AS BIGINT) AS own_5xx` + phases + `
  FROM m
  GROUP BY 1
), hq AS (
  SELECT time_bucket({interval}, minute) AS bucket, bin, sum(n) AS n
  FROM h
  GROUP BY 1, 2
), pct AS (
  ` + rollupPct("hq", "bucket") + `
)
SELECT bucket, coalesce(requests, 0) AS requests, coalesce(s2xx, 0) AS s2xx,
       coalesce(s3xx, 0) AS s3xx, coalesce(s4xx, 0) AS s4xx, coalesce(s5xx, 0) AS s5xx,
       coalesce(own_5xx, 0) AS own_5xx, p50, p95, p99` + phaseCols + `
FROM buckets LEFT JOIN agg USING (bucket) LEFT JOIN pct USING (bucket)
ORDER BY bucket`
}

// rollupTotalsSQL is the totals panel, from summaries; distinct clients
// can't be summed, so those two are counted from the table.
func rollupTotalsSQL(t string, spec *logformat.Dash, from, to, cmpFrom, cmpTo time.Time) string {
	rg := [][2]time.Time{{cmpFrom, cmpTo}, {from, to}}
	return `WITH m AS (
  ` + rollupMinutes(t, spec, rg, from, to) + `
), h AS (
  ` + rollupHist(t, rg, from, to) + `
), hq AS (
  SELECT cur, bin, sum(n) AS n
  FROM h
  GROUP BY 1, 2
), pct AS (
  ` + rollupPct("hq", "cur") + `
), c AS (
  SELECT CAST(coalesce(sum(requests) FILTER (WHERE cur), 0) AS BIGINT) AS requests,
         CAST(coalesce(sum(s4xx) FILTER (WHERE cur), 0) AS BIGINT) AS s4xx,
         CAST(coalesce(sum(s5xx) FILTER (WHERE cur), 0) AS BIGINT) AS s5xx,
         CAST(coalesce(sum(own_5xx) FILTER (WHERE cur), 0) AS BIGINT) AS own_5xx,
         sum(bytes) FILTER (WHERE cur) AS sent_bytes,
         CAST(coalesce(sum(requests) FILTER (WHERE NOT cur), 0) AS BIGINT) AS prev_requests,
         CAST(coalesce(sum(s4xx) FILTER (WHERE NOT cur), 0) AS BIGINT) AS prev_s4xx,
         CAST(coalesce(sum(s5xx) FILTER (WHERE NOT cur), 0) AS BIGINT) AS prev_s5xx
  FROM m
)
SELECT requests, s4xx, s5xx, own_5xx,
       (SELECT p50 FROM pct WHERE cur) AS p50,
       (SELECT p95 FROM pct WHERE cur) AS p95,
       (SELECT p99 FROM pct WHERE cur) AS p99,
       sent_bytes,
       (SELECT count(DISTINCT {client}) FROM {t} WHERE {where}) AS clients,
       prev_requests, prev_s4xx, prev_s5xx,
       (SELECT p95 FROM pct WHERE NOT cur) AS prev_p95,
       (SELECT p99 FROM pct WHERE NOT cur) AS prev_p99,
       (SELECT count(DISTINCT {client}) FROM {t} WHERE {prev_only}) AS prev_clients
FROM c`
}

// rollupLatencyHeatSQL is the latency heatmap, from summaries: its bands
// are whole histogram bands, so its counts are exact.
func rollupLatencyHeatSQL(t string, from, to time.Time) string {
	return `WITH h AS (
  ` + rollupHist(t, [][2]time.Time{{from, to}}, from, to) + `
)
SELECT time_bucket({heat_interval}, minute, {heat_from}) AS bucket, b.band,
       CAST(sum(n) AS BIGINT) AS requests,
       CAST(sum(n5) AS BIGINT) AS "5xx"
FROM h JOIN ` + latencyBinsTable + ` b USING (bin)
GROUP BY 1, 2
ORDER BY 1, 2`
}

// rollupBaselineHist is the normal range's hist, from summaries: each
// earlier day's whole minutes from them, and its cut ones from the table.
func rollupBaselineHist(t string, from, to time.Time) string {
	days := fmt.Sprintf("range(1, %d) d(k)", baselineDays+1)
	k := "to_days(CAST(d.k AS INTEGER))"
	whole, ok, cut := splitMinutes(from, to)
	var parts, hparts []string
	if ok {
		on := fmt.Sprintf(`JOIN %[1]s
      ON minute >= %[3]s - %[2]s AND minute < %[4]s - %[2]s
    WHERE minute >= %[3]s - INTERVAL %[5]d DAY AND minute < %[4]s - INTERVAL 1 DAY
      AND {rconds}`, days, k, tsLiteral(whole[0]), tsLiteral(whole[1]), baselineDays)
		parts = append(parts, `SELECT time_bucket({interval}, minute + `+k+`) AS bucket, d.k, requests, s5xx
    FROM `+rollupTable(t)+` `+on)
		hparts = append(hparts, `SELECT time_bucket({interval}, minute + `+k+`) AS bucket, d.k, bin, n
    FROM `+rollhistTable(t)+` `+on)
	}
	if len(cut) > 0 {
		// The cut minutes of each earlier day, read row by row.
		var on, where []string
		for _, c := range cut {
			on = append(on, fmt.Sprintf("(time >= %s - %s AND time < %s - %s)", tsLiteral(c[0]), k, tsLiteral(c[1]), k))
			for d := 1; d <= baselineDays; d++ {
				back := time.Duration(d) * 24 * time.Hour
				where = append(where, fmt.Sprintf("(time >= %s AND time < %s)", tsLiteral(c[0].Add(-back)), tsLiteral(c[1].Add(-back))))
			}
		}
		rows := fmt.Sprintf(`FROM {t} JOIN %s
      ON %s
    WHERE (%s)
      AND {conds}`, days, strings.Join(on, " OR "), strings.Join(where, " OR "))
		parts = append(parts, `SELECT time_bucket({interval}, time + `+k+`) AS bucket, d.k, 1 AS requests,
           CASE WHEN {status} >= 500 THEN 1 ELSE 0 END AS s5xx
    `+rows)
		hparts = append(hparts, `SELECT time_bucket({interval}, time + `+k+`) AS bucket, d.k, `+latencyBinSQL("({lat})")+` AS bin, 1 AS n
    `+rows+`
      AND {ok}`)
	}
	return `mm AS (
  ` + strings.Join(parts, "\n  UNION ALL\n  ") + `
), hq AS (
  SELECT bucket, k, bin, sum(n) AS n
  FROM (
    ` + strings.Join(hparts, "\n    UNION ALL\n    ") + `
  )
  GROUP BY ALL
), pct AS (
  ` + rollupPct("hq", "bucket, k") + `
), hist AS (
  SELECT bucket, k, requests, s5xx, pct.p95
  FROM (SELECT bucket, k, sum(requests) AS requests, sum(s5xx) AS s5xx FROM mm GROUP BY 1, 2)
  LEFT JOIN pct USING (bucket, k)
)`
}
