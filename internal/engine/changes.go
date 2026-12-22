package engine

import (
	"fmt"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The "what changed" panel compares the time range with the one just
// before it, as long, and lists what moved most: a path whose 5xx rate went
// up, a target that got slow, a client that turned up with a flood of
// requests, a status code that appeared.
//
// Every kind of change is counted the same way, in requests: how many more
// errors (or slow responses) a path or target had than both its own rate
// before and everything's rate now would explain, and how many more or
// fewer requests than before, after scaling by how much the whole grew. Errors and slow responses are
// ranked by the share of the range's errors (slow responses) the excess
// explains, request counts by the share of all requests the difference is.

// A changeDim is one thing the panel looks at the change in.
type changeDim struct {
	key   string // its dashboard filter, which a click on a row sets
	label string // its name in the "what" column
	expr  string // SQL, over the table, giving the value the filter takes
	rates bool   // rate changes (5xx, 4xx) apply, not just request counts
	slow  bool   // and the share of slow responses
	// trivial: what makes a board's row count as turned away, so of no
	// interest as something those have in common.
	trivial bool
	// unsaid is a value that says only that there was none to log, as a
	// failed handshake's TLS version.
	unsaid string
}

// minPrev is how many requests a value needs before for its own error rate
// to be its baseline; below that, the whole range's rate before is.
const minPrev = 20

// httpDims are the things the HTTP dashboard's lists of changes look at.
func httpDims(spec *logformat.Dash, geo, sources bool) []changeDim {
	dims := []changeDim{
		{key: "path", label: "Path", expr: "{path}", rates: true, slow: true},
		{key: "target", label: spec.Labels.Target, expr: "CAST({target} AS VARCHAR)", rates: true, slow: true},
		{key: "group", label: spec.Labels.Group, expr: "CAST({group} AS VARCHAR)", rates: true, slow: true},
		{key: "client_ip", label: "Client", expr: "CAST({client} AS VARCHAR)", rates: true},
		{key: "user_agent", label: "User agent", expr: "coalesce({ua}, '')", rates: true},
		{key: "ua_kind", label: "Kind of client", rates: true}, // from d_user_agent, below
		// Status codes only change in number: 4xx and 5xx ones.
		{key: "status", label: "Status", expr: "CASE WHEN {status} >= 400 THEN CAST({status} AS VARCHAR) END"},
	}
	if geo {
		dims = append(dims,
			changeDim{key: "country", label: "Country", rates: true},
			changeDim{key: "asn", label: "Network", rates: true})
	}
	if sources {
		dims = append(dims, changeDim{key: "source", label: "Source", expr: "log_source(source_file)", rates: true, slow: true})
	}
	return dims
}

// httpFiltered says which of them f filters by already.
func httpFiltered(f DashboardFilter) map[string]bool {
	return map[string]bool{
		"path": f.Path != "", "target": f.Target != "", "group": f.Group != "", "client_ip": f.ClientIP != "",
		"user_agent": f.UserAgent != "", "status": f.Status != "", "country": f.Country != "", "asn": f.ASN != "",
		"source": f.Source != "", "ua_kind": f.UAKind != "" || f.UserAgent != "",
	}
}

// changesSQL is the panel's query, with the dashboard's placeholders. With
// shares, request counts are shown as shares of all requests: for periods
// of different lengths, as a spike against the rest of the range.
func changesSQL(spec *logformat.Dash, f DashboardFilter, geo, sources, shares bool) string {
	dims, set := httpDims(spec, geo, sources), httpFiltered(f)
	var cols, sets, keys, values, rates, slow []string
	for _, d := range dims {
		col := "d_" + d.key
		if d.expr != "" {
			cols = append(cols, d.expr+" AS "+col)
		}
		if set[d.key] {
			continue // filtered by it already: every row has the same value
		}
		sets = append(sets, "("+col+")")
		keys = append(keys, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, alb.SQLString(d.key)))
		values = append(values, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, col))
		if d.rates {
			rates = append(rates, alb.SQLString(d.key))
		}
		if d.slow {
			slow = append(slow, alb.SQLString(d.key))
		}
	}
	if len(sets) == 0 {
		return ""
	}
	var labels []string
	for _, d := range dims {
		labels = append(labels, fmt.Sprintf("WHEN %s THEN %s", alb.SQLString(d.key), alb.SQLString(d.label)))
	}
	in := func(keys []string) string {
		if len(keys) == 0 {
			return "false"
		}
		return "v.filter_key IN (" + strings.Join(keys, ", ") + ")"
	}

	// Each user agent's kind, and each client's place, worked out once.
	lookups := `,
kinds AS (
  SELECT ua, ua_kind(ua) AS d_ua_kind
  FROM (SELECT DISTINCT d_user_agent AS ua FROM logrows)
)`
	join := " LEFT JOIN kinds ON kinds.ua = logrows.d_user_agent"
	if geo {
		lookups += `,
located AS (
  SELECT ip, coalesce(geo_country(ip), '-') AS d_country, coalesce('AS' || geo_asn(ip), '-') AS d_asn
  FROM (SELECT DISTINCT d_client_ip AS ip FROM logrows)
)`
		join += " LEFT JOIN located ON located.ip = logrows.d_client_ip"
	}

	// One pass over the two ranges, grouped every way at once; the empty
	// grouping set is the whole.
	return `WITH logrows AS (
  SELECT {cur} AS cur, {status} AS st, {lat} AS lat,
         ` + strings.Join(cols, ",\n         ") + `
  FROM {t}
  WHERE {prev_where}
)` + lookups + `,
base AS (SELECT * FROM logrows` + join + `),
slow AS (
  -- "slow" is slower than 95% of requests before
  SELECT quantile_cont(lat, 0.95) FILTER (WHERE NOT cur AND lat >= 0) AS slow_at FROM base
),
-- MATERIALIZED: read several times below, and costly to work out again
g AS MATERIALIZED (
  SELECT CASE ` + strings.Join(keys, " ") + ` END AS filter_key,
         CASE ` + strings.Join(values, " ") + ` END AS value,
         count(*) FILTER (WHERE cur) AS n,
         count(*) FILTER (WHERE NOT cur) AS pn,
         count(*) FILTER (WHERE cur AND st >= 500) AS n5,
         count(*) FILTER (WHERE NOT cur AND st >= 500) AS pn5,
         count(*) FILTER (WHERE cur AND st BETWEEN 400 AND 499) AS n4,
         count(*) FILTER (WHERE NOT cur AND st BETWEEN 400 AND 499) AS pn4,
         count(*) FILTER (WHERE cur AND lat > slow_at) AS ns,
         count(*) FILTER (WHERE NOT cur AND lat > slow_at) AS pns
  FROM base, slow
  GROUP BY GROUPING SETS (` + strings.Join(sets, ", ") + `, ())
),
whole AS (SELECT n, pn, n5, pn5, n4, pn4, ns, pns FROM g WHERE filter_key IS NULL),
-- A value that is all of both ranges (the one load balancer) only repeats
-- the figures at the top.
v AS (
  SELECT g.* FROM g, whole
  WHERE g.filter_key IS NOT NULL AND g.value IS NOT NULL AND whole.n > 0 AND whole.pn > 0
    AND NOT (g.n = whole.n AND g.pn = whole.pn)
),
-- How much each dimension grew as a rule: the median of its values' growth,
-- so that one newcomer (a scanner) doesn't make everything else look like
-- it dropped. Status codes, few and all of interest, go by the whole.
-- A median of 0 (most values absent from a short stretch) says nothing of
-- the rest: they go by the whole.
growth AS (
  SELECT filter_key, median(n / pn) AS growth
  FROM v
  WHERE pn >= ` + fmt.Sprint(minPrev) + ` AND filter_key <> 'status'
  GROUP BY 1
  HAVING count(*) >= 3
),
-- Errors and slow responses beyond what the value's own rate before (or
-- the whole range's, for values seldom seen before) would explain, and
-- beyond everything's rate now: when every path fails, no one path stands
-- out for failing too.
rated AS (
  SELECT v.filter_key, v.value, k.change, k.x, k.px, v.n, v.pn, whole.n AS wn,
         k.x - v.n * greatest(k.before_rate, k.wx / whole.n) AS excess,
         k.wx
  FROM v, whole, slow,
       LATERAL (SELECT *, CASE WHEN v.pn >= ` + fmt.Sprint(minPrev) + ` THEN px / v.pn ELSE wpx / whole.pn END AS before_rate
                FROM (VALUES ('5xx', v.n5, v.pn5, whole.n5, whole.pn5, true),
                             ('4xx', v.n4, v.pn4, whole.n4, whole.pn4, true),
                             ('slow', v.ns, v.pns, whole.ns, whole.pns, ` + in(slow) + `)
                     ) AS t(change, x, px, wx, wpx, applies)) AS k
  WHERE ` + in(rates) + ` AND k.applies
),
changes AS (
  SELECT filter_key, value,
         CASE change WHEN 'slow' THEN format('over {:.2f} s', slow_at) ELSE change || ' rate' END AS change,
         CASE WHEN pn = 0 THEN 'new' ELSE format('{:.1f}%', 100.0 * px / pn) END AS before,
         format('{:.1f}%', 100.0 * x / n) AS now,
         format('{:.0f}% of {}', 100.0 * excess / wx, CASE change WHEN 'slow' THEN 'slow responses' ELSE change END) AS impact,
         excess / wx AS score
  FROM rated, slow
  -- at least 5 more, half as many again as expected, and twice the rate
  -- of everything now
  WHERE x >= 5 AND excess >= 5 AND x >= 1.5 * (x - excess) AND x * wn >= 2 * wx * n
  UNION ALL
  -- Requests: more or fewer than before, the usual growth aside.
  -- Status codes are measured against all errors of their class.
  SELECT filter_key, value,
         CASE filter_key WHEN 'status' THEN 'responses' ELSE 'requests' END AS change,
         ` + countCol("v.pn", "whole.pn", shares) + ` AS before,
         ` + countCol("v.n", "whole.n", shares) + ` AS now,
         CASE WHEN v.pn = 0 THEN 'new'
              WHEN v.n = 0 THEN 'stopped'
              WHEN v.n > e.expected THEN format('{:.1f}× as many', v.n / e.expected)
              ELSE format('{:.0f}% fewer', 100 - 100.0 * v.n / e.expected) END AS impact,
         abs(v.n - e.expected) / e.base AS score
  FROM v CROSS JOIN whole LEFT JOIN growth USING (filter_key),
       LATERAL (SELECT v.pn * coalesce(NULLIF(growth.growth, 0), whole.n / whole.pn) AS expected,
                       CASE WHEN v.filter_key <> 'status' THEN whole.n
                            WHEN TRY_CAST(v.value AS INTEGER) >= 500 THEN greatest(whole.n5, whole.pn5)
                            ELSE greatest(whole.n4, whole.pn4) END AS base) AS e
  WHERE abs(v.n - e.expected) >= CASE WHEN v.filter_key = 'status' THEN 5 ELSE greatest(20, 0.01 * whole.n) END
    AND (v.n >= 2 * e.expected OR (v.n <= 0.5 * e.expected AND v.pn >= ` + fmt.Sprint(minPrev) + `))
)
SELECT CASE filter_key ` + strings.Join(labels, " ") + ` END AS what,
       value, change, before, now, impact, filter_key
FROM changes, whole
WHERE whole.n > 0 AND whole.pn > 0 AND score >= 0.05
ORDER BY score DESC, what, value
LIMIT 15`
}

// countCol is SQL showing n requests out of all: the count, or with
// shares, its share of all.
func countCol(n, all string, shares bool) string {
	if !shares {
		return "format('{:,}', " + n + ")"
	}
	return "CASE WHEN " + n + " = 0 THEN '0%' WHEN 100.0 * " + n + " / " + all + " < 0.1 THEN '<0.1%' " +
		"ELSE format('{:.1f}%', 100.0 * " + n + " / " + all + ") END"
}
