package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
)

// Explaining a few: a handful of 5xx, denied calls or Lambda crashes is too
// little for rates to say anything, so nothing would stand out. When a
// stretch has at most fewMax of them, the explanation also says what those
// have in common: values that half of them or more share, and that chance
// would not give so many of them, going by how common each value is in the
// whole range. For a single one, it says what it was.

const (
	fewMax = 20
	// fewChance is how likely a value may be to turn up that often by
	// chance and still be listed.
	fewChance = 0.02
)

// ExplainFew is what the few errors (or rows turned away) in a stretch
// have in common.
type ExplainFew struct {
	Count int64  `json:"count"`
	Rest  int64  `json:"rest"` // how many the rest of the range had
	Name  string `json:"name"` // what they are: 5xx responses, denied call
	// Result has the columns what, value, few (how many of them have it),
	// usual (its share of everything in the range), before (how many of the
	// rest of the range's have it) and filter_key.
	Result *Result `json:"result"`
	SQL    string  `json:"sql"`
}

// explainFew looks at the n rows of the stretch that meet bad, a condition
// with the caller's placeholders, which q fills in; rest is how many the
// rest of the range had. nil when there are none, or more than a few.
func (e *Engine) explainFew(ctx context.Context, n, rest int64, name, unit, bad string, dims []changeDim, set map[string]bool, q func(string) string) (*ExplainFew, error) {
	if n < 1 || n > fewMax {
		return nil, nil
	}
	s := fewSQL(dims, set, unit)
	if s == "" {
		return nil, nil
	}
	f := &ExplainFew{Count: n, Rest: rest, Name: name, SQL: q(strings.ReplaceAll(s, "{few}", bad))}
	var err error
	f.Result, err = e.Query(ctx, f.SQL, 100, "")
	return f, err
}

// fewSQL is the query for what a few rows have in common, over dims less
// those set already filters by: {few} the rows, {cur} the stretch and
// {prev_where} the range.
func fewSQL(dims []changeDim, set map[string]bool, unit string) string {
	var cols, sets, keys, values, labels, marked, lookups []string
	joins := ""
	places := map[string]string{"country": "coalesce(geo_country(ip), '-')", "asn": "coalesce('AS' || geo_asn(ip), '-')"}
	var located []string
	for _, d := range dims {
		col := "d_" + d.key
		if d.expr != "" {
			cols = append(cols, d.expr+" AS "+col)
		} else if p := places[d.key]; p != "" {
			located = append(located, p+" AS "+col)
		} else { // the user agent's kind
			lookups = append(lookups, `kinds AS (
  SELECT ua, ua_kind(ua) AS `+col+`
  FROM (SELECT DISTINCT d_user_agent AS ua FROM logrows)
)`)
			joins += " LEFT JOIN kinds ON kinds.ua = logrows.d_user_agent"
		}
		if set[d.key] || d.trivial {
			continue
		}
		sets = append(sets, "("+col+")")
		keys = append(keys, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, alb.SQLString(d.key)))
		values = append(values, fmt.Sprintf("WHEN grouping(%s) = 0 THEN %s", col, col))
		labels = append(labels, fmt.Sprintf("WHEN %s THEN %s", alb.SQLString(d.key), alb.SQLString(d.label)))
		// Only the values the few have are counted.
		only := ""
		if d.unsaid != "" {
			only = fmt.Sprintf(" AND %s <> %s", col, alb.SQLString(d.unsaid))
		}
		marked = append(marked, fmt.Sprintf("CASE WHEN %[1]s IN (SELECT %[1]s FROM few)%[2]s THEN %[1]s END AS %[1]s", col, only))
	}
	if len(sets) == 0 {
		return ""
	}
	if len(located) > 0 {
		lookups = append(lookups, `located AS (
  SELECT ip, `+strings.Join(located, ", ")+`
  FROM (SELECT DISTINCT d_client_ip AS ip FROM logrows)
)`)
		joins += " LEFT JOIN located ON located.ip = logrows.d_client_ip"
	}
	extra := ""
	for _, l := range lookups {
		extra += ",\n" + l
	}
	return `WITH logrows AS (
  SELECT {cur} AS cur, coalesce({few}, false) AS few,
         ` + strings.Join(cols, ",\n         ") + `
  FROM {t}
  WHERE {prev_where}
)` + extra + `,
base AS (SELECT * FROM logrows` + joins + `),
few AS MATERIALIZED (SELECT * FROM base WHERE cur AND few),
marked AS (
  SELECT cur, few,
         ` + strings.Join(marked, ",\n         ") + `
  FROM base
),
g AS MATERIALIZED (
  SELECT CASE ` + strings.Join(keys, " ") + ` END AS filter_key,
         CASE ` + strings.Join(values, " ") + ` END AS value,
         count(*) AS n,
         count(*) FILTER (WHERE cur AND few) AS x,
         count(*) FILTER (WHERE NOT cur AND few) AS px
  FROM marked
  GROUP BY GROUPING SETS (` + strings.Join(sets, ", ") + `, ())
),
whole AS (SELECT n AS wn, x AS wx FROM g WHERE filter_key IS NULL)
SELECT CASE filter_key ` + strings.Join(labels, " ") + ` END AS what, value,
       format('{:d} of {:d}', x, wx) AS few,
       CASE WHEN 100.0 * n / wn < 0.1 THEN '<0.1%' ELSE format('{:.1f}%', 100.0 * n / wn) END || ` + alb.SQLString(" of "+unit) + ` AS usual,
       px AS before, filter_key
FROM g, whole
WHERE filter_key IS NOT NULL AND value IS NOT NULL AND x > 0
  -- A single one: what it was, less what most rows are. More: shared by
  -- half of them, and by more than chance would have.
  AND CASE WHEN wx = 1 THEN n < 0.5 * wn
           ELSE x >= 2 AND 2 * x >= wx
             AND factorial(CAST(wx AS INTEGER)) / (factorial(CAST(x AS INTEGER)) * factorial(CAST(wx - x AS INTEGER))) * pow(n / wn, x) <= ` + fmt.Sprint(fewChance) + ` END
ORDER BY x DESC, n, what, value
LIMIT 12`
}
