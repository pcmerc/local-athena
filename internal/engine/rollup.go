package engine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Per-minute summaries ("rollups") of a big HTTP log table, kept in the
// cache database next to it, for the dashboard's long ranges. Each minute
// of each load balancer (bucket, distribution) and source holds its
// request and status counts, bytes and the parts of a request's time, so
// counts read from them are exact. Response times are kept as a histogram
// of fine bands, ten to each of the latency heatmap's, so the heatmap is
// exact too, but p50/p95/p99 read from it are within a few percent.
//
// Next to them, hourly summaries of each path (as the dashboard groups
// paths) and target hold the dashboard lists' counts, the parts of a
// request's time and a response-time histogram, for its lists of paths,
// slowest paths, where the time goes and targets. A table whose paths are
// so many that these would be big (a quarter of its rows) goes without.
//
// They are built once a table holds RollupRows rows, and kept up to date
// as files come and go: each import or removal marks the minutes it
// touched, whose minutes and hours are summed again from the table. A
// check that they add up to the table's rows, after every load, rebuilds
// them if not.

// DefaultRollupRows is how many rows a table needs before it gets
// per-minute summaries.
const DefaultRollupRows = 5_000_000

// rollupVersion changes when what the summaries hold changes; a cached
// one of another version is built again.
const rollupVersion = "2"

// latencyBinsTable holds each histogram band's bounds, for the queries.
const latencyBinsTable = "_local_athena_latency_bins"

func rollupTable(t string) string   { return "_local_athena_rollup_" + t }
func rollhistTable(t string) string { return "_local_athena_rollhist_" + t }
func hourlyTable(t string) string   { return "_local_athena_hourly_" + t }
func hourhistTable(t string) string { return "_local_athena_hourhist_" + t }

// hourlyMaxShare: hourly summaries bigger than 1/hourlyMaxShare of the
// table's rows are dropped, as reading them would save little (0: kept
// however big, for tests of small tables).
var hourlyMaxShare = 4

// subBins is how many histogram bands each latency heatmap band is split
// into: a band's ends are at most 3x apart, so each of these is at most
// 3^(1/10), about 12%, wide.
const subBins = 10

// latBin is one band of the response-time histogram: [lo, hi) seconds,
// inside the latency heatmap's band.
type latBin struct {
	band   int
	lo, hi float64
}

// rollupTop is where the slowest heatmap band (60 s and slower) is split
// up to; slower than that is one band, up to a week.
const rollupTop = 3600

// latencyBins are the histogram's bands, in order: the heatmap's first
// band (below 1 ms, where times logged in whole milliseconds are all 0) as
// one, the others split into subBins, evenly on a log scale.
var latencyBins = func() []latBin {
	bins := []latBin{{0, 0, LatencyEdges[0]}}
	edges := append(append([]float64(nil), LatencyEdges...), rollupTop)
	for band := 1; band < len(edges); band++ {
		lo, hi := edges[band-1], edges[band]
		for i := 0; i < subBins; i++ {
			bins = append(bins, latBin{band,
				lo * math.Pow(hi/lo, float64(i)/subBins),
				lo * math.Pow(hi/lo, float64(i+1)/subBins)})
		}
	}
	return append(bins, latBin{len(LatencyEdges), rollupTop, maxLatency})
}()

// latencyBinSQL is SQL for the histogram band x (seconds, >= 0) falls in.
// The heatmap's band edges are tested first, exactly as latencyBand does,
// so each heatmap band's count is the sum of its histogram bands'.
func latencyBinSQL(x string) string {
	// Edges written as latencyBand writes them, so both compare alike.
	num := func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
	var b strings.Builder
	fmt.Fprintf(&b, "CASE WHEN %s < %s THEN 0", x, num(LatencyEdges[0]))
	edges := append(append([]float64(nil), LatencyEdges...), rollupTop)
	for band := 1; band < len(edges); band++ {
		lo, hi := edges[band-1], edges[band]
		first := 1 + (band-1)*subBins
		fmt.Fprintf(&b, " WHEN %s < %s THEN %d + least(%d, greatest(0, CAST(floor(%d * ln(%s / %s) / ln(%s / %s)) AS INTEGER)))",
			x, num(hi), first, subBins-1, subBins, x, num(lo), num(hi), num(lo))
	}
	fmt.Fprintf(&b, " ELSE %d END", len(latencyBins)-1)
	return b.String()
}

// rollupFields fills a format's columns into the summaries' SQL.
func rollupFields(spec *logformat.Dash) *strings.Replacer {
	own := "false"
	if spec.Upstream != "" {
		own = fmt.Sprintf("%s >= 500 AND %s IS NULL", spec.Status, spec.Upstream)
	}
	return strings.NewReplacer("{status}", spec.Status, "{own}", own, "{lat}", spec.Latency,
		"{group}", spec.Group, "{bytes}", spec.Bytes)
}

// hourlyFields fills a format's columns into the hourly summaries' SQL,
// as the dashboard's queries write them.
func (e *Engine) hourlyFields(spec *logformat.Dash) *strings.Replacer {
	own := "false"
	if spec.Upstream != "" {
		own = fmt.Sprintf("%s >= 500 AND %s IS NULL", spec.Status, spec.Upstream)
	}
	return strings.NewReplacer("{status}", spec.Status, "{own}", own, "{lat}", spec.Latency,
		"{ok}", "("+spec.Latency+") >= 0", "{upstream}", spec.Upstream,
		"{group}", spec.Group, "{path}", e.pathSQL(spec.Path), "{target}", spec.Target)
}

// hourlyDims are what the hourly summaries are kept by: each one's name,
// in their dim column, and its SQL, filled by hourlyFields.
var hourlyDims = [][2]string{{"path", "{path}"}, {"target", "{target}"}}

// hourlyAggs are the hourly sums, over a format's rows: counts as the
// lists count them (up_5xx: the target's 5xx), and the parts of a
// request's time as rollupAggs sums them.
func hourlyAggs(spec *logformat.Dash) string {
	up5 := "false"
	if spec.Upstream != "" {
		up5 = "{upstream} >= 500"
	}
	s := `count(*) AS requests,
       count(*) FILTER (WHERE {status} BETWEEN 400 AND 499) AS s4xx,
       count(*) FILTER (WHERE {status} >= 500) AS s5xx,
       count(*) FILTER (WHERE ` + up5 + `) AS up_5xx,
       count(*) FILTER (WHERE {own}) AS own_5xx,
       count(*) FILTER (WHERE {ok}) AS ok_n`
	if len(spec.Phases) > 0 {
		ok := phasesOK(spec)
		s += fmt.Sprintf(",\n       count(*) FILTER (WHERE %s) AS ph_n", ok)
		for i, ph := range spec.Phases {
			s += fmt.Sprintf(",\n       sum(%s) FILTER (WHERE %s) AS ph%d", ph.SQL, ok, i)
		}
	}
	return s
}

// hourlySQL is the SELECT that sums table t's rows matching where into
// hourly rows per path and per target, and the one that sums them into
// their histograms.
func (e *Engine) hourlySQL(t string, spec *logformat.Dash, where string) (main, hist string) {
	f := e.hourlyFields(spec)
	var m, h []string
	for _, d := range hourlyDims {
		m = append(m, `SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, {group} AS grp, log_source(source_file) AS src,
       '`+d[0]+`' AS dim, `+d[1]+` AS key,
       `+hourlyAggs(spec)+`
FROM `+t+`
WHERE time IS NOT NULL AND `+where+`
GROUP BY ALL`)
		h = append(h, `SELECT hour, grp, src, '`+d[0]+`' AS dim, key, `+latencyBinSQL("x")+` AS bin, count(*) AS n
FROM (
  SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, {group} AS grp, log_source(source_file) AS src,
         `+d[1]+` AS key, ({lat}) AS x
  FROM `+t+`
  WHERE time IS NOT NULL AND {ok} AND `+where+`
)
GROUP BY ALL`)
	}
	return f.Replace(strings.Join(m, "\nUNION ALL BY NAME\n")), f.Replace(strings.Join(h, "\nUNION ALL\n"))
}

// phasesOK is SQL that is true when every part of a request's time was
// measured, as the series' averages count them.
func phasesOK(spec *logformat.Dash) string {
	var ok []string
	for _, ph := range spec.Phases {
		ok = append(ok, fmt.Sprintf("(%s) >= 0", ph.SQL))
	}
	return strings.Join(ok, " AND ")
}

// rollupSQL is the SELECT that sums table t's rows matching where into
// per-minute rows, and the one that sums them into the histogram.
func rollupSQL(t string, spec *logformat.Dash, where string) (main, hist string) {
	f := rollupFields(spec)
	main = f.Replace(`SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, {group} AS grp, log_source(source_file) AS src,
       ` + rollupAggs(spec) + `
FROM ` + t + `
WHERE time IS NOT NULL AND ` + where + `
GROUP BY ALL`)
	hist = f.Replace(`SELECT minute, grp, src, ` + latencyBinSQL("x") + ` AS bin,
       count(*) AS n, count(*) FILTER (WHERE s >= 500) AS n5
FROM (
  SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, {group} AS grp, log_source(source_file) AS src,
         ({lat}) AS x, {status} AS s
  FROM ` + t + `
  WHERE time IS NOT NULL AND ({lat}) >= 0 AND ` + where + `
)
GROUP BY ALL`)
	return main, hist
}

// rollupSignature names what a table's summaries were built from: their
// version, the table's layout, the sources (log_source's names) and the
// routes paths are grouped by.
func (e *Engine) rollupSignature(t *tableSet) string {
	h := sha256.Sum256([]byte(rollupVersion + "\x00" + e.layoutOf(t.format, false) + "\x00" + e.logSourceMacro() + "\x00" + e.opts.Routes.Signature()))
	return hex.EncodeToString(h[:12])
}

func rollupKey(table string) string { return "rollup:" + table }

// rollupMinRows is how many rows a table needs for summaries; -1: none.
func (e *Engine) rollupMinRows() int64 {
	switch {
	case e.opts.Lazy || e.opts.RollupRows < 0:
		return -1
	case e.opts.RollupRows == 0:
		return DefaultRollupRows
	}
	return e.opts.RollupRows
}

// hasRollup says whether table's summaries are ready to read: built and
// up to date with the table.
func (e *Engine) hasRollup(table string) bool {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.rollups[table]
}

// hasHourly says whether table's hourly summaries are ready to read.
func (e *Engine) hasHourly(table string) bool {
	e.statsMu.RLock()
	defer e.statsMu.RUnlock()
	return e.hourlies[table]
}

// setRollup notes whether table's summaries are ready, and its hourly ones.
func (e *Engine) setRollup(table string, ready, hourly bool) {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	if e.rollups == nil {
		e.rollups, e.hourlies = map[string]bool{}, map[string]bool{}
	}
	delete(e.rollups, table)
	delete(e.hourlies, table)
	if ready {
		e.rollups[table] = true
		if hourly {
			e.hourlies[table] = true
		}
	}
}

func (e *Engine) tableExists(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, name string) bool {
	var n int
	_ = q.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_name = ?", name).Scan(&n)
	return n > 0
}

// rollupsKept says whether table has summaries in the database (up to
// date or not), so that a load must mark what it changes.
func (e *Engine) rollupsKept(ctx context.Context, t *tableSet) bool {
	return t.format.Dash != nil && e.rollupMinRows() > 0 && e.tableExists(ctx, e.db, rollupTable(t.name))
}

// dropRollups removes table's summaries.
func (e *Engine) dropRollups(ctx context.Context, table string) error {
	e.setRollup(table, false, false)
	return e.exec(ctx,
		"DROP TABLE IF EXISTS "+rollupTable(table),
		"DROP TABLE IF EXISTS "+rollhistTable(table),
		"DROP TABLE IF EXISTS "+hourlyTable(table),
		"DROP TABLE IF EXISTS "+hourhistTable(table),
		"DELETE FROM "+metaTable+" WHERE key = "+logformat.SQLString(rollupKey(table)))
}

// A timeSpan is a stretch of a table a load changed: rows from min to max
// (both included) went in or out.
type timeSpan struct{ min, max time.Time }

// markChanged notes that rows from min to max of t went in or out, if t
// keeps summaries; it is called in the transaction that changes them.
func (t *tableSet) markChanged(min, max sql.NullTime) {
	if t.rollupKept && min.Valid && max.Valid {
		t.changed = append(t.changed, timeSpan{min.Time.UTC(), max.Time.UTC()})
	}
}

// minuteSpans turns changed stretches into whole minutes to sum again,
// [from, to), merging those that touch.
func minuteSpans(spans []timeSpan) [][2]time.Time { return unitSpans(spans, time.Minute) }

// unitSpans turns changed stretches into whole units (minutes, hours) to
// sum again, [from, to), merging those that touch.
func unitSpans(spans []timeSpan, unit time.Duration) [][2]time.Time {
	var out [][2]time.Time
	spans = slices.Clone(spans)
	sort.Slice(spans, func(i, j int) bool { return spans[i].min.Before(spans[j].min) })
	for _, s := range spans {
		from, to := s.min.Truncate(unit), s.max.Truncate(unit).Add(unit)
		if n := len(out); n > 0 && !from.After(out[n-1][1]) {
			if to.After(out[n-1][1]) {
				out[n-1][1] = to
			}
			continue
		}
		out = append(out, [2]time.Time{from, to})
	}
	return out
}

// syncRollup brings table t's summaries in line with it after a load:
// built if it has grown past rollupMinRows (or they are of another
// version), the minutes the load changed summed again, or dropped if it
// has shrunk below. It reports whether it built them from scratch.
func (e *Engine) syncRollup(ctx context.Context, t *tableSet, rows int64) (built bool, err error) {
	if t.format.Dash == nil {
		return false, nil
	}
	min := e.rollupMinRows()
	exists := e.tableExists(ctx, e.db, rollupTable(t.name)) && e.tableExists(ctx, e.db, rollhistTable(t.name))
	if min < 0 || rows < min {
		if exists || e.tableExists(ctx, e.db, rollupTable(t.name)) || e.tableExists(ctx, e.db, hourlyTable(t.name)) {
			return false, e.dropRollups(ctx, t.name)
		}
		e.setRollup(t.name, false, false)
		return false, nil
	}
	sig := e.rollupSignature(t)
	var stored string
	_ = e.db.QueryRowContext(ctx, "SELECT value FROM "+metaTable+" WHERE key = ?", rollupKey(t.name)).Scan(&stored)
	switch {
	case !exists || stored != sig:
		if err := e.buildRollup(ctx, t, sig); err != nil {
			return false, err
		}
		built = true
	case len(t.changed) > 0:
		if err := e.updateRollup(ctx, t, t.changed); err != nil {
			return false, err
		}
	}
	// They must add up to the table: if a change slipped by, build again.
	ok, err := e.rollupAddsUp(ctx, t.name)
	if err != nil {
		return built, err
	}
	if !ok {
		if err := e.buildRollup(ctx, t, sig); err != nil {
			return built, err
		}
		built = true
	}
	e.setRollup(t.name, true, e.tableExists(ctx, e.db, hourlyTable(t.name)))
	return built, nil
}

// rollupAddsUp says whether table's summaries, the hourly ones too if it
// has them, count each of its rows once.
func (e *Engine) rollupAddsUp(ctx context.Context, table string) (bool, error) {
	q := fmt.Sprintf("SELECT (SELECT coalesce(sum(requests), 0) FROM %s) = (SELECT count(time) FROM %s)", rollupTable(table), table)
	if e.tableExists(ctx, e.db, hourlyTable(table)) {
		q = fmt.Sprintf(`WITH n AS (SELECT count(time) AS n FROM %[1]s)
SELECT (SELECT coalesce(sum(requests), 0) FROM %[2]s) = n
   AND (SELECT coalesce(sum(requests), 0) FROM %[3]s WHERE dim = 'path') = n
   AND (SELECT coalesce(sum(requests), 0) FROM %[3]s WHERE dim = 'target') = n
FROM n`, table, rollupTable(table), hourlyTable(table))
	}
	var ok bool
	err := e.db.QueryRowContext(ctx, q).Scan(&ok)
	return ok, err
}

// buildRollup sums the whole table, replacing any summaries in one
// transaction, so a query reads the old ones or the new.
func (e *Engine) buildRollup(ctx context.Context, t *tableSet, sig string) error {
	main, hist := rollupSQL(t.name, t.format.Dash, "true")
	hmain, hhist := e.hourlySQL(t.name, t.format.Dash, "true")
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, s := range []string{
		latencyBinsSQL(),
		"CREATE OR REPLACE TABLE " + rollupTable(t.name) + " AS SELECT * FROM (" + main + ") ORDER BY minute",
		"CREATE OR REPLACE TABLE " + rollhistTable(t.name) + " AS SELECT * FROM (" + hist + ") ORDER BY minute",
		"CREATE OR REPLACE TABLE " + hourlyTable(t.name) + " AS SELECT * FROM (" + hmain + ") ORDER BY hour",
		"CREATE OR REPLACE TABLE " + hourhistTable(t.name) + " AS SELECT * FROM (" + hhist + ") ORDER BY hour",
		"INSERT OR REPLACE INTO " + metaTable + " VALUES (" + logformat.SQLString(rollupKey(t.name)) + ", " + logformat.SQLString(sig) + ")",
	} {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("building per-minute summaries of %s: %w", t.name, err)
		}
	}
	// Paths so many that the hourly summaries are big: none.
	var big bool
	if hourlyMaxShare > 0 {
		if err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT (SELECT count(*) FROM %s) + (SELECT count(*) FROM %s) > (SELECT count(*) FROM %s) / %d",
			hourlyTable(t.name), hourhistTable(t.name), t.name, hourlyMaxShare)).Scan(&big); err != nil {
			return err
		}
	}
	if big {
		for _, s := range []string{"DROP TABLE " + hourlyTable(t.name), "DROP TABLE " + hourhistTable(t.name)} {
			if _, err := tx.ExecContext(ctx, s); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// updateRollup sums the minutes, and hours, the changed stretches touch
// again, in one transaction.
func (e *Engine) updateRollup(ctx context.Context, t *tableSet, changed []timeSpan) error {
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if e.tableExists(ctx, tx, hourlyTable(t.name)) {
		for _, s := range unitSpans(changed, time.Hour) {
			in := fmt.Sprintf("hour >= %s AND hour < %s", tsLiteral(s[0]), tsLiteral(s[1]))
			main, hist := e.hourlySQL(t.name, t.format.Dash, fmt.Sprintf("time >= %s AND time < %s", tsLiteral(s[0]), tsLiteral(s[1])))
			for _, q := range []string{
				"DELETE FROM " + hourlyTable(t.name) + " WHERE " + in,
				"INSERT INTO " + hourlyTable(t.name) + " BY NAME " + main,
				"DELETE FROM " + hourhistTable(t.name) + " WHERE " + in,
				"INSERT INTO " + hourhistTable(t.name) + " BY NAME " + hist,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("updating hourly summaries of %s: %w", t.name, err)
				}
			}
		}
	}
	for _, s := range minuteSpans(changed) {
		in := fmt.Sprintf("minute >= %s AND minute < %s", tsLiteral(s[0]), tsLiteral(s[1]))
		main, hist := rollupSQL(t.name, t.format.Dash, fmt.Sprintf("time >= %s AND time < %s", tsLiteral(s[0]), tsLiteral(s[1])))
		for _, q := range []string{
			"DELETE FROM " + rollupTable(t.name) + " WHERE " + in,
			"INSERT INTO " + rollupTable(t.name) + " " + main,
			"DELETE FROM " + rollhistTable(t.name) + " WHERE " + in,
			"INSERT INTO " + rollhistTable(t.name) + " " + hist,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("updating per-minute summaries of %s: %w", t.name, err)
			}
		}
	}
	return tx.Commit()
}

// latencyBinsSQL (re)creates the table of the histogram's bands.
func latencyBinsSQL() string {
	var rows []string
	for i, b := range latencyBins {
		rows = append(rows, fmt.Sprintf("(%d, %d, %s, %s)", i, b.band,
			strconv.FormatFloat(b.lo, 'g', 17, 64), strconv.FormatFloat(b.hi, 'g', 17, 64)))
	}
	return "CREATE OR REPLACE TABLE " + latencyBinsTable + " AS SELECT * FROM (VALUES " + strings.Join(rows, ", ") + ") v(bin, band, lo, hi)"
}
