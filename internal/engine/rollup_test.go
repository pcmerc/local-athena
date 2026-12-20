package engine

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestLatencyBins(t *testing.T) {
	if n := len(latencyBins); n != 1+len(LatencyEdges)*subBins+1 {
		t.Fatalf("%d bins", n)
	}
	for i, b := range latencyBins {
		if i > 0 && math.Abs(b.lo-latencyBins[i-1].hi) > 1e-12*b.lo {
			t.Errorf("bin %d starts at %g, the one before ends at %g", i, b.lo, latencyBins[i-1].hi)
		}
		if !(b.hi > b.lo) {
			t.Errorf("bin %d: %g-%g", i, b.lo, b.hi)
		}
	}
	// Each bin's band is the heatmap's, and SQL puts a time in the bin
	// whose bounds hold it.
	e := open(t, Options{Source: t.TempDir(), Lazy: true})
	for _, x := range []float64{0, 0.0004, 0.001, 0.0012, 0.0025, 0.004, 0.0999, 0.1, 0.25, 0.7, 1, 2.4999, 2.5, 9.9, 29, 30, 59.9, 60, 61, 1000, 3599, 3600, 50000} {
		x := x
		row := one(t, e, fmt.Sprintf("SELECT %s, %s", latencyBinSQL(strconv.FormatFloat(x, 'g', -1, 64)), latencyBand(strconv.FormatFloat(x, 'g', -1, 64))))
		bin, band := int(row[0].(int32)), int(row[1].(int32))
		b := latencyBins[bin]
		if b.band != band {
			t.Errorf("%g: bin %d is in band %d, the heatmap's is %d", x, bin, b.band, band)
		}
		if x < b.lo || (x >= b.hi && bin != len(latencyBins)-1) {
			t.Errorf("%g: bin %d is %g-%g", x, bin, b.lo, b.hi)
		}
	}
}

func TestSplitMinutes(t *testing.T) {
	at := func(s string) time.Time { tm, _ := time.Parse(time.RFC3339, s); return tm }
	whole, ok, cut := splitMinutes(at("2026-12-10T10:00:30Z"), at("2026-12-10T10:05:10Z"))
	if !ok || whole != [2]time.Time{at("2026-12-10T10:01:00Z"), at("2026-12-10T10:05:00Z")} || len(cut) != 2 {
		t.Errorf("%v %v %v", whole, ok, cut)
	}
	if _, ok, cut := splitMinutes(at("2026-12-10T10:00:00Z"), at("2026-12-10T10:05:00Z")); !ok || len(cut) != 0 {
		t.Errorf("aligned: %v %v", ok, cut)
	}
	if _, ok, cut := splitMinutes(at("2026-12-10T10:00:10Z"), at("2026-12-10T10:00:50Z")); ok || len(cut) != 1 {
		t.Errorf("inside a minute: %v %v", ok, cut)
	}
	got := minuteSpans([]timeSpan{
		{at("2026-12-10T10:00:30Z"), at("2026-12-10T10:02:10Z")},
		{at("2026-12-10T12:00:00Z"), at("2026-12-10T12:00:00Z")},
		{at("2026-12-10T10:02:50Z"), at("2026-12-10T10:04:00Z")},
	})
	want := [][2]time.Time{{at("2026-12-10T10:00:00Z"), at("2026-12-10T10:05:00Z")}, {at("2026-12-10T12:00:00Z"), at("2026-12-10T12:01:00Z")}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("minuteSpans = %v", got)
	}
}

// bigHourly keeps hourly summaries for the rest of a test, however big
// they are next to its small tables.
func bigHourly(t *testing.T) {
	old := hourlyMaxShare
	hourlyMaxShare = 0
	t.Cleanup(func() { hourlyMaxShare = old })
}

// rollupPair loads the same logs twice: with summaries for every table,
// and with none.
func rollupPair(t *testing.T, dir string) (summed, plain *Engine) {
	t.Helper()
	bigHourly(t)
	summed = open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "s.duckdb"), RollupRows: 1})
	plain = open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "p.duckdb"), RollupRows: -1})
	for _, e := range []*Engine{summed, plain} {
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return summed, plain
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case nil:
		return 0, false
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	}
	f, err := strconv.ParseFloat(fmt.Sprint(v), 64)
	return f, err == nil
}

// sameResult checks that two panels' results match: every column exactly,
// except those given a tolerance, which must be within it of each other.
// Tolerances of 1% and more apply only to rows of minN requests or more:
// a percentile of a handful of requests is no test of a histogram.
func sameResult(t *testing.T, what string, got, want *Result, tol map[string]float64, minN float64) {
	t.Helper()
	if fmt.Sprint(got.Columns) != fmt.Sprint(want.Columns) {
		t.Fatalf("%s: columns %v, want %v", what, got.Columns, want.Columns)
	}
	if len(got.Rows) != len(want.Rows) {
		t.Fatalf("%s: %d rows, want %d", what, len(got.Rows), len(want.Rows))
	}
	reqCol := -1
	for j, c := range want.Columns {
		if c == "requests" {
			reqCol = j
		}
	}
	for i := range got.Rows {
		n := math.Inf(1)
		if reqCol >= 0 {
			n, _ = num(want.Rows[i][reqCol])
		}
		for j, c := range got.Columns {
			g, w := got.Rows[i][j], want.Rows[i][j]
			tl, ok := tol[c]
			if !ok {
				if fmt.Sprint(g) != fmt.Sprint(w) {
					t.Errorf("%s row %d %s = %v, want %v", what, i, c, g, w)
				}
				continue
			}
			gf, gok := num(g)
			wf, wok := num(w)
			if gok != wok {
				t.Errorf("%s row %d %s = %v, want %v", what, i, c, g, w)
				continue
			}
			if tl >= 0.01 && n < minN {
				continue
			}
			if gok && math.Abs(gf-wf) > tl*math.Max(math.Abs(wf), 0.002) {
				t.Errorf("%s row %d %s = %v, want %v (±%g%%)", what, i, c, g, w, 100*tl)
			}
		}
	}
}

var pctCols = map[string]float64{"p50": 0.08, "p95": 0.08, "p99": 0.08, "prev_p95": 0.08, "prev_p99": 0.08}

func TestRollupMatchesTable(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 9, Rows: 40000}); err != nil {
		t.Fatal(err)
	}
	summed, plain := rollupPair(t, dir)
	if !summed.hasRollup("alb_logs") || plain.hasRollup("alb_logs") {
		t.Fatal("summaries: want them in one engine only")
	}
	ctx := context.Background()
	var group string
	for _, req := range []DashboardRequest{
		{Last: -1},
		{From: "2026-12-08T03:17:41Z", To: "2026-12-12T19:02:09.5Z"},
		{From: "2026-12-09T00:00:00Z", To: "2026-12-12T00:00:00Z", Compare: "day"},
		{From: "2026-12-13T06:00:20Z", To: "2026-12-14T06:00:20Z", Compare: "week"},
		{From: "2026-12-10T05:00:00Z", To: "2026-12-10T09:30:00Z", Compare: "2026-12-09T05:00:00Z"},
		{Last: 30 * 3600, Filter: DashboardFilter{Group: "?"}},
	} {
		if req.Filter.Group == "?" {
			req.Filter.Group = group
		}
		s, err := summed.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := plain.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if group == "" && len(p.Groups) > 0 {
			group = p.Groups[0]
		}
		what := fmt.Sprintf("%+v", req)
		if !s.Approx || p.Approx {
			t.Errorf("%s: approx %v and %v", what, s.Approx, p.Approx)
		}
		if s.HeatFrom != p.HeatFrom || s.From != p.From {
			t.Errorf("%s: heat from %s, %s", what, s.HeatFrom, p.HeatFrom)
		}
		sameResult(t, what+" totals", s.Panels["totals"].Result, p.Panels["totals"].Result, pctCols, 1000)
		// Each hour's p50 and p95; a p99 of an hour's ~200 requests is two of them.
		sameResult(t, what+" series", s.Panels["series"].Result, p.Panels["series"].Result, map[string]float64{
			"p50": 0.12, "p95": 0.12, "p99": math.Inf(1), "ph0": 1e-9, "ph1": 1e-9, "ph2": 1e-9}, 100)
		sameResult(t, what+" latency heatmap", s.Panels["latency_heat"].Result, p.Panels["latency_heat"].Result, nil, 0)
		if (s.Panels["baseline"] != nil) != s.ApproxBand || p.ApproxBand {
			t.Errorf("%s: approx band %v and %v", what, s.ApproxBand, p.ApproxBand)
		}
		if b := p.Panels["baseline"]; b != nil {
			sameResult(t, what+" baseline", s.Panels["baseline"].Result, b.Result, map[string]float64{
				"r5_lo": 1e-9, "r5_hi": 1e-9, "p95_lo": 0.12, "p95_hi": 0.12}, 0)
		}
		// The lists from hourly summaries: counts exact, percentiles close.
		for _, name := range []string{"paths", "targets", "time_paths", "slow_paths"} {
			sp, pp := s.Panels[name], p.Panels[name]
			if want := name != "time_paths"; sp.Approx != want || pp.Approx {
				t.Errorf("%s %s: approx %v and %v", what, name, sp.Approx, pp.Approx)
			}
			if !strings.Contains(sp.SQL, "_local_athena_hourly_") {
				t.Errorf("%s %s: not read from hourly summaries", what, name)
			}
		}
		sameResult(t, what+" paths", s.Panels["paths"].Result, p.Panels["paths"].Result, map[string]float64{"p95_s": 0.08}, 200)
		sameResult(t, what+" targets", s.Panels["targets"].Result, p.Panels["targets"].Result, map[string]float64{"p95_s": 0.08}, 200)
		sameResult(t, what+" time_paths", s.Panels["time_paths"].Result, p.Panels["time_paths"].Result, map[string]float64{
			"seconds": 1e-3, "share %": 1e-3, "avg_ms": 0.02, "lb_request_ms": 0.02, "target_ms": 0.02, "lb_response_ms": 0.02}, 0)
		// The slowest paths are ordered by an approximate p95, so close
		// ones may swap: the same paths, mostly, with close percentiles.
		sameSlowPaths(t, what, s.Panels["slow_paths"].Result, p.Panels["slow_paths"].Result)
		if t.Failed() {
			t.Logf("%s:\n%s", what, s.Panels["totals"].SQL)
			return
		}
	}

	// Side by side reads the summaries too, and matches the table.
	for _, req := range []DashboardRequest{
		{From: "2026-12-11T00:00:00Z", To: "2026-12-12T00:00:00Z", Compare: "day", Side: "compare"},
		{From: "2026-12-10T05:00:00Z", To: "2026-12-10T09:30:00Z", Compare: "2026-12-09T04:59:30Z", Side: "compare"},
		{Last: 30 * 3600, Side: "group:" + group},
	} {
		s, err := summed.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := plain.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		what := fmt.Sprintf("%+v", req)
		// Moved by a part of a minute, the summaries' minutes would
		// straddle buckets: the table answers.
		if summaries, want := strings.Contains(s.Panels["side_series"].SQL, rollupTable("alb_logs")), !strings.HasSuffix(req.Compare, ":30Z"); summaries != want {
			t.Errorf("%s: side by side from the summaries %v, want %v", what, summaries, want)
		}
		if n := colSum(t, p.Panels["side_series"].Result, "requests"); n == 0 {
			t.Errorf("%s: no requests beside", what)
		}
		sameResult(t, what+" side by side", s.Panels["side_series"].Result, p.Panels["side_series"].Result, map[string]float64{
			"p50": 0.12, "p95": 0.12, "p99": math.Inf(1), "ph0": 1e-9, "ph1": 1e-9, "ph2": 1e-9}, 100)
	}

	// Short ranges and filters the summaries don't keep read the table.
	for _, req := range []DashboardRequest{
		{Last: 3600},
		{Last: -1, Filter: DashboardFilter{Status: "5xx"}},
	} {
		s, err := summed.Dashboard(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if s.Approx {
			t.Errorf("%+v: read the summaries", req)
		}
		// The normal range reads them at any range, but not filtered.
		if want := req.Filter.Status == "" && s.Panels["baseline"] != nil; s.ApproxBand != want {
			t.Errorf("%+v: approx band %v", req, s.ApproxBand)
		}
	}
}

// sameSlowPaths checks the slowest paths from hourly summaries against
// the table's: mostly the same, with the same counts and close times.
func sameSlowPaths(t *testing.T, what string, got, want *Result) {
	t.Helper()
	if fmt.Sprint(got.Columns) != fmt.Sprint(want.Columns) {
		t.Fatalf("%s slow paths: columns %v, want %v", what, got.Columns, want.Columns)
	}
	rows := map[string][]any{}
	for _, r := range want.Rows {
		rows[r[0].(string)] = r
	}
	same := 0
	for _, r := range got.Rows {
		w, ok := rows[r[0].(string)]
		if !ok {
			continue
		}
		same++
		if fmt.Sprint(r[1]) != fmt.Sprint(w[1]) {
			t.Errorf("%s slow path %v: %v requests, want %v", what, r[0], r[1], w[1])
		}
		if n, _ := num(w[1]); n < 200 {
			continue
		}
		for j := 2; j < len(r); j++ {
			g, _ := num(r[j])
			x, _ := num(w[j])
			if math.Abs(g-x) > 0.12*math.Max(x, 0.002) {
				t.Errorf("%s slow path %v %s = %v, want %v", what, r[0], got.Columns[j], r[j], w[j])
			}
		}
	}
	if len(got.Rows) != len(want.Rows) || same < len(want.Rows)-2 {
		t.Errorf("%s slow paths: %d rows, %d of them the table's %d", what, len(got.Rows), same, len(want.Rows))
	}
}

// Hourly summaries of paths so many that they are about as big as the
// table are dropped; the per-minute ones stay, and the lists read the
// table.
func TestHourlyTooBig(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 600; i++ {
		lines = append(lines, albLine(start.Add(time.Duration(i)*time.Minute), 200, "10.0.0.1:80", "/page-"+strconv.FormatInt(int64(i)*7919+1000, 36)+"x", 0.1))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: 1})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !e.hasRollup("alb_logs") || e.hasHourly("alb_logs") || e.tableExists(context.Background(), e.db, hourlyTable("alb_logs")) {
		t.Fatalf("rollup %v, hourly %v", e.hasRollup("alb_logs"), e.hasHourly("alb_logs"))
	}
	d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Approx || d.Panels["paths"].Approx || strings.Contains(d.Panels["paths"].SQL, "_local_athena_hourly_") {
		t.Errorf("approx %v; paths approx %v", d.Approx, d.Panels["paths"].Approx)
	}
	if got := col(t, d.Panels["paths"].Result, 0, "requests"); got != "1" {
		t.Errorf("paths: %v", d.Panels["paths"].Result.Rows[0])
	}
}

func TestRollupUpkeep(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 3, Rows: 6000}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "c.duckdb")
	bigHourly(t)
	e := open(t, Options{Source: dir, DBPath: db, RollupRows: 1})
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(st.RollupsBuilt) != "[alb_logs]" {
		t.Fatalf("built %v", st.RollupsBuilt)
	}
	// They add up to the table, minute by minute.
	check := func(when string) {
		t.Helper()
		row := one(t, e, `SELECT
  (SELECT count(*) FROM (
     SELECT minute, l.n, r.n FROM (SELECT minute, sum(requests) AS n FROM _local_athena_rollup_alb_logs GROUP BY 1) l
     FULL JOIN (SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, count(*) AS n FROM alb_logs GROUP BY 1) r USING (minute)
     WHERE l.n IS DISTINCT FROM r.n)),
  (SELECT count(*) FROM (
     SELECT minute, l.n, r.n FROM (SELECT minute, sum(n) AS n FROM _local_athena_rollhist_alb_logs GROUP BY 1) l
     FULL JOIN (SELECT time_bucket(INTERVAL 1 MINUTE, time) AS minute, count(*) AS n FROM alb_logs
                WHERE target_processing_time >= 0 GROUP BY 1) r USING (minute)
     WHERE l.n IS DISTINCT FROM r.n))`)
		if row[0].(int64) != 0 || row[1].(int64) != 0 {
			t.Errorf("%s: %v minutes' counts and %v minutes' histograms differ from the table's", when, row[0], row[1])
		}
		// And hour by hour, path by path and target by target.
		for _, d := range hourlyDims {
			key := e.hourlyFields(e.tables[0].format.Dash).Replace(d[1])
			row := one(t, e, fmt.Sprintf(`SELECT
  (SELECT count(*) FROM (
     SELECT hour, key, l.n, r.n FROM (SELECT hour, key, sum(requests) AS n FROM _local_athena_hourly_alb_logs WHERE dim = '%[1]s' GROUP BY 1, 2) l
     FULL JOIN (SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, %[2]s AS key, count(*) AS n FROM alb_logs GROUP BY 1, 2) r USING (hour, key)
     WHERE l.n IS DISTINCT FROM r.n)),
  (SELECT count(*) FROM (
     SELECT hour, key, l.n, r.n FROM (SELECT hour, key, sum(n) AS n FROM _local_athena_hourhist_alb_logs WHERE dim = '%[1]s' GROUP BY 1, 2) l
     FULL JOIN (SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, %[2]s AS key, count(*) AS n FROM alb_logs
                WHERE target_processing_time >= 0 GROUP BY 1, 2) r USING (hour, key)
     WHERE l.n IS DISTINCT FROM r.n))`, d[0], key))
			if row[0].(int64) != 0 || row[1].(int64) != 0 {
				t.Errorf("%s: %v hours' %s counts and %v histograms differ from the table's", when, row[0], d[0], row[1])
			}
		}
		if !e.hasRollup("alb_logs") || !e.hasHourly("alb_logs") {
			t.Errorf("%s: summaries not ready", when)
		}
	}
	check("built")

	// A new file, with rows among the old ones' times: those minutes are
	// summed again, nothing is built from scratch.
	day := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, albLine(day.Add(time.Duration(i*97)*time.Second), 503, "10.9.9.9:80", "/late", 0.2))
	}
	extra := filepath.Join(dir, "AWSLogs/123456789012/elasticloadbalancing/us-east-1/2026/12/14/extra.log.gz")
	writeGz(t, extra, lines...)
	if st, err = e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if len(st.RollupsBuilt) != 0 || st.FilesLoadedNow != 1 {
		t.Errorf("after a new file: built %v, loaded %d", st.RollupsBuilt, st.FilesLoadedNow)
	}
	check("a file added")
	if n := one(t, e, `SELECT sum(s5xx) FROM _local_athena_rollup_alb_logs WHERE grp = 'app/lb-a/1'`)[0]; fmt.Sprint(n) != "50" {
		t.Errorf("the new file's 503s: %v", n)
	}

	// The file goes again.
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if st, err = e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if len(st.RollupsBuilt) != 0 || st.FilesRemoved != 1 {
		t.Errorf("after removing it: built %v, removed %d", st.RollupsBuilt, st.FilesRemoved)
	}
	check("a file removed")
	if n := one(t, e, `SELECT count(*) FROM _local_athena_rollup_alb_logs WHERE grp = 'app/lb-a/1'`)[0]; fmt.Sprint(n) != "0" {
		t.Errorf("the removed file's minutes are still summed: %v", n)
	}
	if n := one(t, e, `SELECT count(*) FROM _local_athena_hourly_alb_logs WHERE key = '/late' OR key = '10.9.9.9:80'`)[0]; fmt.Sprint(n) != "0" {
		t.Errorf("the removed file's hours are still summed: %v", n)
	}
	// Hourly summaries that don't add up are built again too.
	if err := e.exec(ctx, "DELETE FROM _local_athena_hourly_alb_logs WHERE hour IN (SELECT max(hour) FROM _local_athena_hourly_alb_logs)"); err != nil {
		t.Fatal(err)
	}
	if st, err = e.Load(ctx); err != nil || fmt.Sprint(st.RollupsBuilt) != "[alb_logs]" {
		t.Errorf("missing hours: built %v, %v", st.RollupsBuilt, err)
	}
	check("rebuilt hourly")

	// Summaries that don't add up, or of another version, are built again.
	if err := e.exec(ctx, "DELETE FROM _local_athena_rollup_alb_logs WHERE minute IN (SELECT min(minute) FROM _local_athena_rollup_alb_logs)"); err != nil {
		t.Fatal(err)
	}
	if st, err = e.Load(ctx); err != nil || fmt.Sprint(st.RollupsBuilt) != "[alb_logs]" {
		t.Errorf("missing minutes: built %v, %v", st.RollupsBuilt, err)
	}
	check("rebuilt")
	if err := e.exec(ctx, "UPDATE _local_athena_meta SET value = 'old' WHERE key = 'rollup:alb_logs'"); err != nil {
		t.Fatal(err)
	}
	if st, err = e.Load(ctx); err != nil || fmt.Sprint(st.RollupsBuilt) != "[alb_logs]" {
		t.Errorf("another version: built %v, %v", st.RollupsBuilt, err)
	}
	e.Close()

	// Too few rows for them: dropped.
	e = open(t, Options{Source: dir, DBPath: db, RollupRows: 1_000_000})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if e.hasRollup("alb_logs") || e.tableExists(ctx, e.db, "_local_athena_rollup_alb_logs") {
		t.Error("summaries kept below the threshold")
	}
}
