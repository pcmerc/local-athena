package engine

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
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

// rollupPair loads the same logs twice: with summaries for every table,
// and with none.
func rollupPair(t *testing.T, dir string) (summed, plain *Engine) {
	t.Helper()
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
		if t.Failed() {
			t.Logf("%s:\n%s", what, s.Panels["totals"].SQL)
			return
		}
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

func TestRollupUpkeep(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 3, Rows: 6000}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := filepath.Join(t.TempDir(), "c.duckdb")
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
		if !e.hasRollup("alb_logs") {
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
