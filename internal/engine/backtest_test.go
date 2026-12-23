package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// backtestFixture: 10:00-12:59 on 10 December, 30 requests a minute: 20 to
// / (10 ms) and 10 to /checkout (20 ms). For 11:30-11:39 the / requests take
// 900 ms and every /checkout request gets a 502 from the load balancer.
func backtestFixture(t *testing.T, quiet time.Duration) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	burst := func(m int) bool { return m >= 90 && m < 100 }
	var lines []string
	for m := 0; m < 180; m++ {
		at := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 20; i++ {
			lat := 0.010
			if burst(m) {
				lat = 0.900
			}
			lines = append(lines, albLine(at.Add(time.Duration(i)*2*time.Second), 200, "10.0.0.1:80", "/", lat))
		}
		for i := 0; i < 10; i++ {
			when := at.Add(time.Duration(i)*5*time.Second + time.Second)
			if burst(m) {
				lines = append(lines, albLine(when, 502, "", "/checkout", 0))
			} else {
				lines = append(lines, albLine(when, 200, "10.0.0.1:80", "/checkout", 0.020))
			}
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, AlertQuiet: quiet})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func at(hm string) string { return "2026-12-10T" + hm + ":00Z" }

func backtest(t *testing.T, e *Engine, o BacktestOptions, rules ...string) map[string]Backtest {
	t.Helper()
	var rs []AlertRule
	for _, s := range rules {
		r, err := e.ParseBacktestRule(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		rs = append(rs, r...)
	}
	res, err := e.Backtest(context.Background(), rs, o)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Backtest{}
	for _, b := range res {
		out[b.Rule] = b
	}
	return out
}

// episodes writes a result's episodes as start-end lasted value/peak.
func episodes(b Backtest) string {
	var parts []string
	for _, ep := range b.Episodes {
		end := "…"
		if ep.End != "" {
			end = ep.End[11:16]
		}
		s := fmt.Sprintf("%s-%s %.0fm %s", ep.Start[11:16], end, ep.Seconds/60, ep.Value)
		if ep.Peak != ep.Value {
			s += " / " + ep.Peak
		}
		if ep.Flaps > 0 {
			s += fmt.Sprintf(" (%d flaps)", ep.Flaps)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

func TestBacktestCounts(t *testing.T) {
	e := backtestFixture(t, 0)
	got := backtest(t, e, BacktestOptions{}, "5xx>10%", "/checkout 5xx>10%", "requests<100/10m", "4xx>1%", "requests<301/10m")

	// 5xx: 10 of the 150 requests in each burst minute's 5. Two burst
	// minutes in the window are 13.3%: from the check at 11:32 (11:27-11:31)
	// to the one at 11:43 (11:38-11:42); clear at 11:44.
	b := got["5xx>10%"]
	if b.Fired != 1 || b.Checks != 176 || b.Unknown != 0 || b.EverySeconds != 60 || b.Error != "" ||
		episodes(b) != "11:32-11:44 12m 5xx 13.3% / 5xx 33.3%" || b.FiringSeconds != 720 ||
		b.Worst != "5xx 33.3%" || b.WorstAt != at("11:35") || b.From != "2026-12-10T10:00:00Z" || b.To != "2026-12-10T12:59:46Z" {
		t.Errorf("5xx>10%%: %+v\n%s", b, episodes(b))
	}
	// /checkout alone: one burst minute in the window is 10 of 50.
	if b := got["/checkout 5xx>10%"]; b.Fired != 1 || episodes(b) != "11:31-11:45 14m 5xx 20.0% / 5xx 100.0%" {
		t.Errorf("/checkout: %+v\n%s", b, episodes(b))
	}
	// 300 requests in every 10 minutes: never under 100, nor 4xx.
	if b := got["requests<100/10m"]; b.Fired != 0 || len(b.Episodes) != 0 || b.Worst != "300 requests" || b.Checks != 171 {
		t.Errorf("requests: %+v", b)
	}
	if b := got["4xx>1%"]; b.Fired != 0 || b.Worst != "4xx 0.0%" {
		t.Errorf("4xx: %+v", b)
	}
	// Firing from the first check to the last: still firing at the end.
	if b := got["requests<301/10m"]; b.Fired != 1 || episodes(b) != "10:10-… 170m 300 requests" || b.FiringSeconds != 170*60 {
		t.Errorf("requests<301: %+v\n%s", b, episodes(b))
	}

	// A route from a request is a value, bound: quotes in it match a path
	// with quotes, and nothing here.
	const odd = "/it's'or'1'='1"
	got = backtest(t, e, BacktestOptions{}, odd+" 5xx>10%", odd+" p95>1s", odd+" availability=99%")
	for rule, b := range got {
		if strings.HasSuffix(rule, "slow burn") && strings.Contains(b.Error, "shorter than its 6 h window") {
			continue // 3 h of logs
		}
		if b.Error != "" || b.Fired != 0 || b.Checks == 0 || b.Unknown != b.Checks {
			t.Errorf("%s: %+v", rule, b)
		}
	}
	if len(got) != 4 {
		t.Errorf("odd route: %d results", len(got))
	}
}

func TestBacktestQuiet(t *testing.T) {
	e := backtestFixture(t, 5*time.Minute)
	got := backtest(t, e, BacktestOptions{}, "5xx>10%")
	// Clear from 11:44, resolved once clear for 5 minutes.
	if b := got["5xx>10%"]; b.Fired != 1 || episodes(b) != "11:32-11:49 17m 5xx 13.3% / 5xx 33.3%" {
		t.Errorf("%+v\n%s", b, episodes(b))
	}
}

func TestBacktestRange(t *testing.T) {
	e := backtestFixture(t, 0)
	from := time.Date(2026, 12, 10, 11, 35, 0, 0, time.UTC)
	got := backtest(t, e, BacktestOptions{From: from, To: from.Add(20 * time.Minute)}, "5xx>10%", "p95>800ms/10m")
	// Checked from 11:36 (its window reaching back before the range) to
	// 11:55: already firing at the first check.
	if b := got["5xx>10%"]; b.Checks != 20 || episodes(b) != "11:36-11:44 8m 5xx 33.3%" || b.From != "2026-12-10T11:35:00Z" || b.To != "2026-12-10T11:54:59Z" {
		t.Errorf("%+v\n%s", b, episodes(b))
	}
	if b := got["p95>800ms/10m"]; b.Checks != 20 || b.Fired != 1 || b.Episodes[0].End != at("11:50") {
		t.Errorf("p95: %+v\n%s", b, episodes(b))
	}
	// A stretch with no logs.
	got = backtest(t, e, BacktestOptions{From: from.Add(24 * time.Hour)}, "5xx>10%")
	if b := got["5xx>10%"]; b.Error != "no logs in that stretch" || b.Checks != 0 {
		t.Errorf("no logs: %+v", b)
	}
	// Shorter than the window.
	got = backtest(t, e, BacktestOptions{To: time.Date(2026, 12, 10, 10, 3, 0, 0, time.UTC)}, "5xx>10%")
	if b := got["5xx>10%"]; b.Error != "the logs replayed are shorter than its 5 min window" {
		t.Errorf("too short: %+v", b)
	}
	if _, err := e.Backtest(context.Background(), []AlertRule{got["5xx>10%"].rule(t, e)}, BacktestOptions{Table: "waf_logs"}); !errors.Is(err, ErrBacktestTable) {
		t.Errorf("other table: %v", err)
	}
	if _, err := e.Backtest(context.Background(), []AlertRule{got["5xx>10%"].rule(t, e)}, BacktestOptions{From: from, To: from}); err == nil {
		t.Error("empty range: no error")
	}
}

func (b Backtest) rule(t *testing.T, e *Engine) AlertRule {
	t.Helper()
	r, err := e.ParseBacktestRule(b.Rule)
	if err != nil {
		t.Fatal(err)
	}
	return r[0]
}

func TestBacktestPercentiles(t *testing.T) {
	e := backtestFixture(t, 0)
	got := backtest(t, e, BacktestOptions{}, "p95>800ms", "p50>800ms/10m", "/checkout p99>15ms", "p99>2s")
	// p95: a burst minute's 20 slow requests in the window are over 5% of
	// its timed ones: from 11:31 to 11:44, clear at 11:45.
	b := got["p95>800ms"]
	if b.Fired != 1 || len(b.Episodes) != 1 || b.Episodes[0].Start != at("11:31") || b.Episodes[0].End != at("11:45") || b.Note != "percentiles within 1%" {
		t.Fatalf("p95: %+v\n%s", b, episodes(b))
	}
	// 900 ms, within 1%.
	ms, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(b.Episodes[0].Value, "p95 "), " ms"), 64)
	if err != nil || math.Abs(ms-900) > 9 {
		t.Errorf("p95 value %q", b.Episodes[0].Value)
	}
	// p50 over 10 minutes: slow ones are the most of the timed requests
	// once 7 of its minutes are the burst's (140 of 230): 11:37 to 11:43.
	if b := got["p50>800ms/10m"]; b.Fired != 1 || b.Episodes[0].Start != at("11:37") || b.Episodes[0].End != at("11:44") {
		t.Errorf("p50: %+v\n%s", b, episodes(b))
	}
	// /checkout's timed requests are all 20 ms, until the 502s, which aren't
	// timed: too few to judge for most of the burst, the rule staying as it was.
	if b := got["/checkout p99>15ms"]; b.Fired != 1 || b.Episodes[0].Start != at("10:05") || b.Episodes[0].End != "" || b.Unknown == 0 {
		t.Errorf("/checkout: %+v\n%s", b, episodes(b))
	}
	if b := got["p99>2s"]; b.Fired != 0 || !strings.HasPrefix(b.Worst, "p99 ") {
		t.Errorf("p99: %+v", b)
	}
}

// The histogram's percentiles are within 1% of quantile_cont's, and the
// SQL puts a latency in the same bin as Go does.
func TestHistQuantile(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for trial := 0; trial < 200; trial++ {
		n := 20 + rng.IntN(2000)
		vals := make([]float64, n)
		h := make([]int64, histBins)
		for i := range vals {
			vals[i] = math.Exp(rng.NormFloat64()*1.5 - 3) // log-normal, around 50 ms
			if rng.IntN(20) == 0 {
				vals[i] = 0
			}
			h[histBin(vals[i])]++
		}
		slices.Sort(vals)
		for _, q := range []float64{0.5, 0.95, 0.99} {
			pos := q * float64(n-1)
			k := int(pos)
			want := vals[k]
			if k+1 < n {
				want += (pos - float64(k)) * (vals[k+1] - vals[k])
			}
			got := histQuantile(h, int64(n), q)
			if want < histBase {
				if got > histBase {
					t.Fatalf("q%.2f of %d: %g, want %g", q, n, got, want)
				}
				continue
			}
			if math.Abs(got-want)/want > 0.01 {
				t.Fatalf("q%.2f of %d: %g, want %g (%.2f%% off)", q, n, got, want, 100*math.Abs(got-want)/want)
			}
		}
	}
	e := open(t, Options{Source: t.TempDir()})
	vals := []float64{0, 0.00005, 0.0001, 0.000102, 0.00015, 0.001, 0.0123, 0.5, 0.9, 1, 29.999, 3600, 1e7}
	var list []string
	for _, v := range vals {
		list = append(list, "("+strconv.FormatFloat(v, 'g', -1, 64)+"::DOUBLE)")
	}
	rows, err := e.db.Query("SELECT x, " + histBinSQL("x") + " FROM (VALUES " + strings.Join(list, ", ") + ") t(x)")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var x float64
		var b int
		if err := rows.Scan(&x, &b); err != nil {
			t.Fatal(err)
		}
		if b != histBin(x) {
			t.Errorf("bin of %g: SQL %d, Go %d", x, b, histBin(x))
		}
		if x >= histBase && x < 1e4 && math.Abs(histValue(b)-x)/x > 0.01 {
			t.Errorf("bin %d stands for %g, for %g", b, histValue(b), x)
		}
	}
}

func TestBacktestBurn(t *testing.T) {
	e := backtestFixture(t, 0)
	got := backtest(t, e, BacktestOptions{}, "availability=99.9%")
	// Fast: 14.4× a 0.1% budget is 26 bad in the hour's 1,800 requests
	// (three burst minutes, from 11:33) and 3 in the 5 minutes' 150, until
	// the check at 11:45 finds none.
	b := got["availability 99.9% fast burn"]
	if b.Fired != 1 || len(b.Episodes) != 1 || b.Episodes[0].Start != at("11:33") || b.Episodes[0].End != at("11:45") || b.Checks != 121 {
		t.Fatalf("fast: %+v\n%s", b, episodes(b))
	}
	if !strings.HasPrefix(b.Episodes[0].Value, "error budget burning 17x over 1 h, 200x over 5 min") {
		t.Errorf("fast value %q", b.Episodes[0].Value)
	}
	// Slow needs 6 hours of logs before its first check.
	if b := got["availability 99.9% slow burn"]; b.Error != "the logs replayed are shorter than its 6 h window" {
		t.Errorf("slow: %+v", b)
	}
	got = backtest(t, e, BacktestOptions{}, "/checkout latency=p99<15ms")
	if b := got["/checkout latency p99 < 15 ms fast burn"]; b.Fired != 1 || b.Episodes[0].Start != at("11:00") {
		t.Errorf("latency: %+v\n%s", b, episodes(b))
	}
}

func TestBacktestStale(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for _, span := range [][2]int{{0, 10}, {40, 50}, {72, 80}} { // gaps of 30 and 22 minutes
		for m := span[0]; m <= span[1]; m++ {
			lines = append(lines, albLine(base.Add(time.Duration(m)*time.Minute), 200, "10.0.0.1:80", "/", 0.01))
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	for _, c := range []struct {
		quiet time.Duration
		want  string
	}{
		{5 * time.Minute, "10:30-10:45 15m no new logs for 20 min / no new logs for 30 min; 11:10-11:17 7m no new logs for 20 min / no new logs for 22 min"},
		{45 * time.Minute, "10:30-11:57 87m no new logs for 20 min / no new logs for 30 min (1 flaps)"},
		{0, "10:30-10:40 10m no new logs for 20 min / no new logs for 30 min; 11:10-11:12 2m no new logs for 20 min / no new logs for 22 min"},
	} {
		e := open(t, Options{Source: dir, AlertQuiet: c.quiet})
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := backtest(t, e, BacktestOptions{}, "stale>20m", "stale>40m")
		if b := got["stale>20m"]; episodes(b) != c.want || b.Checks != 81 || b.Worst != "no new logs for 30 min" || b.WorstAt != at("10:10") {
			t.Errorf("quiet %s: %+v\n%s", c.quiet, b, episodes(b))
		}
		if b := got["stale>40m"]; b.Fired != 0 {
			t.Errorf("stale>40m: %+v", b)
		}
	}
}

// An alert that would have started in a maintenance window would not have
// been sent: the backtest says so.
func TestBacktestMaintenance(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC) // a Thursday
	var lines []string
	for _, span := range [][2]int{{0, 10}, {40, 50}, {72, 80}} {
		for m := span[0]; m <= span[1]; m++ {
			lines = append(lines, albLine(base.Add(time.Duration(m)*time.Minute), 200, "10.0.0.1:80", "/", 0.01))
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	w, err := ParseMaintenance("Thu 11:00-11:30")
	if err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, AlertQuiet: 5 * time.Minute, Maintenance: []Maintenance{w}})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	b := backtest(t, e, BacktestOptions{}, "stale>20m")["stale>20m"]
	if b.Fired != 2 || b.Silenced != 1 || b.Episodes[0].Silenced != "" || b.Episodes[1].Silenced != "maintenance window Thu 11:00-11:30" {
		t.Errorf("%+v", b)
	}
}

// anomalyFixture: 10:00-11:59 on four days, 20 requests a minute; on the
// fourth, half of them get a 502 from 11:00 to 11:19.
func anomalyFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	var lines []string
	for d := 0; d < 4; d++ {
		day := time.Date(2026, 12, 10+d, 10, 0, 0, 0, time.UTC)
		for m := 0; m < 120; m++ {
			for i := 0; i < 20; i++ {
				when := day.Add(time.Duration(m)*time.Minute + time.Duration(i)*3*time.Second)
				if d == 3 && m >= 60 && m < 80 && i%2 == 0 {
					lines = append(lines, albLine(when, 502, "", "/", 0))
				} else {
					lines = append(lines, albLine(when, 200, "10.0.0.1:80", "/", 0.01+float64(i)/1000))
				}
			}
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBacktestAnomaly(t *testing.T) {
	e := anomalyFixture(t)
	got := backtest(t, e, BacktestOptions{}, "anomaly:5xx", "anomaly")
	// Three 5-minute buckets out (11:00-11:14) by the check at 11:15; the
	// 11:20 bucket is back to normal, so the check at 11:25 clears it.
	b := got["anomaly:5xx"]
	if b.Fired != 1 || len(b.Episodes) != 1 || b.Episodes[0].Start != "2026-12-13T11:15:00Z" || b.Episodes[0].End != "2026-12-13T11:25:00Z" ||
		b.Episodes[0].Value != "5xx 50.0% (normal up to 0.0%)" || b.EverySeconds != 300 {
		t.Fatalf("anomaly:5xx: %+v\n%s", b, episodes(b))
	}
	// Until the fourth day, no normal range: too little to judge.
	if b.Unknown == 0 || b.Checks <= b.Unknown {
		t.Errorf("unknown %d of %d", b.Unknown, b.Checks)
	}
	if b := got["anomaly"]; b.Fired != 1 || b.Episodes[0].Start != "2026-12-13T11:15:00Z" {
		t.Errorf("anomaly: %+v\n%s", b, episodes(b))
	}
	// The buckets and normal ranges are the ones a live check reads.
	t1 := e.tablesNow()[0]
	live, err := e.anomalyStats(context.Background(), t1, 15*time.Minute, DashboardFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var lo, hi *time.Time
	if err := e.db.QueryRow("SELECT min(time), max(time) FROM "+t1.name).Scan(&lo, &hi); err != nil {
		t.Fatal(err)
	}
	run := &btRun{e: e, t: t1, first: lo.UTC(), from: lo.UTC(), to: hi.UTC().Add(time.Microsecond)}
	from := bucketOf(live.buckets[0].start)
	mine, _, err := run.anomalyBuckets(context.Background(), DashboardFilter{}, from, from+3)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mine, live.buckets) {
		t.Errorf("buckets:\n%+v\nlive:\n%+v", mine, live.buckets)
	}
}

func TestBacktestSuspects(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tgt := "10.0.0.1:80"
	var lines []string
	add := func(at time.Time, client, agent, path string, status int) {
		lines = append(lines, changeLine(at, client, agent, tgt, path, status, 0.02))
	}
	for i := 0; i < 120; i++ {
		add(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("198.51.100.%d", i%20+1), browser, "/api/items", 200)
	}
	scan := func(at time.Time, client string) {
		for i, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
			add(at.Add(time.Duration(i)*time.Second), client, "sqlmap/1.8", p, 404)
		}
	}
	scan(base.Add(10*time.Minute), "203.0.113.40")
	scan(base.Add(40*time.Minute), "203.0.113.40") // the same one: not new
	scan(base.Add(80*time.Minute), "203.0.113.50")
	scan(base.Add(84*time.Minute), "203.0.113.51") // more while firing
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := backtest(t, e, BacktestOptions{}, "suspects", "suspects/1h")
	b := got["suspects"]
	if b.Checks != 8 || b.EverySeconds != 900 || b.Fired != 2 || b.Again != 0 ||
		episodes(b) != "10:15-10:30 15m 1 new suspicious client: 203.0.113.40 (sqlmap user agent, 3 probes); 11:30-11:45 15m 2 new suspicious clients: 203.0.113.50 (sqlmap user agent, 3 probes), 203.0.113.51 (sqlmap user agent, 3 probes)" {
		t.Errorf("suspects: %+v\n%s", b, episodes(b))
	}
	if b := got["suspects/1h"]; b.Checks != 2 || b.Fired != 1 || b.Again != 1 || b.Episodes[0].End != "" {
		t.Errorf("suspects/1h: %+v\n%s", b, episodes(b))
	}
}

func TestParseBacktestRule(t *testing.T) {
	e := open(t, Options{Source: t.TempDir()})
	for in, want := range map[string][]string{
		"5xx>2%":                     {"5xx>2%"},
		" /checkout p95>500ms/10m ":  {"/checkout p95>500ms/10m"},
		"availability=99.9%":         {"availability 99.9% fast burn", "availability 99.9% slow burn"},
		"/api/{n} latency=p95<300ms": {"/api/{n} latency p95 < 300 ms fast burn", "/api/{n} latency p95 < 300 ms slow burn"},
		"anomaly:p95/30m":            {"anomaly:p95/30m"},
	} {
		rs, err := e.ParseBacktestRule(in)
		var got []string
		for _, r := range rs {
			got = append(got, r.Text)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "   ", "5xx", "availability=100%", "/a?b=1 5xx>1%", "/x/{id} 5xx>1%", strings.Repeat("/a", maxBacktestRule/2) + " 5xx>1%", "/a\x01 5xx>1%"} {
		if rs, err := e.ParseBacktestRule(in); err == nil {
			t.Errorf("%q: no error (%+v)", in, rs)
		}
	}
}
