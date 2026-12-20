package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// albLine builds a log line; target "" means the load balancer answered
// itself (no target, no target status, processing time -1).
func albLine(at time.Time, status int, target, path string, latency float64) string {
	tgt, tstatus, lat := "-", "-", "-1"
	if target != "" {
		tgt, tstatus, lat = target, fmt.Sprint(status), fmt.Sprintf("%.3f", latency)
	}
	return fmt.Sprintf(`https %s app/lb-a/1 10.1.1.%d:1000 %s 0.001 %s 0.000 %d %s 10 100 "GET https://ex.com:443%s HTTP/1.1" "agent/%d" - - arn:tg`,
		at.Format("2006-01-02T15:04:05.000000Z"), at.Minute()%3, tgt, lat, status, tstatus, path, status/100)
}

func col(t *testing.T, r *Result, row int, name string) string {
	t.Helper()
	for i, c := range r.Columns {
		if c == name {
			return fmt.Sprint(r.Rows[row][i])
		}
	}
	t.Fatalf("no column %q in %v", name, r.Columns)
	return ""
}

func dashboardFixture(t *testing.T, lazy bool) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var cur, prev []string
	for i := 0; i < 60; i++ { // 10:00-10:59, one OK request a minute
		cur = append(cur, albLine(base.Add(time.Duration(i)*time.Minute), 200, "10.0.0.1:80", fmt.Sprintf("/orders/%d", 1000+i), 0.010))
	}
	for i := 0; i < 5; i++ { // 10:30: the load balancer itself returns 502
		cur = append(cur, albLine(base.Add(30*time.Minute+time.Duration(i)*time.Second), 502, "", "/checkout", 0))
	}
	for i := 0; i < 3; i++ { // 10:31: a target fails slowly
		cur = append(cur, albLine(base.Add(31*time.Minute+time.Duration(i)*time.Second), 500, "10.0.0.2:80", "/checkout", 0.5))
	}
	for i := 0; i < 30; i++ { // 09:00-09:29: the hour before
		prev = append(prev, albLine(base.Add(-time.Hour+time.Duration(i)*time.Minute), 200, "10.0.0.1:80", "/", 0.010))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/cur.log.gz"), cur...)
	writeGz(t, filepath.Join(dir, "2026/12/10/prev.log.gz"), prev...)
	o := Options{Source: dir, Table: "alb_logs", Lazy: lazy}
	if !lazy {
		o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDashboard(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	hour := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}

	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if d.BucketSeconds != 60 || len(d.Panels["series"].Result.Rows) != 60 {
		t.Fatalf("bucket %d, %d points", d.BucketSeconds, len(d.Panels["series"].Result.Rows))
	}
	tot := d.Panels["totals"].Result
	for name, want := range map[string]string{
		"requests": "68", "s5xx": "8", "own_5xx": "5", "s4xx": "0", "prev_requests": "30", "prev_s5xx": "0",
	} {
		if got := col(t, tot, 0, name); got != want {
			t.Errorf("totals.%s = %s, want %s", name, got, want)
		}
	}
	// Minute 10:30 holds one OK request and the five 502s.
	s := d.Panels["series"].Result
	if col(t, s, 30, "bucket") != "2026-12-10 10:30:00" || col(t, s, 30, "s5xx") != "5" || col(t, s, 30, "requests") != "6" {
		t.Errorf("10:30 bucket: %v", s.Rows[30])
	}
	if p := d.Panels["paths"].Result; col(t, p, 0, "path") != "/checkout" || col(t, p, 0, "5xx") != "8" ||
		col(t, p, 1, "path") != "/orders/{n}" || col(t, p, 1, "requests") != "60" {
		t.Errorf("paths: %v", p.Rows)
	}
	if tg := d.Panels["targets"].Result; col(t, tg, 0, "target") != "(no target)" || col(t, tg, 0, "lb_5xx") != "5" ||
		col(t, tg, 1, "target") != "10.0.0.2:80" || col(t, tg, 1, "target_5xx") != "3" {
		t.Errorf("targets: %v", tg.Rows)
	}
	if er := d.Panels["errors"].Result; col(t, er, 0, "status") != "502" || col(t, er, 0, "requests") != "5" {
		t.Errorf("errors: %v", er.Rows)
	}
	if len(d.Groups) != 1 || d.Groups[0] != "app/lb-a/1" {
		t.Errorf("groups: %v", d.Groups)
	}
	if d.Panels["slow_paths"].SQL == "" || d.Panels["groups"] != nil {
		t.Error("panel SQL missing, or the groups helper query leaked into the panels")
	}

	// Filters narrow every panel.
	for f, want := range map[DashboardFilter]string{
		{Path: "/orders/{n}"}:   "60",
		{Status: "5xx"}:         "8",
		{Status: "502"}:         "5",
		{Target: "(no target)"}: "5",
		{Target: "10.0.0.2:80"}: "3",
		{Group: "app/lb-b/2"}:   "0",
		{UserAgent: "agent/5"}:  "8",
		{ClientIP: "10.1.1.0"}:  "25", // minutes 0, 3, ..., 57 and the five 502s at 10:30
	} {
		r := hour
		r.Filter = f
		d, err := e.Dashboard(ctx, r)
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != want {
			t.Errorf("filter %+v: %s requests, want %s", f, got, want)
		}
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{Filter: DashboardFilter{Status: "abc"}}); err == nil {
		t.Error("bad status filter accepted")
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{From: "2026-12-10T11:00:00Z", To: "2026-12-10T10:00:00Z"}); err == nil {
		t.Error("backwards range accepted")
	}

	// No range: all of it, since the logs span less than a day.
	d, err = e.Dashboard(ctx, DashboardRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if d.From != "2026-12-10T09:00:00Z" || d.To != "2026-12-10T10:59:01Z" || d.From != d.DataFrom || d.To != d.DataTo {
		t.Errorf("default range %s - %s (data %s - %s)", d.From, d.To, d.DataFrom, d.DataTo)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "98" {
		t.Errorf("all requests: %s", got)
	}
}

func TestDashboardLast(t *testing.T) {
	e := dashboardFixture(t, false)
	for last, want := range map[int][2]string{
		900: {"2026-12-10T10:44:01Z", "15"}, // newest 15 minutes
		-1:  {"2026-12-10T09:00:00Z", "98"}, // everything
	} {
		d, err := e.Dashboard(context.Background(), DashboardRequest{Last: last, From: "ignored"})
		if err != nil {
			t.Fatal(err)
		}
		if d.From != want[0] || d.To != d.DataTo || col(t, d.Panels["totals"].Result, 0, "requests") != want[1] {
			t.Errorf("last=%d: %s - %s, %s requests", last, d.From, d.To, col(t, d.Panels["totals"].Result, 0, "requests"))
		}
	}
}

func TestDashboardLazy(t *testing.T) {
	e := dashboardFixture(t, true)
	d, err := e.Dashboard(context.Background(), DashboardRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "98" {
		t.Errorf("lazy requests: %s", got)
	}
}

func TestBucketFor(t *testing.T) {
	for span, want := range map[time.Duration]int{
		15 * time.Minute:         60,
		3 * time.Hour:            60,
		6 * time.Hour:            300,
		24 * time.Hour:           600,
		7 * 24 * time.Hour:       3600,
		90 * 24 * time.Hour:      43200,
		3 * 365 * 24 * time.Hour: 86400,
	} {
		if got := bucketFor(span); got != want {
			t.Errorf("bucketFor(%v) = %d, want %d", span, got, want)
		}
	}
}

func TestDashboardRequestLimits(t *testing.T) {
	e := dashboardFixture(t, true)
	ctx := context.Background()
	for _, req := range []DashboardRequest{
		{From: "0001-01-01", To: "9999-12-31"},
		{From: "1969-12-31", To: "2026-12-11"},
		{From: "2026-12-10", To: "2200-01-01"},
		{Filter: DashboardFilter{Path: "/a\x00b"}},
		{Filter: DashboardFilter{UserAgent: "x\x1b[31m"}},
		{Filter: DashboardFilter{ClientIP: "1.2.3.4\u0085"}},
		{Filter: DashboardFilter{Target: "\xff"}},
		{Filter: DashboardFilter{Group: strings.Repeat("a", 5000)}},
	} {
		if _, err := e.Dashboard(ctx, req); err == nil {
			t.Errorf("%+v: no error", req)
		}
	}
	// A huge "last" is all of the data, not an overflow.
	d, err := e.Dashboard(ctx, DashboardRequest{Last: 1 << 62})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fmt.Sprint(d.From), "2026-12-10") {
		t.Errorf("last=1<<62: from %v", d.From)
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{From: "1970-01-01", To: "2199-12-31"}); err != nil {
		t.Errorf("1970-2199: %v", err)
	}
	for _, req := range []TraceRequest{{ID: "Root=1-a\x00"}, {Client: "1.2.3.4\n"}, {ID: "x", Time: "0001-01-01"}} {
		if _, err := e.Trace(ctx, req); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// A stream sends the figures and charts first, then every list, and ends
// up with the panels Dashboard gives.
func TestDashboardStream(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	req := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	whole, err := e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if whole.Pending != nil {
		t.Errorf("Dashboard left panels pending: %v", whole.Pending)
	}
	var first *Dashboard
	var late []string
	err = e.DashboardStream(ctx, req, func(d *Dashboard) error {
		first = d
		return nil
	}, func(p PanelUpdate) error {
		if first == nil {
			t.Error("a list came before the dashboard")
		}
		if p.Error != "" || p.Result == nil || p.SQL == "" {
			t.Errorf("%s: %+v", p.Name, p)
		}
		late = append(late, p.Name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"totals", "series", "latency_heat", "target_heat"} {
		if first.Panels[name] == nil {
			t.Errorf("%s did not come first", name)
		}
	}
	for _, name := range first.Pending {
		if first.Panels[name] != nil {
			t.Errorf("%s is pending and there", name)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(late)), slices.Sorted(slices.Values(first.Pending))) {
		t.Errorf("sent %v, pending %v", late, first.Pending)
	}
	all := slices.Collect(maps.Keys(first.Panels))
	all = append(all, late...)
	if !slices.Equal(slices.Sorted(slices.Values(all)), slices.Sorted(maps.Keys(whole.Panels))) {
		t.Errorf("stream had %v, Dashboard %v", slices.Sorted(slices.Values(all)), slices.Sorted(maps.Keys(whole.Panels)))
	}
	if !slices.Contains(first.Pending, "paths") || first.Pending[0] != "changes" || len(first.Groups) != 1 {
		t.Errorf("pending %v, groups %v", first.Pending, first.Groups)
	}

	// What first or late returns stops the stream.
	stop := errors.New("page gone")
	if err := e.DashboardStream(ctx, req, func(*Dashboard) error { return stop }, func(PanelUpdate) error {
		t.Error("a list after first failed")
		return nil
	}); err != stop {
		t.Errorf("first's error: %v", err)
	}
	n := 0
	if err := e.DashboardStream(ctx, req, func(*Dashboard) error { return nil }, func(PanelUpdate) error {
		n++
		return stop
	}); err != stop || n != 1 {
		t.Errorf("late's error: %v after %d", err, n)
	}
	// The dashboard's own errors come before anything is sent.
	if err := e.DashboardStream(ctx, DashboardRequest{Filter: DashboardFilter{Status: "abc"}}, func(*Dashboard) error {
		t.Error("sent a dashboard for a bad filter")
		return nil
	}, nil); err == nil {
		t.Error("bad status filter accepted")
	}
	// Cancelled while the lists run.
	cctx, cancel := context.WithCancel(ctx)
	if err := e.DashboardStream(cctx, req, func(*Dashboard) error { cancel(); return nil }, func(PanelUpdate) error {
		return nil
	}); !errors.Is(err, ErrCancelled) {
		t.Errorf("cancelled: %v", err)
	}
}
