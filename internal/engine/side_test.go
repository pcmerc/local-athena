package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sideFixture: lb-a from 09:00 to 10:59, one request a minute, and lb-b
// failing 10 times at 10:05.
func sideFixture(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	var a, b []string
	for i := range 120 {
		status := 200
		if i < 60 && i%10 == 0 { // the hour before: a 500 every ten minutes
			status = 500
		}
		a = append(a, albLine(base.Add(time.Duration(i)*time.Minute), status, "10.0.0.1:80", "/", 0.010))
	}
	for i := range 10 {
		line := albLine(base.Add(65*time.Minute+time.Duration(i)*time.Second), 503, "10.0.0.9:80", "/pay", 0.2)
		b = append(b, strings.Replace(line, "app/lb-a/1", "app/lb-b/2", 1))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), a...)
	writeGz(t, filepath.Join(dir, "2026/12/10/b.log.gz"), b...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

// colSum adds up a column of r.
func colSum(t *testing.T, r *Result, name string) int64 {
	t.Helper()
	var n int64
	for i := range r.Rows {
		var v int64
		fmt.Sscan(col(t, r, i, name), &v)
		n += v
	}
	return n
}

// sameBuckets checks the side's series has the range's buckets.
func sameBuckets(t *testing.T, what string, d *Dashboard) {
	t.Helper()
	s, side := d.Panels["series"].Result, d.Panels["side_series"].Result
	if len(s.Rows) != len(side.Rows) || len(s.Rows) == 0 {
		t.Fatalf("%s: %d buckets beside %d", what, len(side.Rows), len(s.Rows))
	}
	for i := range s.Rows {
		if a, b := col(t, s, i, "bucket"), col(t, side, i, "bucket"); a != b {
			t.Fatalf("%s: bucket %d is %s beside %s", what, i, b, a)
		}
	}
}

func TestSideBySide(t *testing.T) {
	e := sideFixture(t)
	ctx := context.Background()
	base := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}

	plain, err := e.Dashboard(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Side != nil || plain.Panels["side_series"] != nil {
		t.Fatalf("side by side off: %+v", plain.Side)
	}

	// The hour before, moved onto the range: its 500s at :00, :10… land on
	// the range's 10:00, 10:10….
	req := base
	req.Side = "compare"
	d, err := e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Side == nil || d.Side.Mode != "compare" || d.Side.From != "2026-12-10T09:00:00Z" || d.Side.To != "2026-12-10T10:00:00Z" {
		t.Fatalf("compare: %+v", d.Side)
	}
	sameBuckets(t, "compare", d)
	side := d.Panels["side_series"].Result
	if n := colSum(t, side, "requests"); n != 60 {
		t.Errorf("compare: %d requests beside, want 60", n)
	}
	if n := colSum(t, side, "s5xx"); n != 6 {
		t.Errorf("compare: %d 5xx beside, want 6", n)
	}
	for i := range side.Rows {
		at, err := time.Parse("2006-01-02 15:04:05", col(t, side, i, "bucket"))
		if err != nil {
			t.Fatal(err)
		}
		want := "0"
		if at.Minute()%10 == 0 && at.Second() == 0 {
			want = "1"
		}
		if got := col(t, side, i, "s5xx"); got != want {
			t.Errorf("compare: %s has %s 5xx beside, want %s", at, got, want)
		}
	}
	// The range's own figures don't change.
	if a, b := colSum(t, d.Panels["series"].Result, "requests"), colSum(t, plain.Panels["series"].Result, "requests"); a != b {
		t.Errorf("compare: the range's series has %d requests, %d without", a, b)
	}

	// A week earlier: no logs then, so a flat line.
	req.Compare = "week"
	d, err = e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Side.From != "2026-12-03T10:00:00Z" || colSum(t, d.Panels["side_series"].Result, "requests") != 0 {
		t.Errorf("a week earlier: %+v, %d requests", d.Side, colSum(t, d.Panels["side_series"].Result, "requests"))
	}

	// Another load balancer over the same range and filters.
	req = base
	req.Filter.Group = "app/lb-a/1"
	req.Side = "group:app/lb-b/2"
	d, err = e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Side == nil || d.Side.Mode != "group" || d.Side.Group != "app/lb-b/2" || d.Side.From != d.From {
		t.Fatalf("group: %+v", d.Side)
	}
	sameBuckets(t, "group", d)
	if n, n5 := colSum(t, d.Panels["side_series"].Result, "requests"), colSum(t, d.Panels["side_series"].Result, "s5xx"); n != 10 || n5 != 10 {
		t.Errorf("group: %d requests, %d 5xx beside, want 10 and 10", n, n5)
	}
	if n := colSum(t, d.Panels["series"].Result, "s5xx"); n != 0 {
		t.Errorf("group: lb-a has %d 5xx, want none", n)
	}
	// The filters apply to both.
	req.Filter.Path = "/"
	d, err = e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if n := colSum(t, d.Panels["side_series"].Result, "requests"); n != 0 {
		t.Errorf("group, path /: %d requests beside, want none", n)
	}

	// A stream sends the side with the charts.
	req = base
	req.Side = "compare"
	var first *Dashboard
	if err := e.DashboardStream(ctx, req, func(d *Dashboard) error { first = d; return nil }, func(PanelUpdate) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if first == nil || first.Panels["side_series"] == nil || first.Side == nil {
		t.Fatal("stream: no side by side in the first part")
	}

	for _, bad := range []struct{ group, side string }{
		{"", "previous"},
		{"", "group:"},
		{"", "group"},
		{"", "group:app/lb-b/2\x00"},
		{"", "group:" + strings.Repeat("x", 5000)},
		{"app/lb-a/1", "group:app/lb-a/1"},
	} {
		req := base
		req.Filter.Group = bad.group
		req.Side = bad.side
		if _, err := e.Dashboard(ctx, req); err == nil || !strings.Contains(err.Error(), "side by side") {
			t.Errorf("side %q: %v", bad.side, err)
		}
	}
}

func TestSideBySideBoard(t *testing.T) {
	e := netBoardsFixture(t)
	ctx := context.Background()
	// Resolver lookups: most at 10:00, the long names from 10:30. The half
	// hour from 10:30 beside the one before.
	req := DashboardRequest{Table: "resolver_query_logs", From: "2026-12-01T10:30:00Z", To: "2026-12-01T11:00:00Z", Side: "compare"}
	d, err := e.Dashboard(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != "resolver" || d.Side == nil || d.Side.From != "2026-12-01T10:00:00Z" {
		t.Fatalf("resolver: %s %+v", d.Kind, d.Side)
	}
	sameBuckets(t, "resolver", d)
	before, err := e.Dashboard(ctx, DashboardRequest{Table: "resolver_query_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T10:30:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"queries", "nxdomain", "servfail", "blocked"} {
		if a, b := colSum(t, d.Panels["side_series"].Result, c), colSum(t, before.Panels["series"].Result, c); a != b || (c == "queries" && a == 0) {
			t.Errorf("resolver %s: %d beside, %d in the half hour before", c, a, b)
		}
	}
	// The first bucket beside is the first bucket of the half hour before.
	if a, b := col(t, d.Panels["side_series"].Result, 0, "queries"), col(t, before.Panels["series"].Result, 0, "queries"); a != b {
		t.Errorf("resolver: first bucket %s beside, %s before", a, b)
	}

	// Network Firewall, by firewall.
	d, err = e.Dashboard(ctx, DashboardRequest{Table: "network_firewall_logs", Last: -1, Side: "group:edge-fw"})
	if err != nil {
		t.Fatal(err)
	}
	sameBuckets(t, "netfw", d)
	if a, b := colSum(t, d.Panels["side_series"].Result, "events"), colSum(t, d.Panels["series"].Result, "events"); a != b || a == 0 {
		t.Errorf("netfw edge-fw: %d events beside, %d in all", a, b)
	}
	if _, err := e.Dashboard(ctx, DashboardRequest{Table: "network_firewall_logs", Last: -1, Side: "group:edge-fw", Filter: DashboardFilter{Group: "edge-fw"}}); err == nil {
		t.Error("netfw: side by side with itself")
	}
}
