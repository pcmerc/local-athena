package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestLatencyHeat(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	hour := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	d, err := e.Dashboard(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.LatencyEdges) != len(LatencyEdges) {
		t.Fatalf("edges %v", d.LatencyEdges)
	}
	res := d.Panels["latency_heat"].Result
	bands := map[string]int{}
	fives := map[string]int{}
	for i := range res.Rows {
		b := col(t, res, i, "band")
		var n, f int
		if _, err := fmt.Sscan(col(t, res, i, "requests"), &n); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Sscan(col(t, res, i, "5xx"), &f); err != nil {
			t.Fatal(err)
		}
		bands[b] += n
		fives[b] += f
	}
	// 60 at 10 ms (10-25 ms is band 4), 3 failing at 0.5 s (0.5-1 s is band
	// 9); the load balancer's own 502s took no measured time and are left out.
	if len(bands) != 2 || bands["4"] != 60 || bands["9"] != 3 || fives["9"] != 3 || fives["4"] != 0 {
		t.Fatalf("bands %v, 5xx %v", bands, fives)
	}

	// The slow band alone: the response-time filter narrows every panel.
	slow := hour
	slow.Filter.Latency = "0.5-1"
	d, err = e.Dashboard(ctx, slow)
	if err != nil {
		t.Fatal(err)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "3" {
		t.Fatalf("0.5-1 s: %s requests", got)
	}
	slow.Filter.Latency = "0.2-"
	if d, err = e.Dashboard(ctx, slow); err != nil {
		t.Fatal(err)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "3" {
		t.Fatalf("0.2 s and slower: %s requests", got)
	}
	slow.Filter.Latency = "-0.02"
	if d, err = e.Dashboard(ctx, slow); err != nil {
		t.Fatal(err)
	}
	if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != "60" {
		t.Fatalf("under 20 ms: %s requests", got)
	}
	for _, bad := range []string{"-", "1-0.5", "1-1", "abc", "1e3-", "0.5;DROP-1", "-1-2", "99999999-", "0x10-"} {
		slow.Filter.Latency = bad
		if _, err := e.Dashboard(ctx, slow); err == nil || !strings.Contains(err.Error(), "response-time filter") {
			t.Errorf("filter %q: %v", bad, err)
		}
	}
}

func TestLatencyBand(t *testing.T) {
	for lat, want := range map[float64]int{0: 0, 0.0009: 0, 0.001: 1, 0.01: 4, 0.5: 9, 59.9: 14, 60: 15, 3600: 15} {
		got := 0
		for _, e := range LatencyEdges {
			if lat >= e {
				got++
			}
		}
		if got != want {
			t.Errorf("%v s: band %d, want %d", lat, got, want)
		}
	}
	if s := latencyBand("x"); !strings.HasPrefix(s, "CASE WHEN x < 0.001 THEN 0 ") || !strings.HasSuffix(s, " ELSE 15 END") {
		t.Fatal(s)
	}
}
