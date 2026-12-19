package engine

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestBaseline(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var lines []string
	// Five days, 10:00-11:00: day d sends 10+d OK requests a minute to "/"
	// (d = 0..4), plus one 502 a minute on day 2.
	for d := 0; d < 5; d++ {
		for m := 0; m < 60; m++ {
			at := base.AddDate(0, 0, d).Add(10*time.Hour + time.Duration(m)*time.Minute)
			for i := 0; i < 10+d; i++ {
				lines = append(lines, albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/", 0.1+0.01*float64(d)))
			}
			if d == 2 {
				lines = append(lines, albLine(at.Add(30*time.Second), 502, "", "/", 0))
			}
		}
	}
	// Day 6, 10:00-10:10: 50 requests a minute to "/api".
	for m := 0; m < 10; m++ {
		at := base.AddDate(0, 0, 5).Add(10*time.Hour + time.Duration(m)*time.Minute)
		for i := 0; i < 50; i++ {
			lines = append(lines, albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/api", 0.5))
		}
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	from := base.AddDate(0, 0, 5).Add(10 * time.Hour)
	d, err := e.Dashboard(ctx, DashboardRequest{From: from.Format(time.RFC3339), To: from.Add(10 * time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	p := d.Panels["baseline"]
	if p == nil || len(p.Result.Rows) != 10 {
		t.Fatalf("baseline: %+v", p)
	}
	row := func(i int, c string) string { return col(t, p.Result, i, c) }
	// Every earlier day had logs at 10:00: 10 to 14 requests a minute.
	// (Day 2: 12 OK requests and a 502.)
	if row(0, "bucket")[:16] != "2026-12-15 10:00" || row(0, "days") != "5" || row(0, "req_lo") != "10" || row(0, "req_hi") != "14" || row(0, "req_mid") != "13" {
		t.Errorf("row 0: %v", p.Result.Rows[0])
	}
	if row(3, "r5_lo") != "0" || row(3, "r5_hi")[:4] != "7.69" { // 1 in 13 on day 2
		t.Errorf("5xx: %s .. %s", row(3, "r5_lo"), row(3, "r5_hi"))
	}
	if row(3, "p95_lo") != "0.1" || row(3, "p95_hi") != "0.14" {
		t.Errorf("p95: %s .. %s", row(3, "p95_lo"), row(3, "p95_hi"))
	}

	// Filters apply: no request to /api before today, so 0 every day.
	d, err = e.Dashboard(ctx, DashboardRequest{From: from.Format(time.RFC3339), To: from.Add(10 * time.Minute).Format(time.RFC3339),
		Filter: DashboardFilter{Path: "/api"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := d.Panels["baseline"]; p == nil || col(t, p.Result, 0, "req_hi") != "0" || col(t, p.Result, 0, "r5_hi") != "<nil>" {
		t.Errorf("filtered: %+v", p)
	}

	// Day 3 has only two earlier days: too few.
	from3 := base.AddDate(0, 0, 2).Add(10 * time.Hour)
	d, err = e.Dashboard(ctx, DashboardRequest{From: from3.Format(time.RFC3339), To: from3.Add(time.Hour).Format(time.RFC3339)})
	if err != nil || d.Panels["baseline"] == nil || len(d.Panels["baseline"].Result.Rows) != 0 {
		t.Errorf("two days: %v %+v", err, d.Panels["baseline"])
	}
	// Over 2 days, no normal range.
	d, err = e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil || d.Panels["baseline"] != nil {
		t.Errorf("all: %v %v", err, d.Panels["baseline"] != nil)
	}
}
