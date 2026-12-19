package engine

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestPanels(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	req := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	qs := []PinnedQuery{
		{Name: "5xx by path", Show: "table", SQL: `-- 5xx by path
-- panel: table
SELECT request_url, count(*) AS n FROM {table}
WHERE time >= {from} AND time < {to} AND {filter} AND elb_status_code >= 500
GROUP BY 1 ORDER BY n DESC;`},
		{Name: "per minute", Show: "line", SQL: "SELECT time_bucket({bucket}, time) AS t, count(*) AS n FROM alb_logs WHERE time >= {from} AND time < {to} AND {filter} GROUP BY 1 ORDER BY 1"},
		{Name: "pie", Show: "pie", SQL: "SELECT 1"},
		{Name: "broken", Show: "bar", SQL: "SELEC nonsense"},
		{Name: "unreadable", Show: "bar", Err: "x.sql is not a plain file"},
	}
	out, err := e.Panels(ctx, req, qs)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Panels) != 5 || out.More != 0 {
		t.Fatalf("%+v", out)
	}
	p := out.Panels[0]
	if p.Error != "" || !strings.Contains(p.SQL, "FROM alb_logs") || !strings.Contains(p.SQL, "time >= TIMESTAMP '2026-12-10 10:00:00'") ||
		!strings.Contains(p.SQL, "AND true AND") || p.Result == nil || fmt.Sprint(p.Result.Rows) != "[[https://ex.com:443/checkout 8]]" {
		t.Errorf("table panel: %+v %v\n%s", p.Result, p.Error, p.SQL)
	}
	if p := out.Panels[1]; p.Error != "" || !strings.Contains(p.SQL, "INTERVAL 60 SECOND") || len(p.Result.Rows) != 60 {
		t.Errorf("line panel: %s %s", p.Error, p.SQL)
	}
	if !strings.Contains(out.Panels[2].Error, "table, bar or line") || out.Panels[3].Error == "" || out.Panels[4].Error != "x.sql is not a plain file" {
		t.Errorf("errors: %q %q %q", out.Panels[2].Error, out.Panels[3].Error, out.Panels[4].Error)
	}

	// The dashboard's filters apply through {filter}.
	req.Filter.Status = "502"
	out, err = e.Panels(ctx, req, qs[:1])
	if err != nil {
		t.Fatal(err)
	}
	if p := out.Panels[0]; !strings.Contains(p.SQL, "elb_status_code = 502") || fmt.Sprint(p.Result.Rows) != "[[https://ex.com:443/checkout 5]]" {
		t.Errorf("filtered: %v\n%s", p.Result.Rows, p.SQL)
	}

	// At most MaxPanels run.
	var many []PinnedQuery
	for i := 0; i < MaxPanels+3; i++ {
		many = append(many, PinnedQuery{Name: fmt.Sprint(i), Show: "table", SQL: "SELECT 1"})
	}
	if out, err := e.Panels(ctx, req, many); err != nil || len(out.Panels) != MaxPanels || out.More != 3 {
		t.Errorf("many: %v %d %d", err, len(out.Panels), out.More)
	}
	// None pinned: nothing to run, whatever the request.
	if out, err := e.Panels(ctx, DashboardRequest{Table: "nope"}, nil); err != nil || len(out.Panels) != 0 {
		t.Errorf("none: %v %+v", err, out)
	}
	if _, err := e.Panels(ctx, DashboardRequest{From: "x"}, qs[:1]); err == nil {
		t.Error("a bad range was taken")
	}
}

// Panels run by themselves, from files anyone with the folder can write:
// anything but one SELECT is refused before it runs.
func TestPanelsOnlyRead(t *testing.T) {
	e := dashboardFixture(t, false)
	ctx := context.Background()
	req := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	out := t.TempDir() + "/out.csv"
	bad := []string{
		"DROP TABLE alb_logs",
		"DELETE FROM alb_logs",
		"CREATE TABLE x AS SELECT 1",
		"COPY (SELECT 1) TO '" + out + "'",
		"SELECT 1; DROP TABLE alb_logs",
		"SELECT 1; SELECT 2",
		"CALL checkpoint()",
		"PRAGMA threads = 1",
		"PRAGMA enable_profiling",
		"SET threads = 1",
		"EXPLAIN ANALYZE SELECT 1",
		"ATTACH ':memory:' AS other",
		"INSERT INTO alb_logs SELECT * FROM alb_logs LIMIT 1",
		"SELECT * FROM query('DROP TABLE alb_logs')",
	}
	var qs []PinnedQuery
	for _, s := range bad {
		qs = append(qs, PinnedQuery{Name: s, Show: "table", SQL: s})
	}
	res, err := e.Panels(ctx, req, qs[:MaxPanels])
	if err != nil {
		t.Fatal(err)
	}
	res2, err := e.Panels(ctx, req, qs[MaxPanels:])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(res.Panels, res2.Panels...) {
		if p.Error == "" || p.Result != nil {
			t.Errorf("%s: ran", p.Name)
		}
	}
	if r, err := e.Query(ctx, "SELECT count(*) FROM alb_logs", 1, ""); err != nil || fmt.Sprint(r.Rows) == "[[0]]" {
		t.Errorf("the table changed: %v %v", r, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("COPY wrote a file")
	}

	good := []string{
		"SELECT 1 AS n",
		"WITH a AS (SELECT 1 AS n) SELECT n FROM a",
		"FROM alb_logs SELECT count(*) AS n",
		"VALUES (1)",
		"-- panel: table\nSELECT count(*) AS n FROM {table} WHERE {filter};",
	}
	qs = nil
	for _, s := range good {
		qs = append(qs, PinnedQuery{Name: s, Show: "table", SQL: s})
	}
	res, err = e.Panels(ctx, req, qs)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range res.Panels {
		if p.Error != "" || p.Result == nil {
			t.Errorf("%s: %s", p.Name, p.Error)
		}
	}
}
