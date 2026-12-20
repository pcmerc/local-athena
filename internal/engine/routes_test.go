package engine

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestRoutes(t *testing.T) {
	old := hourlyMaxShare
	hourlyMaxShare = 0
	t.Cleanup(func() { hourlyMaxShare = old })
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, Seed: 9}); err != nil {
		t.Fatal(err)
	}
	rs, err := routes.Parse([]byte("/api/items/{id}\n/static/*\n/api/{name}\n"))
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "r.duckdb")
	ctx := context.Background()
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	e := open(t, Options{Source: dir, DBPath: db, RollupRows: 1, Routes: rs, Redactor: rd})
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.RollupsBuilt) != 1 {
		t.Fatalf("summaries built: %v", st.RollupsBuilt)
	}

	// The lists group by route; paths no route matches keep {n}.
	d, err := e.Dashboard(ctx, DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	paths := colValues(d.Panels["paths"].Result, "path")
	for _, want := range []string{"/api/items/{id}", "/api/{name}", "/static/*", "/health"} {
		if !slices.Contains(paths, want) {
			t.Errorf("paths %q lack %s", paths, want)
		}
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/api/items/") && p != "/api/items/{id}" || p == "/api/search" || p == "/static/app.js" {
			t.Errorf("path %s is not grouped by its route", p)
		}
	}
	// A route is a filter, and counts what it matches.
	f, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Path: "/api/items/{id}"}})
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprint(one(t, e, `SELECT count(*) FROM alb_logs WHERE regexp_full_match(url_extract_path(request_url), '/api/items/[^/]+/?')`)[0])
	if got := col(t, f.Panels["totals"].Result, 0, "requests"); got == "0" || got != want {
		t.Errorf("filtered by route: %s requests; the table has %s", got, want)
	}
	// route_path in SQL, as the dashboard groups.
	if r := one(t, e, `SELECT route_path('/static/js/a.js'), route_path('/orders/7'), route_path('/api/items/42')`); r[0] != "/static/*" || r[1] != "/orders/{n}" || r[2] != "/api/items/{id}" {
		t.Errorf("route_path: %v", r)
	}
	if info := e.Info().Routes; info.Count != 3 || info.Kind != "routes file" {
		t.Errorf("info: %+v", info)
	}
	// The hourly summaries are kept by route.
	keys := func(e *Engine) []string {
		r, err := e.Query(ctx, "SELECT DISTINCT key FROM _local_athena_hourly_alb_logs WHERE dim = 'path' ORDER BY 1", 100, "")
		if err != nil {
			t.Fatal(err)
		}
		return colValues(r, "key")
	}
	if k := keys(e); !slices.Contains(k, "/api/items/{id}") || slices.Contains(k, "/api/items/{n}") {
		t.Errorf("hourly keys %q", k)
	}
	// Redacted copies write a path by its route.
	var b bytes.Buffer
	if err := e.ExportRedactedCSV(ctx, "SELECT request_url FROM alb_logs WHERE request_url LIKE '%/api/items/42%' LIMIT 3", "", &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "/api/items/{id}") || strings.Contains(b.String(), "/42") {
		t.Errorf("redacted CSV:\n%s", b.String())
	}
	e.Close()

	// Other routes, or none: the summaries are built again, by them.
	rs2, _ := routes.Parse([]byte("/api/items/{item}\n"))
	e = open(t, Options{Source: dir, DBPath: db, RollupRows: 1, Routes: rs2})
	if st, err = e.Load(ctx); err != nil || len(st.RollupsBuilt) != 1 {
		t.Fatalf("with other routes: built %v, %v", st.RollupsBuilt, err)
	}
	if k := keys(e); !slices.Contains(k, "/api/items/{item}") || !slices.Contains(k, "/static/app.js") {
		t.Errorf("hourly keys with other routes %q", k)
	}
	e.Close()
	e = open(t, Options{Source: dir, DBPath: db, RollupRows: 1})
	if st, err = e.Load(ctx); err != nil || len(st.RollupsBuilt) != 1 {
		t.Fatalf("without routes: built %v, %v", st.RollupsBuilt, err)
	}
	if k := keys(e); !slices.Contains(k, "/api/items/{n}") {
		t.Errorf("hourly keys without routes %q", k)
	}
	if strings.Contains(e.dashSQLFor(t), "route_path") {
		t.Error("the dashboard's SQL uses route_path without routes")
	}
	if r := one(t, e, `SELECT route_path('/api/items/42')`); r[0] != "/api/items/{n}" {
		t.Errorf("route_path without routes: %v", r)
	}
}

// dashSQLFor is the SQL of the dashboard's paths list.
func (e *Engine) dashSQLFor(t *testing.T) string {
	t.Helper()
	d, err := e.Dashboard(context.Background(), DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	return d.Panels["paths"].SQL
}
