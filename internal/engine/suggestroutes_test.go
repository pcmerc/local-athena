package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/routes"
)

func TestSuggestRoutes(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Second) }
	for i := 0; i < 40; i++ {
		lines = append(lines,
			albLine(at(i), 200, "10.0.0.1:80", fmt.Sprintf("/users/%d?tab=x", 100+i), 0.01),
			albLine(at(i), 200, "10.0.0.1:80", fmt.Sprintf("/users/%d/orders", 100+i), 0.01),
			albLine(at(i), 200, "10.0.0.1:80", "/users/me", 0.01),
			// A scanner, answered 404: not routes.
			albLine(at(i), 404, "10.0.0.1:80", fmt.Sprintf("/wp-%d/xmlrpc.php", i), 0.01),
			albLine(at(i), 404, "10.0.0.1:80", fmt.Sprintf("/backup/%d.zip", i), 0.01))
	}
	// An hour later, other paths: the dashboard's range picks them.
	for i := 0; i < 10; i++ {
		lines = append(lines, albLine(base.Add(time.Hour+time.Duration(i)*time.Second), 200, "10.0.0.1:80",
			fmt.Sprintf("/reports/2026-12-%02d", i+1), 0.01))
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "s.duckdb")})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}

	d, err := e.SuggestRoutes(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pats []string
	for _, s := range d.Suggestions {
		pats = append(pats, s.Pattern)
	}
	want := []string{"/reports/{date}", "/users/me", "/users/{user_id}", "/users/{user_id}/orders"}
	if !slices.Equal(pats, want) {
		t.Errorf("patterns %q, want %q", pats, want)
	}
	if d.Stats.Paths != 91 || d.Stats.Requests != 130 || !slices.Equal(d.Tables, []string{"alb_logs"}) {
		t.Errorf("stats %+v, tables %v", d.Stats, d.Tables)
	}
	if strings.Contains(d.Text, "tab=x") || strings.Contains(d.Text, "/users/100") || strings.Contains(d.Text, "wp-") {
		t.Errorf("the draft holds paths:\n%s", d.Text)
	}
	if _, err := routes.Parse([]byte(d.Text)); err != nil {
		t.Errorf("%v\n%s", err, d.Text)
	}

	// From the dashboard: its range only.
	dd, err := e.SuggestRoutesFor(ctx, DashboardRequest{From: base.Add(time.Hour).Format(time.RFC3339), To: base.Add(2 * time.Hour).Format(time.RFC3339),
		Filter: DashboardFilter{Path: "/nothing"}}) // other filters are not the draft's
	if err != nil {
		t.Fatal(err)
	}
	if len(dd.Suggestions) != 1 || dd.Suggestions[0].Pattern != "/reports/{date}" || dd.Suggestions[0].Requests != 10 || dd.From == "" {
		t.Errorf("%+v", dd)
	}
	if !strings.Contains(dd.Text, "from alb_logs, 2026-12-10 11:00") {
		t.Errorf("header:\n%s", dd.Text)
	}

	// Routes there already: what is left to add.
	rs, err := routes.Parse([]byte("/users/{id}\n"))
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Routes = rs
	d, err = e.SuggestRoutes(ctx, []string{"ALB_LOGS"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Stats.Covered != 41 || len(d.Suggestions) != 2 || d.Suggestions[1].Pattern != "/users/{user_id}/orders" {
		t.Errorf("with routes: %+v, %+v", d.Stats, d.Suggestions)
	}
	if _, err := e.SuggestRoutes(ctx, []string{"waf_logs"}); err == nil || !strings.Contains(err.Error(), "alb_logs") {
		t.Errorf("a table that isn't there: %v", err)
	}
}

func TestSuggestRoutesNoHTTP(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1/2026/12/10/f.log.gz"),
		"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status",
		"2 1 eni-1 10.0.0.1 10.0.0.2 443 5000 6 1 100 1765360800 1765360860 ACCEPT OK")
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SuggestRoutes(context.Background(), nil); !errors.Is(err, ErrNoHTTPLogs) {
		t.Errorf("%v", err)
	}
}
