package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// deployCmpFixture: 08:00 to 11:00. Targets .1 and .2 serve /a, /b and /a
// each minute until 10:20; .3 and .4 start at 10:00, and .4 answers 500
// on /b, .3 takes 400 ms on /a.
func deployCmpFixture(t *testing.T) *Engine {
	t.Helper()
	return deployCmpFixtureRedacting(t, nil)
}

// deployCmpFixtureRedacting is deployCmpFixture with a Redactor (or none).
func deployCmpFixtureRedacting(t *testing.T, rd *redact.Redactor) *Engine {
	t.Helper()
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	var lines []string
	for m := 0; m < 180; m++ {
		at := base.Add(time.Duration(m) * time.Minute)
		var targets []string
		if m < 140 {
			targets = append(targets, "10.0.0.1:80", "10.0.0.2:80")
		}
		if m >= 120 {
			targets = append(targets, "10.0.0.3:80", "10.0.0.4:80")
		}
		for i, tgt := range targets {
			for k, path := range []string{"/a", "/b", "/a"} {
				status, lat := 200, 0.05
				if tgt == "10.0.0.4:80" && path == "/b" {
					status = 500
				}
				if tgt == "10.0.0.3:80" && path == "/a" {
					lat = 0.4
				}
				lines = append(lines, changeLine(at.Add(time.Duration(i*10+k)*time.Second), "198.51.100.1", "app/1", tgt, path, status, lat))
			}
		}
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "d.duckdb"), Redactor: rd})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func side(c *DeployComparison, key string) *DeploySide {
	for i := range c.Sides {
		if c.Sides[i].Key == key {
			return &c.Sides[i]
		}
	}
	return nil
}

func TestDeployCompare(t *testing.T) {
	e := deployCmpFixture(t)
	ctx := context.Background()

	c, err := e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.ByTarget || c.NNew != 2 || strings.Join(c.NewTargets, " ") != "10.0.0.3:80 10.0.0.4:80" || c.Window != 30 {
		t.Fatalf("new targets: %+v", c)
	}
	a, b, o := side(c, "before"), side(c, "after"), side(c, "others")
	if a == nil || b == nil || o == nil {
		t.Fatalf("sides: %+v", c.Sides)
	}
	if a.Requests != 180 || a.S5xx != 0 || a.From != "2026-12-10T09:30:00Z" || a.To != "2026-12-10T10:00:00Z" {
		t.Errorf("before: %+v", a)
	}
	if b.Requests != 180 || b.S5xx != 30 || b.Name != "New targets" || b.To != "2026-12-10T10:30:00Z" {
		t.Errorf("after: %+v", b)
	}
	if o.Requests != 120 || o.S5xx != 0 || o.Name != "Other targets after" {
		t.Errorf("others: %+v", o)
	}
	if c.Verdict != "worse" || c.Headline != "Worse on the new targets: more 5xx errors and slower" {
		t.Errorf("verdict: %s / %s", c.Verdict, c.Headline)
	}
	all := strings.Join(c.Findings, "\n")
	for _, want := range []string{
		"5xx errors: 0.0% of requests before (0 of 180), 16.7% on the new targets (30 of 180).",
		"The most extra 5xx are on /b: 0.0% before, 50.0% on the new targets.",
		"p95 target time: 50 ms before, 400 ms on the new targets.",
		"One new target answered 30 of the 30: 10.0.0.4:80, with 5xx on 33.3% of its requests.",
		"stayed as they were",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("findings lack %q:\n%s", want, all)
		}
	}
	p := c.Paths.Result
	if col(t, p, 0, "path") != "/b" || col(t, p, 0, "extra_5xx") != "30" || col(t, p, 0, "change") != "more 5xx" ||
		col(t, p, 1, "path") != "/a" || col(t, p, 1, "change") != "slower" {
		t.Errorf("paths: %v", p.Rows)
	}
	tg := c.Targets.Result
	if col(t, tg, 0, "target") != "10.0.0.4:80" || col(t, tg, 0, "change") != "new" || col(t, tg, 0, "5xx after") != "30" {
		t.Errorf("targets: %v", tg.Rows)
	}
	for i := range tg.Rows {
		if n := col(t, tg, i, "target"); (n == "10.0.0.1:80" || n == "10.0.0.2:80") && col(t, tg, i, "change") != "kept" {
			t.Errorf("old target: %v", tg.Rows[i])
		}
	}

	// A status filter would decide the answer: it's left out. A path
	// filter narrows the requests, not which targets are new.
	f, err := e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:00:00Z", Filter: DashboardFilter{Status: "5xx", Latency: "1-"}})
	if err != nil || f.Verdict != "worse" || side(f, "before").Requests != 180 {
		t.Errorf("status filter: %v %+v", err, f)
	}
	f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:00:00Z", Filter: DashboardFilter{Path: "/b"}})
	if err != nil || f.NNew != 2 || side(f, "before").Requests != 60 || side(f, "after").S5xx != 30 {
		t.Errorf("path filter: %v %+v", err, f)
	}
	// The sides are counted with the filters' values bound as parameters,
	// the tables with them quoted, so their SQL runs from the SQL view.
	kind, err := e.Query(ctx, "SELECT ua_kind('app/1') AS k", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:00:00Z", Filter: DashboardFilter{
		Group: "app/lb-a/1", Path: "/b", ClientIP: "198.51.100.1", UserAgent: "app/1", UAKind: col(t, kind, 0, "k")}})
	if err != nil || f.NNew != 2 || side(f, "before").Requests != 60 || side(f, "after").S5xx != 30 {
		t.Errorf("bound filters: %v %+v", err, f)
	} else if sq := f.Paths.SQL + f.Targets.SQL; strings.Contains(sq, "?") || !strings.Contains(sq, "'app/lb-a/1'") || !strings.Contains(sq, "'198.51.100.1'") {
		t.Errorf("shown SQL:\n%s", sq)
	} else if _, err := e.Query(ctx, strings.TrimSuffix(f.Paths.SQL, ";"), 100, ""); err != nil {
		t.Errorf("shown SQL doesn't run: %v", err)
	}
	// After the old targets are gone, the deploy is still 10:00's: a
	// moment with no new targets compares every request.
	f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T09:00:00Z", Window: 60})
	if err != nil || f.ByTarget || f.Verdict != "same" || f.Headline != "No clear change after" || side(f, "others") != nil {
		t.Errorf("09:00: %v %+v", err, f)
	}
	if tg := f.Targets.Result; len(tg.Rows) != 2 || col(t, tg, 0, "change") != "kept" {
		t.Errorf("09:00 targets: %v", tg.Rows)
	}
	f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T09:00:00Z", Window: 5})
	if err != nil || f.Verdict != "unknown" || f.Headline != "Too few requests to tell" {
		t.Errorf("5 minutes: %v %+v", err, f)
	}
	// Window clipped to the logs.
	f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T08:10:00Z"})
	if err != nil || side(f, "before").From != "2026-12-10T08:00:00Z" {
		t.Errorf("clipped: %v %+v", err, f)
	}
	for _, bad := range []DeployCompareRequest{
		{At: "2026-12-10T07:00:00Z"},
		{At: "2026-12-10T12:00:00Z"},
		{At: "yesterday"},
		{At: "2026-12-10T10:00:00Z", Window: 4},
		{At: "2026-12-10T10:00:00Z", Window: 1441},
		{At: "2026-12-10T10:00:00Z", Table: "vpc_flow_logs"},
	} {
		if _, err := e.DeployCompare(ctx, bad); err == nil {
			t.Errorf("%+v: no error", bad)
		}
	}
	// A filter value is only ever a value.
	for _, hostile := range []string{"x' OR '1'='1", `x\' OR 1=1 --`, "app/lb-a/1' --"} {
		f, err = e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-10T10:00:00Z", Filter: DashboardFilter{Group: hostile}})
		if err != nil || f.Verdict != "unknown" || f.NNew != 0 {
			t.Errorf("group %q: %v %+v", hostile, err, f)
		}
	}
}

// A redacted link carries labels in place of a client's address and user
// agent: the comparison counts their requests as it does the values'.
func TestDeployCompareRedactedLink(t *testing.T) {
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	e := deployCmpFixtureRedacting(t, rd)
	ctx := context.Background()
	at := "2026-12-10T10:00:00Z"
	plain, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Filter: DashboardFilter{ClientIP: "198.51.100.1", UserAgent: "app/1", Path: "/b"}})
	if err != nil {
		t.Fatal(err)
	}
	f := DashboardFilter{ClientIP: rd.Value(redact.Client, "198.51.100.1"), UserAgent: rd.Value(redact.Agent, "app/1"), Path: "/b"}
	if f.ClientIP == "198.51.100.1" || f.UserAgent == "app/1" {
		t.Fatalf("not labels: %+v", f)
	}
	red, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Filter: f})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"before", "after", "others"} {
		p, r := side(plain, key), side(red, key)
		if (p == nil) != (r == nil) || p != nil && (p.Requests != r.Requests || p.S5xx != r.S5xx) {
			t.Errorf("%s: with values %+v, with labels %+v", key, p, r)
		}
	}
	if red.Verdict != plain.Verdict || red.Headline != plain.Headline || side(red, "before").Requests != 60 {
		t.Errorf("with labels: %s %q; with values: %s %q", red.Verdict, red.Headline, plain.Verdict, plain.Headline)
	}
}
