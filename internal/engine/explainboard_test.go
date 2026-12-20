package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestExplainBoards(t *testing.T) {
	for _, tc := range []struct {
		format, table string
		first         [3]string // what, value and change of the row that leads
		has           []string  // and other rows: "what=value change"
	}{
		// The botnet on the login page, and what it brought: the rule
		// that blocked it, and blocks.
		{"waf", "waf_logs", [3]string{"User agent", "python-requests/2.32.3", "requests"},
			[]string{"Rule=RateLimitLogin requests", "Country=ZZ requests", "Path=/login requests", "Action=BLOCK requests"}},
		// The port scan: one source, turned away.
		{"vpc", "vpc_flow_logs", [3]string{"Source", "198.51.100.66", "rejected rate"},
			[]string{"Source=198.51.100.66 flows", "Action=REJECT flows"}},
	} {
		t.Run(tc.format, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 8000, Seed: 4, Format: tc.format}); err != nil {
				t.Fatal(err)
			}
			e := open(t, Options{Source: dir})
			ctx := context.Background()
			if _, err := e.Load(ctx); err != nil {
				t.Fatal(err)
			}
			var maxT time.Time
			if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+tc.table).Scan(&maxT); err != nil {
				t.Fatal(err)
			}
			day := maxT.UTC().Truncate(24 * time.Hour)
			from, to := day.Add(14*time.Hour+5*time.Minute), day.Add(14*time.Hour+35*time.Minute)
			x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Table: tc.table, Last: -1},
				SelFrom: from.Format(time.RFC3339), SelTo: to.Format(time.RFC3339)})
			if err != nil {
				t.Fatal(err)
			}
			if x.Kind != tc.format || x.Selected.Bad == nil || x.Rest.Bad == nil || *x.Selected.Bad < 5**x.Rest.Bad || x.Selected.R5 != nil {
				t.Fatalf("%s: selected %+v, rest %+v", x.Kind, x.Selected, x.Rest)
			}
			if x.Result == nil || len(x.Result.Rows) == 0 {
				t.Fatalf("nothing stands out:\n%s", x.SQL)
			}
			var got []string
			for i := range x.Result.Rows {
				got = append(got, col(t, x.Result, i, "what")+"="+col(t, x.Result, i, "value")+" "+col(t, x.Result, i, "change"))
			}
			for i := range x.Result.Rows {
				if imp := col(t, x.Result, i, "impact"); strings.Contains(imp, "inf") || strings.Contains(imp, "nan") {
					t.Errorf("row %d: %s", i, imp)
				}
			}
			if lead := got[0]; lead != tc.first[0]+"="+tc.first[1]+" "+tc.first[2] {
				t.Errorf("leads with %s; rows %q", lead, got)
			}
			for _, h := range tc.has {
				if !strings.Contains(strings.Join(got, "\n")+"\n", h+"\n") {
					t.Errorf("no %q in %q", h, got)
				}
			}
			// A row's filter narrows the board as a click would.
			key := col(t, x.Result, 0, "filter_key")
			f := DashboardFilter{}
			switch key {
			case "user_agent":
				f.UserAgent = tc.first[1]
			case "client_ip":
				f.ClientIP = tc.first[1]
			default:
				t.Fatalf("filter key %s", key)
			}
			xf, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Table: tc.table, Last: -1, Filter: f},
				SelFrom: from.Format(time.RFC3339), SelTo: to.Format(time.RFC3339)})
			if err != nil {
				t.Fatal(err)
			}
			if xf.Selected.Requests >= x.Selected.Requests || xf.Result != nil && strings.Contains(xf.SQL, "AS d_"+key+",") && strings.Contains(xf.SQL, "(d_"+key+")") {
				t.Errorf("filtered by %s: %+v", key, xf.Selected)
			}
		})
	}
}

// The explanation's totals bind the filters' values, and count what the
// quoted SQL the board shows counts: a rule (named four times), several
// filters at once, and a value with a quote and a question mark in it.
func TestExplainBoardBinds(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 8000, Seed: 4, Format: "waf"}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var maxT time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM waf_logs").Scan(&maxT); err != nil {
		t.Fatal(err)
	}
	day := maxT.UTC().Truncate(24 * time.Hour)
	from, to := day.Add(14*time.Hour+5*time.Minute), day.Add(14*time.Hour+35*time.Minute)
	for _, c := range []struct {
		f    DashboardFilter
		some bool // rows match
	}{
		{DashboardFilter{Rule: "RateLimitLogin"}, true},
		{DashboardFilter{Rule: "RateLimitLogin", Action: "block", Path: "/login"}, true},
		{DashboardFilter{Country: "ZZ", Rule: "RateLimitLogin", UserAgent: "python-requests/2.32.3"}, true},
		{DashboardFilter{UserAgent: "it's a ? test'--"}, false},
	} {
		req := ExplainRequest{DashboardRequest: DashboardRequest{Table: "waf_logs", Last: -1, Filter: c.f},
			SelFrom: from.Format(time.RFC3339), SelTo: to.Format(time.RFC3339)}
		x, err := e.Explain(ctx, req)
		if err != nil {
			t.Fatalf("%+v: %v", c.f, err)
		}
		sc, err := e.scope(ctx, req.DashboardRequest)
		if err != nil {
			t.Fatal(err)
		}
		where := append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))}, sc.conds...)
		var want int64
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM waf_logs WHERE "+strings.Join(where, " AND ")).Scan(&want); err != nil {
			t.Fatal(err)
		}
		if got := x.Selected.Requests + x.Rest.Requests; got != want || (want > 0) != c.some {
			t.Errorf("%+v: the totals count %d, the board's SQL %d", c.f, got, want)
		}
	}
}
