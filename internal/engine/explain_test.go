package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestExplain(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 8000, Seed: 4}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var maxT time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM alb_logs").Scan(&maxT); err != nil {
		t.Fatal(err)
	}
	maxT = maxT.UTC()
	day := maxT.Truncate(24 * time.Hour)
	// The sample's incident: one target failing, 14:05 to 14:35.
	from, to := day.Add(14*time.Hour+5*time.Minute), day.Add(14*time.Hour+35*time.Minute)
	req := ExplainRequest{DashboardRequest: DashboardRequest{Last: -1},
		SelFrom: from.Format(time.RFC3339), SelTo: to.Format(time.RFC3339)}
	x, err := e.Explain(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if x.Selected.Requests == 0 || x.Rest.Requests == 0 || *x.Selected.R5 < 5**x.Rest.R5 {
		t.Fatalf("figures: selected %+v, rest %+v", x.Selected, x.Rest)
	}
	if x.Selected.PerMin <= 0 || x.Rest.PerMin <= 0 || *x.Selected.P95 <= *x.Rest.P95 {
		t.Errorf("per minute %v / %v, p95 %v / %v", x.Selected.PerMin, x.Rest.PerMin, *x.Selected.P95, *x.Rest.P95)
	}
	if !strings.HasPrefix(x.From, from.Format("2006-01-02 15:04")) || x.RangeTo == "" {
		t.Errorf("stretch %s to %s, range %s to %s", x.From, x.To, x.RangeFrom, x.RangeTo)
	}
	// The failing target leads, by its 5xx rate; requests are shares.
	rows := x.Result.Rows
	if len(rows) == 0 {
		t.Fatal("nothing stands out")
	}
	cols := map[string]int{}
	for i, c := range x.Result.Columns {
		cols[c] = i
	}
	// A stretch most targets are absent from expects no fewer of the
	// rest than the whole grew by: never infinitely many.
	for _, r := range rows {
		if imp := strings.ToLower(fmt.Sprint(r[cols["impact"]])); strings.Contains(imp, "inf") || strings.Contains(imp, "nan") {
			t.Errorf("row %v", r)
		}
	}
	first := rows[0]
	if first[cols["filter_key"]] != "target" || first[cols["change"]] != "5xx rate" {
		t.Errorf("first row %v", first)
	}
	for _, r := range rows {
		if r[cols["change"]] == "requests" && !strings.HasSuffix(r[cols["before"]].(string), "%") {
			t.Errorf("a request count is not a share: %v", r)
		}
	}
	if !strings.Contains(x.SQL, "alb_logs") {
		t.Errorf("SQL: %s", x.SQL)
	}
	// Filters apply to both periods.
	tgt := first[cols["value"]].(string)
	xf, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Last: -1, Filter: DashboardFilter{Target: tgt}},
		SelFrom: req.SelFrom, SelTo: req.SelTo})
	if err != nil {
		t.Fatal(err)
	}
	if xf.Selected.Requests >= x.Selected.Requests || *xf.Selected.R5 <= *x.Selected.R5 {
		t.Errorf("filtered: %+v", xf.Selected)
	}
	for _, r := range xf.Result.Rows {
		if r[cols["filter_key"]] == "target" {
			t.Errorf("filtered by target, yet a target row: %v", r)
		}
	}
	// A filter's value is a value, whatever it holds: these match nothing.
	for _, v := range []string{"/x' OR '1'='1", "/x?", "{cur}"} {
		xv, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Last: -1, Filter: DashboardFilter{Path: v}},
			SelFrom: req.SelFrom, SelTo: req.SelTo})
		if err != nil {
			t.Fatalf("path %q: %v", v, err)
		}
		if xv.Selected.Requests != 0 || xv.Rest.Requests != 0 {
			t.Errorf("path %q matched %d and %d requests", v, xv.Selected.Requests, xv.Rest.Requests)
		}
	}

	// A stretch past the range is cut to it; one that is all of it, or
	// none of it, can't be explained.
	cut, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Last: -1},
		SelFrom: req.SelFrom, SelTo: maxT.Add(48 * time.Hour).Format(time.RFC3339)})
	if err != nil || cut.Rest.Requests == 0 {
		t.Errorf("a stretch to past the end: %v, %+v", err, cut)
	}
	for _, r := range []ExplainRequest{
		{DashboardRequest: DashboardRequest{Last: -1}, SelFrom: day.Add(-48 * time.Hour).Format(time.RFC3339), SelTo: maxT.Add(48 * time.Hour).Format(time.RFC3339)},
		{DashboardRequest: DashboardRequest{Last: -1}, SelFrom: maxT.Add(time.Hour).Format(time.RFC3339), SelTo: maxT.Add(2 * time.Hour).Format(time.RFC3339)},
		{DashboardRequest: DashboardRequest{Last: -1}, SelFrom: req.SelTo, SelTo: req.SelFrom},
	} {
		if _, err := e.Explain(ctx, r); !errors.Is(err, ErrExplainRange) {
			t.Errorf("Explain(%s to %s) = %v", r.SelFrom, r.SelTo, err)
		}
	}
	if _, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Last: -1}, SelFrom: "yesterday", SelTo: req.SelTo}); err == nil {
		t.Error("a bad time was taken")
	}
}
