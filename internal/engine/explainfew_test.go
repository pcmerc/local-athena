package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fewRows(t *testing.T, x *Explanation) string {
	t.Helper()
	if x.Few == nil {
		return ""
	}
	var out []string
	for i := range x.Few.Result.Rows {
		var r []string
		for _, c := range []string{"what", "value", "few", "usual", "before"} {
			r = append(r, col(t, x.Few.Result, i, c))
		}
		out = append(out, strings.Join(r, "|"))
	}
	return strings.Join(out, "\n")
}

// Four 502s, too few for any rate to say much: three from one client on
// one path of one target. And the same, unrelated.
func TestExplainFew(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 600 {
		at := t0.Add(time.Duration(i) * 6 * time.Second)
		target, path, status := fmt.Sprintf("10.0.0.%d:80", 1+i%8), fmt.Sprintf("/p%c", 'a'+rune(i%7)), 200
		if i%97 == 5 {
			status = 404
		}
		switch i {
		case 300, 303, 306:
			target, path, status = "10.0.0.8:80", "/pg", 502
		case 309:
			target, path, status = "10.0.0.2:80", "/pa", 502
		case 100, 500: // two in the rest of the range
			target, path, status = "10.0.0.8:80", "/pc", 500
		}
		lines = append(lines, albLine(at, status, target, path, 0.05))
	}
	writeGz(t, filepath.Join(dir, "2026/12/01/a.log.gz"), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	explain := func(f DashboardFilter, from, to string) *Explanation {
		t.Helper()
		x, err := e.Explain(ctx, ExplainRequest{DashboardRequest: DashboardRequest{Last: -1, Filter: f},
			SelFrom: "2026-12-01T" + from + ":00Z", SelTo: "2026-12-01T" + to + ":00Z"})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	x := explain(DashboardFilter{}, "10:29", "10:33")
	if x.Few == nil || x.Few.Count != 4 || x.Few.Rest != 2 || x.Few.Name != "5xx responses" {
		t.Fatalf("few: %+v", x.Few)
	}
	// The status is all of theirs; the target and path are most of theirs,
	// and an eighth of everything else.
	got := fewRows(t, x)
	for _, want := range []string{"Status|502|4 of 4|0.7% of requests|0", "Path|/pg|3 of 4|14.", "Target|10.0.0.8:80|3 of 4|1"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if !strings.Contains(got, "Target|10.0.0.8:80|3 of 4|1") || !strings.Contains(got, "|2\n") && !strings.HasSuffix(got, "|2") {
		t.Errorf("the target's two earlier 5xx: \n%s", got)
	}
	if !strings.Contains(x.Few.SQL, "alb_logs") || strings.Contains(x.Few.SQL, "{few}") {
		t.Errorf("SQL: %s", x.Few.SQL)
	}
	// Filtered by one, the rest is what they share.
	if got := fewRows(t, explain(DashboardFilter{Status: "502"}, "10:29", "10:33")); strings.Contains(got, "Status") || strings.Contains(got, "/pg") {
		t.Errorf("filtered by status, where nothing else is out of the ordinary:\n%s", got)
	}
	// A single one, and what it was.
	x = explain(DashboardFilter{}, "10:50", "10:51")
	if x.Few == nil || x.Few.Count != 1 || x.Few.Name != "5xx response" || !strings.Contains(fewRows(t, x), "Path|/pc|1 of 1") {
		t.Errorf("one: %+v\n%s", x.Few, fewRows(t, x))
	}
	// No 5xx: the few 4xx.
	x = explain(DashboardFilter{}, "10:19", "10:29")
	if x.Few == nil || x.Few.Name != "4xx response" || x.Few.Count != 1 {
		t.Errorf("4xx: %+v", x.Few)
	}
	// None at all.
	if x = explain(DashboardFilter{}, "10:51", "10:52"); x.Few != nil {
		t.Errorf("none: %+v", x.Few)
	}
}

// On every board's sample logs, a stretch with a few of what the board
// counts as turned away: the query runs, and each row's filter leaves as
// many of them as it says.
func TestExplainFewOnSamples(t *testing.T) {
	ctx := context.Background()
	for kind, bad := range boardBad {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := boardSample(t, kind)
			table := e.tablesNow()[0].name
			var at time.Time
			var n int64
			var err error
			minutes := 0
			for _, minutes = range []int{10, 60} {
				if err = e.db.QueryRowContext(ctx, `SELECT time_bucket(INTERVAL `+fmt.Sprint(minutes)+` MINUTE, time) AS b, count(*) FILTER (WHERE `+bad.sql+`) AS n
FROM `+table+` GROUP BY 1 HAVING n BETWEEN 3 AND 12 ORDER BY n DESC, b DESC LIMIT 1`).Scan(&at, &n); err == nil {
					break
				}
			}
			if err != nil {
				t.Fatalf("no stretch with a few: %v", err)
			}
			req := ExplainRequest{DashboardRequest: DashboardRequest{Last: -1}, SelFrom: at.UTC().Format(time.RFC3339), SelTo: at.UTC().Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339)}
			x, err := e.Explain(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if x.Few == nil || x.Few.Count != n || !strings.HasPrefix(x.Few.Name, bad.name+" ") {
				t.Fatalf("few of %d: %+v", n, x.Few)
			}
			for i := range x.Few.Result.Rows {
				key, value, few := col(t, x.Few.Result, i, "filter_key"), col(t, x.Few.Result, i, "value"), col(t, x.Few.Result, i, "few")
				if key == "action" || key == "tls" && value == "none" {
					t.Errorf("no news: %s %s", key, value)
				}
				one := req
				one.Filter = DashboardFilter{}
				if err := json.Unmarshal(fmt.Appendf(nil, "{%q: %q}", key, value), &one.Filter); err != nil {
					t.Fatal(err)
				}
				xf, err := e.Explain(ctx, one)
				if err != nil {
					t.Errorf("%s=%s: %v", key, value, err)
					continue
				}
				if xf.Few == nil || !strings.HasPrefix(few, fmt.Sprint(xf.Few.Count)+" of ") {
					t.Errorf("%s=%s: %s, and with the filter %+v", key, value, few, xf.Few)
				}
			}
			t.Logf("%s\n%s", x.Few.Name, fewRows(t, x))
		})
	}
}
