package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

func wafCmpLine(at time.Time, action, rule, client, uri string) string {
	return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:1:regional/webacl/acl/1","terminatingRuleId":"%s","terminatingRuleType":"REGULAR","action":"%s","httpSourceName":"ALB","httpSourceId":"1-app/lb-a/50dc","httpRequest":{"clientIp":"%s","country":"US","headers":[{"name":"User-Agent","value":"app/1"}],"uri":"%s","args":"","httpVersion":"HTTP/1.1","httpMethod":"GET","requestId":"r"}}`,
		at.UnixMilli(), rule, action, client, uri)
}

// wafCmpFixture is an hour of four requests a minute, one of every forty
// blocked for its SQL; at 10:30 a rule starts to block /export.
func wafCmpFixture(t *testing.T, rd *redact.Redactor) *Engine {
	t.Helper()
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for m := range 60 {
		at := t0.Add(time.Duration(m) * time.Minute)
		for i, uri := range []string{"/", "/export", "/login", "/api"} {
			action, rule, client := "ALLOW", "Default_Action", "198.51.100.1"
			switch {
			case uri == "/login" && m%10 == 0:
				action, rule = "BLOCK", "sqli"
			case uri == "/export":
				client = "203.0.113.9"
				if m >= 30 {
					action, rule = "BLOCK", "block-scrapers"
				}
			}
			lines = append(lines, wafCmpLine(at.Add(time.Duration(i)*time.Second), action, rule, client, uri))
		}
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "waf/2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Redactor: rd})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func listRow(t *testing.T, l CompareList, i int) string {
	t.Helper()
	if i >= len(l.Panel.Result.Rows) {
		return "none"
	}
	return strings.TrimSuffix(strings.TrimPrefix(fmt.Sprint(l.Panel.Result.Rows[i]), "["), "]")
}

func TestBoardCompareWAF(t *testing.T) {
	rd := redact.New(bytes.Repeat([]byte{7}, 32))
	e := wafCmpFixture(t, rd)
	ctx := context.Background()
	const at = "2026-12-10T10:30:00Z"
	c, err := e.DeployCompare(ctx, DeployCompareRequest{At: at})
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "waf" || c.Unit != "requests" || c.Verdict != "changed" || c.Headline != "Changed after: more blocked requests" || c.CountChange != 0 {
		t.Errorf("%s %s %s: %s", c.Kind, c.Unit, c.Verdict, c.Headline)
	}
	if want := "Requests: 120 before, 120 after.\nBlocked requests: 2.5% of requests before (3 of 120), 27.5% after (33 of 120), most by rule `block-scrapers`."; strings.Join(c.Findings, "\n") != want {
		t.Errorf("findings:\n%s\nwant\n%s", strings.Join(c.Findings, "\n"), want)
	}
	f := c.Figures[0]
	if f.Key != "blocked" || f.Before != (CompareCount{3, 120}) || f.After != (CompareCount{33, 120}) || f.Change != 1 || f.Bad {
		t.Errorf("blocked: %+v", f)
	}
	if a, b := c.Sides[0], c.Sides[1]; len(c.Sides) != 2 || a.Requests != 120 || a.From != "2026-12-10T10:00:00Z" || a.To != at || b.From != at || b.P95 != nil {
		t.Errorf("sides: %+v", c.Sides)
	}
	if len(c.Lists) != 2 || c.Lists[0].Title != "Rules" || c.Lists[0].Filter != "rule" || c.Lists[1].Filter != "path" {
		t.Fatalf("lists: %+v", c.Lists)
	}
	for i, want := range []string{"block-scrapers new 0 30", "Default_Action  117 87", "sqli  3 3", "none"} {
		if got := listRow(t, c.Lists[0], i); got != want {
			t.Errorf("rule %d: %s, want %s", i, got, want)
		}
	}
	if got := listRow(t, c.Lists[1], 0); got != "/export more blocked 30 30 0 100" {
		t.Errorf("paths: %s", got)
	}
	if got := strings.Join(c.Lists[1].Panel.Result.Columns, "|"); got != "path|change|requests before|requests after|blocked % before|blocked % after" {
		t.Errorf("columns: %s", got)
	}
	if ch := c.Changed.Result; len(ch.Rows) == 0 || !strings.HasPrefix(col(t, ch, 0, "change"), "blocked rate") {
		t.Errorf("what changed: %+v", ch)
	}

	// How a request came out would decide the answer, so isn't filtered on.
	b, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Filter: DashboardFilter{Action: "BLOCK"}})
	if err != nil || b.Headline != c.Headline || b.Sides[0].Requests != 120 {
		t.Errorf("filtered by action: %v %+v", err, b)
	}
	// Other filters are, a redacted link's label like the value it is for.
	for _, client := range []string{"203.0.113.9", rd.Value(redact.Client, "203.0.113.9")} {
		b, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Filter: DashboardFilter{ClientIP: client}})
		if err != nil || b.Sides[0].Requests != 30 || b.Sides[1].Requests != 30 || b.Verdict != "unknown" ||
			b.Findings[0] != "30 requests before and 30 after: it takes 50 either side." || listRow(t, b.Lists[1], 0) != "/export more blocked 30 30 0 100" {
			t.Errorf("filtered by %s: %v %+v", client, err, b)
		}
	}
	// One that only the rule's own rows meet: nothing before to compare.
	b, err = e.DeployCompare(ctx, DeployCompareRequest{At: at, Window: 5, Filter: DashboardFilter{Rule: "block-scrapers"}})
	if err != nil || b.Sides[0].Requests != 0 || b.Sides[1].Requests != 5 || b.Verdict != "unknown" {
		t.Errorf("filtered by rule: %v %+v", err, b)
	}
	// Nor is what a filter says ever SQL, or one of the query's own parts.
	for _, v := range []string{`/x' OR 1=1 --`, `{where}`, `{cur}) OR (1=1`, `"{t}"?$1`, `\'; DROP TABLE waf_logs; --`} {
		b, err := e.DeployCompare(ctx, DeployCompareRequest{At: at, Filter: DashboardFilter{Path: v, Rule: v}})
		if err != nil || b.Sides[0].Requests != 0 || b.Sides[1].Requests != 0 || len(b.Lists[0].Panel.Result.Rows) != 0 {
			t.Errorf("%q: %v %+v", v, err, b)
		}
	}
	if _, err := e.DeployCompare(ctx, DeployCompareRequest{At: "2026-12-11T10:30:00Z"}); err == nil || !strings.Contains(err.Error(), "outside the logs") {
		t.Errorf("outside: %v", err)
	}
}

// Every kind's comparison runs on its sample logs, its figures are what its
// alert rules would count, and a list's row counts what a click on it shows.
func TestBoardCompareOnSamples(t *testing.T) {
	ctx := context.Background()
	for kind := range boardRules {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := boardSample(t, kind)
			name := e.tablesNow()[0].name
			var hi time.Time
			if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+name).Scan(&hi); err != nil {
				t.Fatal(err)
			}
			// The sample logs' own trouble starts at 14:05 of the last day.
			at := hi.UTC().Truncate(24 * time.Hour).Add(14*time.Hour + 5*time.Minute)
			c, err := e.DeployCompare(ctx, DeployCompareRequest{Table: name, At: at.Format(time.RFC3339), Window: 120})
			if err != nil {
				t.Fatal(err)
			}
			if c.Kind != kind || c.Unit != boardRules[kind].unit || len(c.Sides) != 2 || len(c.Figures) != len(boardRules[kind].plain()) || len(c.Lists) == 0 || c.Changed == nil {
				t.Fatalf("%+v", c)
			}
			after := c.Sides[1]
			from, to := after.From, after.To
			if after.Requests == 0 || (after.P95 != nil) != (boardTimes[kind].sql != "") {
				t.Errorf("after: %+v", after)
			}
			for _, f := range c.Figures {
				of, hits := AlertRule{Kind: kind, Metric: f.Key}.boardCols()
				var n, m int64
				if err := e.db.QueryRowContext(ctx, "SELECT "+of+", "+hits+" FROM "+name+" WHERE time >= "+tsLiteral(at)+" AND time < "+tsLiteral(at.Add(2*time.Hour))).Scan(&n, &m); err != nil {
					t.Fatal(err)
				}
				if f.After != (CompareCount{N: m, Of: n}) || f.Name == "" || f.Of == "" {
					t.Errorf("%+v, want %d of %d", f, m, n)
				}
			}
			for _, l := range c.Lists {
				res := l.Panel.Result
				if len(res.Rows) == 0 || len(res.Rows) > compareListRows {
					t.Errorf("%s: %d rows", l.Title, len(res.Rows))
					continue
				}
				again, err := e.Query(ctx, l.Panel.SQL, 100, "")
				if err != nil || fmt.Sprint(again.Rows) != fmt.Sprint(res.Rows) {
					t.Errorf("%s: its SQL run again: %v", l.Title, err)
				}
				// As a click on the row sets the filter.
				var f DashboardFilter
				raw, _ := json.Marshal(map[string]string{l.Filter: fmt.Sprint(res.Rows[0][0])})
				if err := json.Unmarshal(raw, &f); err != nil {
					t.Fatal(err)
				}
				sc, err := e.scope(ctx, DashboardRequest{Table: name, From: from, To: to, Filter: f})
				if err != nil {
					t.Fatalf("%s: %s: %v", l.Title, raw, err)
				}
				var n int64
				if err := e.db.QueryRowContext(ctx, "SELECT "+countOf(kind)+" FROM "+name+" WHERE "+strings.Join(append([]string{"time >= " + tsLiteral(at), "time < " + tsLiteral(at.Add(2*time.Hour))}, sc.conds...), " AND ")).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if got := col(t, res, 0, c.Unit+" after"); got != fmt.Sprint(n) {
					t.Errorf("%s: %s says %s, the board %d", l.Title, raw, got, n)
				}
			}
		})
	}
}

func TestBoardCompareCloudWatch(t *testing.T) {
	const fn, st = "/aws/lambda/checkout", "2026/12/21/[$LATEST]abc"
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	var lines []string
	n := 0
	for m := range 60 {
		at := cwT0.Add(time.Duration(m) * time.Minute)
		add := func(s int, msg string) {
			lines = append(lines, cwEvent(t, at.Add(time.Duration(s)*time.Second), fn, st, msg))
		}
		for k := range 2 {
			n++
			ms := 100
			if m >= 30 {
				ms = 900
			}
			add(k, fmt.Sprintf("REPORT RequestId: %s\tDuration: %d.00 ms\tBilled Duration: 1000 ms\tMemory Size: 1024 MB\tMax Memory Used: 512 MB\t", id(n), ms))
		}
		if m%10 == 5 {
			add(10, "2026-12-21T05:00:00.000Z\t"+id(n)+"\tERROR\tcard declined for order "+fmt.Sprint(m))
		}
		if m >= 30 && m%2 == 0 {
			add(20, "2026-12-21T05:00:00.000Z\t"+id(n)+"\tERROR\tcannot connect: postgres://app:hunter2@db/shop")
		}
	}
	e := cwFixture(t, Options{}, lines...)
	c, err := e.DeployCompare(context.Background(), DeployCompareRequest{At: "2026-12-21T05:30:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Verdict != "worse" || c.Headline != "Worse after: more errors, slower Lambda runs and 1 new error message" || c.LatChange != 1 || c.TimeName != "Lambda duration" {
		t.Errorf("%s: %s (%s)", c.Verdict, c.Headline, c.TimeName)
	}
	want := strings.Join([]string{
		"Events: 63 before, 78 after.",
		"Errors: 4.8% of events before (3 of 63), 23.1% after (18 of 78), most in `/aws/lambda/checkout`.",
		"p95 Lambda duration: 100 ms before, 900 ms after.",
		"1 error message: `cannot connect: postgres://app:{secret}@db/shop` (15 in `/aws/lambda/checkout`), in no earlier log line.",
	}, "\n")
	if got := strings.Join(c.Findings, "\n"); got != want {
		t.Errorf("findings:\n%s\nwant\n%s", got, want)
	}
	if got := listRow(t, c.Lists[1], 0); c.Lists[1].Title != "Functions" || got != "checkout more errors, slower 63 78 4.8 23.1 100 900" {
		t.Errorf("functions: %s", got)
	}
	// Errors of another function's aren't this one's.
	c, err = e.DeployCompare(context.Background(), DeployCompareRequest{At: "2026-12-21T05:30:00Z", Filter: DashboardFilter{Function: "other", Level: "ERROR"}})
	if err != nil || c.Verdict != "unknown" || len(c.Findings) != 1 {
		t.Errorf("another function: %v %+v", err, c)
	}
}

func TestBoardCompareCloudTrail(t *testing.T) {
	var recs []map[string]any
	for m := range 60 {
		recs = append(recs, trailRec(m, "Mon/collector", "ec2", "DescribeInstances", "10.0.0.5", true, nil),
			trailRec(m, "Mon/collector", "ec2", "DescribeVolumes", "10.0.0.5", true, nil))
	}
	const bad = "203.0.113.50"
	recs = append(recs,
		// Made before as well, so not told of.
		trailRec(10, "alice", "iam", "CreateAccessKey", bad, false, map[string]any{"requestParameters": map[string]any{"userName": "carol"}}),
		trailRec(40, "alice", "iam", "CreateAccessKey", bad, false, map[string]any{"requestParameters": map[string]any{"userName": "carol"}}),
		trailRec(41, "alice", "cloudtrail", "StopLogging", bad, false, map[string]any{"requestParameters": map[string]any{"name": "main"}}))
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/111111111111/CloudTrail/us-east-1/2026/12/01/111111111111_CloudTrail_us-east-1_20261201T1100Z_a.json.gz"), trailDoc(t, recs...))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := e.DeployCompare(context.Background(), DeployCompareRequest{At: "2026-12-01T10:30:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.Findings, "\n")
	if c.Verdict != "same" || c.Headline != "No clear change after" || !strings.Contains(got, "StopLogging") || strings.Contains(got, "CreateAccessKey") || !strings.Contains(got, "1 call: ") || !strings.Contains(got, "worth a look and not made in the time before.") {
		t.Errorf("%s: %s\n%s", c.Verdict, c.Headline, got)
	}
	c, err = e.DeployCompare(context.Background(), DeployCompareRequest{At: "2026-12-01T10:30:00Z", Filter: DashboardFilter{Service: "ec2"}})
	if err != nil || strings.Contains(strings.Join(c.Findings, "\n"), "StopLogging") || c.Sides[1].Requests != 60 {
		t.Errorf("of another service: %v %+v", err, c)
	}
}

func TestBoardVerdicts(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	none := DeployComparison{Unit: "requests", Sides: []DeploySide{{}, {Requests: 60}}, Figures: []CompareFigure{{Name: "blocked requests", Of: "requests", m: &boardMetric{}, After: CompareCount{60, 60}}}}
	none.judgeBoard(30*time.Minute, 30*time.Minute, "", nil, nil)
	if got := strings.Join(none.Findings, " "); got != "Requests: 0 before, 60 after. Blocked requests: no requests before, 100.0% after (60 of 60)." || none.Headline != "Changed after: far more requests" {
		t.Errorf("%s / %s", none.Headline, got)
	}
	type fig struct {
		name       string
		bad        bool
		n, of      int64 // before
		n2, of2    int64
		wantChange int
	}
	const m30 = 30 * time.Minute
	for _, c := range []struct {
		name     string
		na, nb   int64
		pa, pb   *float64
		after    time.Duration
		figs     []fig
		verdict  string
		headline string
	}{
		{"nothing before or after", 0, 0, nil, nil, m30, nil, "unknown", "Too few events to tell"},
		{"few", 49, 400, nil, nil, m30 * 10, nil, "unknown", "Too few events to tell"},
		{"they start", 3, 900, nil, nil, m30, []fig{{"errors", true, 0, 3, 90, 900, 0}}, "changed", "Changed after: far more events"},
		{"they stop", 900, 0, nil, nil, m30, []fig{{"errors", true, 90, 900, 0, 0, 0}}, "changed", "Changed after: far fewer events"},
		{"no change", 1000, 1010, f(0.1), f(0.105), m30, []fig{{"errors", true, 20, 1000, 26, 1010, 0}}, "same", "No clear change after"},
		{"twice as long after", 1000, 2000, nil, nil, 2 * m30, []fig{{"errors", true, 20, 1000, 40, 2000, 0}}, "same", "No clear change after"},
		{"debug lines", 1000, 4000, nil, nil, m30, []fig{{"errors", true, 100, 1000, 100, 4000, 0}}, "changed", "Changed after: far more events"},
		{"half the traffic, as many failures", 1000, 450, nil, nil, m30, []fig{{"errors", true, 40, 1000, 40, 450, 0}}, "changed", "Changed after: far fewer events"},
		{"better", 1000, 1000, f(0.9), f(0.3), m30, []fig{{"errors", true, 100, 1000, 20, 1000, -1}}, "better", "Better after: fewer errors and faster runs"},
		{"a bit of each", 1000, 1000, f(0.1), f(0.9), m30, []fig{{"errors", true, 100, 1000, 20, 1000, -1}, {"timeouts", true, 0, 1000, 20, 1000, 1}, {"blocked events", false, 0, 1000, 90, 1000, 1}},
			"worse", "Worse after: more timeouts and slower runs (but fewer errors; also more blocked events)"},
		{"a rule taken away", 1000, 1000, nil, nil, m30, []fig{{"blocked events", false, 90, 1000, 0, 1000, -1}}, "changed", "Changed after: fewer blocked events"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := DeployComparison{Unit: "events", TimeName: "run", Sides: []DeploySide{
				{Requests: c.na, Timed: c.na, P95: c.pa}, {Requests: c.nb, Timed: c.nb, P95: c.pb}}}
			for _, x := range c.figs {
				d.Figures = append(d.Figures, CompareFigure{Name: x.name, Of: "events", Bad: x.bad, m: &boardMetric{},
					Before: CompareCount{x.n, x.of}, After: CompareCount{x.n2, x.of2}})
			}
			d.judgeBoard(m30, c.after, "runs", nil, nil)
			if d.Verdict != c.verdict || d.Headline != c.headline {
				t.Errorf("%s: %s", d.Verdict, d.Headline)
			}
			for i, x := range c.figs {
				if d.Figures[i].Change != x.wantChange {
					t.Errorf("%s: %d", x.name, d.Figures[i].Change)
				}
			}
			if len(d.Findings) == 0 {
				t.Error("no findings")
			}
		})
	}
}
