package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseAlertPart(t *testing.T) {
	for in, want := range map[string]struct {
		text, of string
		about    DashboardFilter
	}{
		"cloudwatch function=checkout errors>5%":         {"cloudwatch function=checkout errors>5%", "function checkout", DashboardFilter{Function: "checkout"}},
		"NLB  Group=net/api/50dc   failed > 5 % / 5m":    {"nlb group=net/api/50dc failed>5%/5m", "load balancer net/api/50dc", DashboardFilter{Group: "net/api/50dc"}},
		"group=app/web/50dc 5xx>1%":                      {"group=app/web/50dc 5xx>1%", "app/web/50dc", DashboardFilter{Group: "app/web/50dc"}},
		"/checkout source=prod p95>800ms/10m":            {"/checkout source=prod p95>800ms/10m", "source prod", DashboardFilter{Path: "/checkout", Source: "prod"}},
		"source=prod stale>20m":                          {"source=prod stale>20m", "source prod", DashboardFilter{Source: "prod"}},
		"group=app/web/50dc cost>2/h":                    {"group=app/web/50dc cost>2/h", "app/web/50dc", DashboardFilter{Group: "app/web/50dc"}},
		"group=app/web/50dc anomaly:p95/30m":             {"group=app/web/50dc anomaly:p95/30m", "app/web/50dc", DashboardFilter{Group: "app/web/50dc"}},
		"source=prod logins>50/5m":                       {"source=prod logins>50", "source prod", DashboardFilter{Source: "prod"}},
		"cloudtrail region=us-east-1 service=iam root>0": {"cloudtrail region=us-east-1 service=iam root>0", "region us-east-1, service iam", DashboardFilter{Region: "us-east-1", Service: "iam"}},
		"cloudtrail service=iam findings/2h":             {"cloudtrail service=iam findings/2h", "service iam", DashboardFilter{Service: "iam"}},
		`cloudwatch group="/my logs/a,b" newerrors`:      {`cloudwatch group="/my logs/a,b" newerrors`, `log group "/my logs/a,b"`, DashboardFilter{Group: "/my logs/a,b"}},
		"cloudwatch function=checkout anomaly":           {"cloudwatch function=checkout anomaly", "function checkout", DashboardFilter{Function: "checkout"}},
		"cloudwatch function=checkout stale>1h":          {"cloudwatch function=checkout stale>1h", "function checkout", DashboardFilter{Function: "checkout"}},
		"vpc group=vpc-1 rejected>20%":                   {"vpc group=vpc-1 rejected>20%", "flow log vpc-1", DashboardFilter{Group: "vpc-1"}},
	} {
		r, err := ParseAlertRule(in)
		if err != nil || r.Text != want.text || r.For != want.of || r.about() != want.about {
			t.Errorf("%q: %+v, %v", in, r, err)
			continue
		}
		if again, err := ParseAlertRule(r.Text); err != nil || again != r {
			t.Errorf("%q read back: %+v %v", r.Text, again, err)
		}
	}
	for in, want := range map[string]string{
		"nlb function=checkout failed>5%":         "a rule can't be for one function: for nlb logs it can be for one group, source, listener, port, host",
		"function=checkout errors>5%":             "for HTTP logs it can be for one group, source",
		"status=5xx requests>5":                   "can't be for one status",
		"cloudtrail actor=alice denied>5":         "can't be for one actor",
		"client_ip=10.0.0.1 requests>5":           "can't be for one client_ip",
		"cloudwatch function=checkout":            "after cloudwatch, write a rule such as",
		`cloudwatch function="" errors>5`:         "say which function",
		"nlb port=443x failed>5%":                 "a port number",
		"group=a group=b 5xx>5%":                  "group is given twice",
		"group=a suspects":                        "suspects watches every client of a table; leave group=a out",
		"source=prod newpaths/1h":                 "newpaths watches every path of a table; leave source=prod out",
		"/a group=b stale>5m":                     "leave the route out",
		"/a group=b cost>5/h":                     "leave the route out",
		"cloudwatch group=/aws/lambda/a cost>1/h": "a cost rule takes no kind of log: cost>2/h watches every table with a cost estimate, this one's too if it has one; for one log group alone, group=/aws/lambda/a cost>1/h",
		"group=a 5xx>200%":                        "group=a: alert",
		"group=a errors>5%":                       "write the kind of log first",
		"cloudwatch function=\"a\x1bb\" errors>1": "control characters",
	} {
		if r, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", in, r, err, want)
		}
	}
	// What is tested is a rule or an objective, each with a part.
	e := &Engine{}
	for in, want := range map[string]string{"group=a 5xx>1%": "5xx", "group=a availability=99%": "burn", "cloudwatch function=latency errors>1%": "errors"} {
		if r, err := e.ParseBacktestRule(in); err != nil || r[0].Metric != want {
			t.Errorf("%q: %+v, %v", in, r, err)
		}
	}
}

// One load balancer's rules are measured on its own requests, live and in
// the replay, whatever the others do.
func TestAlertPart(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const good, bad, quiet = "app/lb-a/1", "app/it's/{route}{about}{t}?", "app/quiet/3"
	dir := t.TempDir()
	var lines []string
	add := func(lb string, at time.Time, status int, lat float64) {
		lines = append(lines, strings.Replace(albLine(at, status, "10.0.0.1:80", "/checkout", lat), "app/lb-a/1", lb, 1))
	}
	for d := range 4 {
		for i := range 600 { // half an hour, each three seconds
			at := base.Add(time.Duration(d)*24*time.Hour + time.Duration(i)*3*time.Second)
			add(good, at, 200, 0.05)
			if d == 3 && i >= 280 { // the last 16 minutes
				add(bad, at, 502, 2)
			} else {
				add(bad, at, 200, 0.05)
			}
			if i < 200 && i%10 == 0 {
				add(quiet, at, 200, 0.05)
			}
		}
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	o := Options{Source: dir}
	fires := map[string]string{ // rule → what it says, "" when it doesn't fire
		"5xx>60%/10m":                                "",
		"group=" + good + " 5xx>1%/10m":              "",
		"group=" + bad + " 5xx>60%/10m":              "200 of 200 requests of " + bad + " in the newest 10 min of logs",
		"/checkout group=" + bad + " p95>1500ms/10m": "200 timed requests to /checkout of " + bad + " in the newest 10 min of logs",
		"/checkout group=" + good + " p95>100ms/10m": "",
		"/other group=" + bad + " requests>0/10m":    "",
		"group=" + quiet + " requests<1/10m":         "of " + quiet + " in the newest 10 min of logs",
		"group=" + bad + " anomaly:5xx":              "logs of " + bad + ", to 10:25 UTC, against",
		"group=" + good + " anomaly:5xx":             "",
		"group=app/none/1 5xx>1%":                    "",
		"group=" + bad + " cost>0.000001/h/10m":      "the load balancer the rule is for in the newest 10 min of logs",
		"group=app/none/1 cost>0.000001/h/10m":       "",
	}
	for r := range fires {
		o.Alerts = append(o.Alerts, mustRule(t, r))
	}
	o.Alerts = append(o.Alerts, mustRule(t, "stale>15m"), mustRule(t, "group="+quiet+" stale>15m"), mustRule(t, "group=app/none/1 stale>15m"))
	got := map[string]AlertChange{}
	o.OnAlert = func(c AlertChange) { got[c.Rule] = c }
	e := open(t, o)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for r, want := range fires {
		c, ok := got[r]
		if ok != (want != "") || !strings.Contains(c.Detail, want) {
			t.Errorf("%s: fired %v: %s; want %q", r, ok, c.Detail, want)
		}
	}
	for _, a := range e.Alerts() {
		if a.Error != "" {
			t.Errorf("%s: %s", a.Rule, a.Error)
		}
		if a.Rule == "group=app/none/1 5xx>1%" && a.Detail != "0 of 0 requests of app/none/1 in the newest 5 min of logs" ||
			a.Rule == "group=app/none/1 cost>0.000001/h/10m" && a.Detail != "no traffic of app/none/1 in the newest 10 min of logs" ||
			a.Rule == "group=app/none/1 stale>15m" && a.Detail != "no logs of app/none/1" {
			t.Errorf("%+v", a)
		}
	}
	// What isn't in the logs may be mistyped: said at the start.
	if u := e.Unmatched(ctx); len(u) != 3 || !strings.HasPrefix(strings.Join(u, ","), "group=app/none/1 ") {
		t.Errorf("unmatched: %v", u)
	}
	if c := got["group="+bad+" 5xx>60%/10m"]; c.About != (DashboardFilter{Group: bad}) {
		t.Errorf("what the alert links to: %+v", c.About)
	}
	// Its own newest entry: ten minutes in, on the last day.
	if c := got["group="+quiet+" stale>15m"]; c.Detail != "newest log entry of "+quiet+" at 2026-12-13 10:09:30 UTC" {
		t.Errorf("stale: %q", c.Detail)
	}

	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{From: base.Add(72 * time.Hour)})
	if err != nil || len(res) != len(o.Alerts) {
		t.Fatalf("%v %d", err, len(res))
	}
	for _, r := range res {
		if want, ok := fires[r.Rule]; ok && (r.Fired > 0) != (want != "") || r.Error != "" && r.Rule != "group=app/none/1 stale>15m" {
			t.Errorf("replayed %s: fired %d, live %q; %s", r.Rule, r.Fired, want, r.Error)
		}
		switch r.Rule {
		case "stale>15m":
			if r.Fired != 0 {
				t.Errorf("%+v", r)
			}
		case "group=" + quiet + " stale>15m":
			if r.Fired != 1 || r.Episodes[0].End != "" || r.Episodes[0].Start != "2026-12-13T10:24:30Z" || r.Episodes[0].Peak != "no new logs for 20 min" {
				t.Errorf("%+v", r)
			}
		case "group=app/none/1 stale>15m":
			if r.Error != "no logs of app/none/1 in that stretch" {
				t.Errorf("%+v", r)
			}
		}
	}

	if e, err := Open(Options{Source: dir, Alerts: []AlertRule{mustRule(t, "source=nosuch 5xx>1%")}}); err == nil || !strings.Contains(err.Error(), `--alert "source=nosuch 5xx>1%": no source "nosuch"`) {
		if e != nil {
			e.Close()
		}
		t.Errorf("a source there isn't: %v", err)
	}
	if _, err := e.ParseBacktestRule("source=nosuch 5xx>1%"); err == nil || !strings.Contains(err.Error(), "no source") {
		t.Errorf("a test of a source there isn't: %v", err)
	}
}

// One Lambda function's rules count its own events, time its own
// invocations, and tell of the errors new to it.
func TestBoardAlertPart(t *testing.T) {
	ctx := context.Background()
	var lines []string
	n := 0
	run := func(fn string, at time.Time, ms float64, msg string) {
		n++
		id := fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n)
		if msg != "" {
			lines = append(lines, cwEvent(t, at, "/aws/lambda/"+fn, "s", "[ERROR]\t2026-12-21T05:00:01.000Z\t"+id+"\t"+msg))
		}
		lines = append(lines, cwEvent(t, at, "/aws/lambda/"+fn, "s", fmt.Sprintf("REPORT RequestId: %s\tDuration: %.2f ms\tBilled Duration: 100 ms\tMemory Size: 128 MB\tMax Memory Used: 60 MB\t", id, ms)))
	}
	for i := range 720 { // two hours, ten seconds apart, of each
		at := cwT0.Add(time.Duration(i) * 10 * time.Second)
		msg, ms := "", 100.0
		if i%2 == 0 {
			msg = "ConnectionError: the pool is empty"
		}
		run("thumbs", at, 5000, msg)
		if msg = ""; i >= 660 { // the last ten minutes
			ms = 9000
			msg = "ConnectionError: the pool is empty"
		}
		run("checkout", at, ms, msg)
	}
	o := Options{}
	fires := map[string]string{
		"cloudwatch errors>45%/5m":                          "",
		"cloudwatch function=checkout errors>45%/5m":        "30 of 60 events of function checkout in the newest 5 min of logs",
		"cloudwatch function=thumbs errors>45%/5m":          "",
		"cloudwatch function=checkout p95>8s/5m":            "30 Lambda invocations of function checkout in the newest 5 min of logs",
		"cloudwatch function=thumbs p95>8s/5m":              "",
		"cloudwatch newerrors/30m":                          "",
		"cloudwatch function=checkout newerrors/30m":        "1 error of function checkout in the newest 30 min of logs that none of its earlier log lines has",
		"cloudwatch function=thumbs newerrors/30m":          "",
		"cloudwatch group=/aws/lambda/checkout events>0/5m": "of log group /aws/lambda/checkout in the newest 5 min of logs",
		"cloudwatch function=none events>0/5m":              "",
		"cloudwatch function=none newerrors":                "",
	}
	for r := range fires {
		o.Alerts = append(o.Alerts, mustRule(t, r))
	}
	got := map[string]AlertChange{}
	o.OnAlert = func(c AlertChange) { got[c.Rule] = c }
	e := cwFixture(t, o, lines...)
	for r, want := range fires {
		c, ok := got[r]
		if ok != (want != "") || !strings.Contains(c.Detail, want) || strings.Contains(c.Detail, "most in") {
			t.Errorf("%s: fired %v: %s; want %q", r, ok, c.Detail, want)
		}
	}
	for _, a := range e.Alerts() {
		if a.Error != "" || a.Rule == "cloudwatch function=none newerrors" && a.Detail != "no logs of function none" {
			t.Errorf("%+v", a)
		}
	}
	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
	if err != nil || len(res) != len(o.Alerts) {
		t.Fatalf("%v %d", err, len(res))
	}
	for _, r := range res {
		if (r.Fired > 0) != (fires[r.Rule] != "") || r.Error != "" && !strings.Contains(r.Rule, "function=none") {
			t.Errorf("replayed %s: fired %d, live %q; %s %+v", r.Rule, r.Fired, fires[r.Rule], r.Error, r.Episodes)
		}
	}
}

// A board's anomaly rule for one part has that part's own normal range, and
// a findings rule its own calls.
func TestBoardAnomalyPart(t *testing.T) {
	ctx := context.Background()
	var lines []string
	for d := range 4 {
		for i := range 360 { // an hour, ten seconds apart, of each
			at := cwT0.Add(time.Duration(d)*24*time.Hour + time.Duration(i)*10*time.Second)
			for _, g := range []string{"/app/a", "/app/b"} {
				msg := "INFO all is well"
				if g == "/app/b" || d == 3 && i >= 240 {
					msg = "ERROR it broke"
				}
				lines = append(lines, cwEvent(t, at, g, "s", msg))
			}
		}
	}
	o := Options{Alerts: []AlertRule{mustRule(t, "cloudwatch group=/app/a anomaly:errors"), mustRule(t, "cloudwatch group=/app/b anomaly:errors")}}
	var fired []string
	o.OnAlert = func(c AlertChange) { fired = append(fired, c.Rule+": "+c.Detail) }
	e := cwFixture(t, o, lines...)
	if len(fired) != 1 || !strings.HasPrefix(fired[0], "cloudwatch group=/app/a anomaly:errors: the newest 15 min of logs of log group /app/a, to 05:55 UTC") || strings.Contains(fired[0], "most") {
		t.Errorf("fired: %q", fired)
	}
	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
	if err != nil || len(res) != 2 || res[0].Fired != 1 || res[1].Fired != 0 {
		t.Errorf("replayed: %v %+v", err, res)
	}
}

// A rule for one load balancer is checked on the table it is in; one for a
// source, on each it is in; and a cost rule finds its table too.
func TestAlertPartTables(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	var alb, web, cw []string
	for i := range 360 {
		at := base.Add(time.Duration(i) * 10 * time.Second)
		alb = append(alb, albLine(at, 200, "10.0.0.1:80", "/a", 0.1))
		web = append(web, fmt.Sprintf(`10.0.0.9 - - [%s] "GET /b HTTP/1.1" 200 100 "-" "curl/8"`, at.Format("02/Jan/2006:15:04:05 -0700")))
		cw = append(cw, cwEvent(t, at, "/app/a", "s", "INFO all is well"))
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), alb...)
	writeGz(t, filepath.Join(dir, "access.log.gz"), web...)
	writeGz(t, filepath.Join(dir, "2026/12/10", "x.cwlogs.jsonl.gz"), cw...)
	o := Options{Sources: []Source{{Path: dir, Name: "prod"}}}
	for _, r := range []string{"5xx>1%", "group=app/lb-a/1 5xx>1%", "source=prod 5xx>1%", "cost>2/h/30m", "group=/app/a cost>2/h/30m", "group=app/lb-a/1 cost>2/h/30m"} {
		o.Alerts = append(o.Alerts, mustRule(t, r))
	}
	e := open(t, o)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	live, replayed := map[string][]string{}, map[string][]string{}
	for _, a := range e.Alerts() {
		live[a.Rule] = append(live[a.Rule], a.Table)
	}
	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		replayed[r.Rule] = append(replayed[r.Rule], r.Table)
	}
	want := map[string]string{
		"5xx>1%":                        "[alb_logs web_logs]",
		"group=app/lb-a/1 5xx>1%":       "[alb_logs]",
		"source=prod 5xx>1%":            "[alb_logs web_logs]",
		"group=/app/a cost>2/h/30m":     "[cloudwatch_logs]",
		"group=app/lb-a/1 cost>2/h/30m": "[alb_logs]",
		"cost>2/h/30m":                  "[alb_logs cloudwatch_logs]",
	}
	for r, w := range want {
		slices.Sort(live[r])
		slices.Sort(replayed[r])
		if fmt.Sprint(live[r]) != w || fmt.Sprint(replayed[r]) != w {
			t.Errorf("%s: live %v, replayed %v, want %s", r, live[r], replayed[r], w)
		}
	}
}
