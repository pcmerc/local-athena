package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseSLOPart(t *testing.T) {
	for in, want := range map[string]struct {
		text, name, of string
		filter         DashboardFilter
	}{
		"cloudwatch function=checkout availability=99%":            {"cloudwatch function=checkout availability=99%/30d", "cloudwatch function checkout availability 99%", "function checkout", DashboardFilter{Function: "checkout"}},
		"NLB  Group=net/api/50dc   latency = p95<100ms /7d":        {"nlb group=net/api/50dc latency=p95<100ms/7d", "nlb load balancer net/api/50dc latency p95 < 100 ms", "load balancer net/api/50dc", DashboardFilter{Group: "net/api/50dc"}},
		"group=app/web/50dc availability=99.9%":                    {"group=app/web/50dc availability=99.9%/30d", "app/web/50dc availability 99.9%", "app/web/50dc", DashboardFilter{Group: "app/web/50dc"}},
		"/checkout source=prod latency=p95<500ms":                  {"/checkout source=prod latency=p95<500ms/30d", "/checkout source prod latency p95 < 500 ms", "source prod", DashboardFilter{Source: "prod"}},
		`cloudtrail region=us-east-1 service=iam availability=99%`: {"cloudtrail region=us-east-1 service=iam availability=99%/30d", "cloudtrail region us-east-1, service iam availability 99%", "region us-east-1, service iam", DashboardFilter{Region: "us-east-1", Service: "iam"}},
		`cloudwatch group="/my logs/a=b" availability=99%`:         {`cloudwatch group="/my logs/a=b" availability=99%/30d`, `cloudwatch log group "/my logs/a=b" availability 99%`, `log group "/my logs/a=b"`, DashboardFilter{Group: "/my logs/a=b"}},
		"resolver group=vpc-1 availability=99%":                    {"resolver group=vpc-1 availability=99%/30d", "resolver VPC vpc-1 availability 99%", "VPC vpc-1", DashboardFilter{Group: "vpc-1"}},
		"alb-health target_group=api availability=99%":             {"alb-health target_group=api availability=99%/30d", "alb-health target group api availability 99%", "target group api", DashboardFilter{TargetGroup: "api"}},
	} {
		o, err := ParseSLO(in)
		if err != nil || o.Text != want.text || o.Name != want.name || o.For != want.of || o.Filter != want.filter {
			t.Errorf("%q: %+v, %v", in, o, err)
			continue
		}
		if again, err := ParseSLO(o.Text); err != nil || again != o {
			t.Errorf("%q read back: %+v %v", o.Text, again, err)
		}
	}
	for in, want := range map[string]string{
		"nlb function=checkout availability=99%":                      "an objective can't be for one function: for nlb logs it can be for one group, source, listener, port, host",
		"function=checkout availability=99%":                          "for HTTP logs it can be for one group, source",
		"status=5xx availability=99%":                                 "can't be for one status",
		"cloudtrail actor=alice availability=99%":                     "can't be for one actor",
		"cloudwatch action=error availability=99%":                    "can't be for one action",
		"cloudwatch function=checkout":                                "write it as",
		"cloudwatch function= availability=99%":                       "write it as",
		`cloudwatch function="" availability=99%`:                     "say which function",
		`cloudwatch function=" " availability=99%`:                    "say which function",
		`cloudwatch function=a function=b availability=9%`:            "function is given twice",
		"nlb port=443x availability=99%":                              "a port number",
		"nlb port=70000 availability=99%":                             "a port number",
		"cloudwatch function=\"a\x1bb\" availability=99%":             "control characters",
		"nlb group=" + strings.Repeat("a", 600) + " availability=99%": "at most 512 bytes",
		"group=a /checkout availability=99%":                          "write it as",
	} {
		if o, err := ParseSLO(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.80q: %+v, %v; want %q", in, o, err, want)
		}
	}
	// Each part has its word, and is a filter the dashboard knows.
	for _, k := range sloParts {
		var f DashboardFilter
		f.setPart(k, "1")
		if f.partValue(k) != "1" || !reflect.DeepEqual(f.Set(), map[string]string{k: "1"}) {
			t.Errorf("%s isn't set: %v", k, f.Set())
		}
	}
	for kind := range boardSLOs {
		for _, k := range partsFor(kind) {
			if n := partName(kind, k); n == "" || strings.Contains(n, "_") {
				t.Errorf("%s: %s is called %q", kind, k, n)
			}
		}
	}
}

// One load balancer's objective counts its own requests, in the budget, the
// burn alerts and the replay, whatever the others do.
func TestSLOPart(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	const evil = "app/it's/{route}?" // in SQL, a quote; and what else a query might read
	dir := t.TempDir()
	var lines []string
	for i := range 720 { // two hours, ten seconds apart, of each
		at := base.Add(time.Duration(i) * 10 * time.Second)
		st := 200
		if i >= 660 {
			st = 502
		}
		ok := albLine(at, 200, "10.0.0.1:80", "/checkout", 0.1)
		lines = append(lines, ok, strings.Replace(albLine(at, st, "10.0.0.1:80", "/checkout", 0.1), "app/lb-a/1", evil, 1))
	}
	if !strings.Contains(lines[1], evil) {
		t.Fatalf("the fixture names no second load balancer: %s", lines[1])
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	var o Options
	o.Source = dir
	for _, s := range []string{"availability=99%", "group=app/lb-a/1 availability=99%", `group="` + evil + `" availability=99%`, `/checkout group=` + evil + ` latency=p99<50ms`, "group=app/none/1 availability=99%"} {
		o.SLOs = append(o.SLOs, mustSLO(t, s))
	}
	o.Alerts = BurnRules(o.SLOs)
	var got []AlertChange
	o.OnAlert = func(c AlertChange) { got = append(got, c) }
	e := open(t, o)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	sts, err := e.SLOs(ctx, "alb_logs")
	if err != nil || len(sts) != 5 {
		t.Fatalf("%v %+v", err, sts)
	}
	for i, want := range []string{"60 of 1440", "0 of 720", "60 of 720", "720 of 720", "0 of 0"} {
		if s := fmt.Sprintf("%d of %d", sts[i].Bad, sts[i].Requests); s != want {
			t.Errorf("%s: %s bad, want %s", sts[i].Text, s, want)
		}
	}
	var fired []string
	for _, c := range got {
		fired = append(fired, c.Rule)
		if c.Rule == evil+" availability 99% fast burn" {
			if c.About != (DashboardFilter{Group: evil}) || !strings.Contains(c.Message, "requests of "+evil+" with a 5xx in the newest 1 h of logs") {
				t.Errorf("%+v", c)
			}
		}
	}
	all := strings.Join(fired, "\n")
	if !strings.Contains(all, evil+" availability 99% fast burn") || strings.Contains(all, "my-lb") || strings.Contains(all, "app/none") {
		t.Errorf("fired:\n%s", all)
	}

	// The replay counts the same.
	res, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
	if err != nil || len(res) != 10 {
		t.Fatalf("%v %+v", err, res)
	}
	for _, r := range res {
		if strings.HasSuffix(r.Rule, " slow burn") {
			continue // two hours of logs are too few for it
		}
		if r.Error != "" {
			t.Errorf("%s: %s", r.Rule, r.Error)
		}
		if live := strings.Contains("\n"+all+"\n", "\n"+r.Rule+"\n"); live != (r.Fired > 0) {
			t.Errorf("%s: fired %d times in the replay, live: %v", r.Rule, r.Fired, live)
		}
	}

	o.SLOs, o.Alerts = []SLO{mustSLO(t, "source=nosuch availability=99%")}, nil
	if e, err := Open(o); err == nil || !strings.Contains(err.Error(), `--slo "source=nosuch availability=99%/30d": no source "nosuch"`) {
		if e != nil {
			e.Close()
		}
		t.Errorf("a source there isn't: %v", err)
	}
}

// One Lambda function's failures don't spend another's budget.
func TestLambdaSLOPart(t *testing.T) {
	ctx := context.Background()
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	var lines []string
	for f, fn := range []string{"checkout", "thumbs"} {
		for i := range 60 {
			at := cwT0.Add(time.Duration(i) * 10 * time.Second)
			lines = append(lines, cwEvent(t, at, "/aws/lambda/"+fn, "s", fmt.Sprintf("REPORT RequestId: %s\tDuration: 100.00 ms\tBilled Duration: 100 ms\tMemory Size: 128 MB\tMax Memory Used: 60 MB\t", id(1000*f+i))))
			if fn == "thumbs" && i%2 == 0 {
				lines = append(lines, cwEvent(t, at, "/aws/lambda/"+fn, "s", "2026-12-21T05:00:01.000Z "+id(1000*f+i)+" Task timed out after 3.00 seconds"))
			}
		}
	}
	o := Options{SLOs: []SLO{mustSLO(t, "cloudwatch availability=99%"), mustSLO(t, "cloudwatch function=checkout availability=99%"), mustSLO(t, "cloudwatch group=/aws/lambda/thumbs availability=99%")}}
	e := cwFixture(t, o, lines...)
	sts, err := e.SLOs(ctx, "")
	if err != nil || len(sts) != 3 {
		t.Fatalf("%v %+v", err, sts)
	}
	for i, want := range []string{"30 of 120 exhausted", "0 of 60 ok", "30 of 60 exhausted"} {
		st := sts[i]
		if s := fmt.Sprintf("%d of %d %s", st.Bad, st.Requests, st.State); strings.Replace(s, "fast burn", "exhausted", 1) != want {
			t.Errorf("%s: %s, want %s", st.Text, s, want)
		}
	}
	// In one replay, each objective has its own counts.
	ms, err := (&btRun{e: e, t: e.tablesNow()[0], rules: BurnRules(o.SLOs), first: cwT0, from: cwT0, to: cwT0.Add(time.Hour), series: map[DashboardFilter]*minuteSeries{}}).minutes(ctx, DashboardFilter{Function: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"120 30", "60 0", "60 30"} {
		of, hits := ms.boardOf[o.SLOs[i].Text], ms.boardHits[o.SLOs[i].Text]
		if s := fmt.Sprint(of[len(of)-1], hits[len(hits)-1]); s != want {
			t.Errorf("%s replayed: %s, want %s", o.SLOs[i].Text, s, want)
		}
	}
}

// An objective for one load balancer is for the table it is in, not for each
// table of HTTP logs; and what fires resolves where it fired.
func TestSLOPartTables(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dir, other := t.TempDir(), t.TempDir()
	alb := func(name, lb string, from, status int) {
		t.Helper()
		var lines []string
		for i := range 360 {
			lines = append(lines, strings.Replace(albLine(base.Add(time.Duration(from+i)*10*time.Second), status, "10.0.0.1:80", "/a", 0.1), "app/lb-a/1", lb, 1))
		}
		writeGz(t, filepath.Join(dir, name), lines...)
	}
	alb("a.log.gz", "app/one/1", 0, 200)
	var web []string
	for i := range 360 {
		web = append(web, fmt.Sprintf(`10.0.0.9 - - [%s] "GET /b HTTP/1.1" 200 100 "-" "curl/8"`, base.Add(time.Duration(i)*10*time.Second).Format("02/Jan/2006:15:04:05 -0700")))
	}
	writeGz(t, filepath.Join(dir, "access.log.gz"), web...)
	writeGz(t, filepath.Join(other, "access.log.gz"), web[0])
	const src = "prod"

	o := Options{Sources: []Source{{Path: dir, Name: src}, {Path: other, Name: "other"}}}
	for _, s := range []string{"availability=99%", "group=app/one/1 availability=99%", "group=app/two/2 availability=99%", "source=" + src + " availability=99%"} {
		o.SLOs = append(o.SLOs, mustSLO(t, s))
	}
	o.Alerts = BurnRules(o.SLOs)
	var changes []string
	o.OnAlert = func(c AlertChange) { changes = append(changes, fmt.Sprint(c.Rule, " on ", c.Table, " ", c.Firing)) }
	e := open(t, o)
	where := func() (slos, alerts, tests string) {
		t.Helper()
		sts, err := e.SLOs(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		of := map[string][]string{}
		for _, s := range sts {
			of[s.For] = append(of[s.For], fmt.Sprint(s.Table, " ", s.Requests))
		}
		as := map[string][]string{}
		for _, a := range e.Alerts() {
			if name, ok := strings.CutSuffix(a.Rule, " availability 99% fast burn"); ok {
				as[name] = append(as[name], a.Table)
			}
		}
		bts, err := e.Backtest(ctx, o.Alerts, BacktestOptions{})
		if err != nil {
			t.Fatal(err)
		}
		bs := map[string][]string{}
		for _, b := range bts {
			if name, ok := strings.CutSuffix(b.Rule, " availability 99% fast burn"); ok {
				bs[name] = append(bs[name], b.Table)
			}
		}
		return fmt.Sprint(of), fmt.Sprint(as), fmt.Sprint(bs)
	}
	check := func(when, slos, tables string) {
		t.Helper()
		s, a, b := where()
		if s != slos || a != tables || b != tables {
			t.Errorf("%s:\nobjectives %s\nwant       %s\nalerts     %s\nreplayed   %s\nwant       %s", when, s, slos, a, b, tables)
		}
	}
	load := func() {
		t.Helper()
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
	}
	load()
	first := e.Table() // says so for a load balancer that is nowhere
	in := "source " + src
	check("at first", fmt.Sprintf("map[:[alb_logs 360 web_logs 361] app/one/1:[alb_logs 360] app/two/2:[%s 0] %s:[alb_logs 360 web_logs 360]]", first, in),
		fmt.Sprintf("map[app/one/1:[alb_logs] app/two/2:[%s] %s:[alb_logs web_logs]]", first, in))
	if sts, err := e.SLOs(ctx, "web_logs"); err != nil || len(sts) != 2 {
		t.Errorf("on the other table: %v %+v", err, sts)
	}
	// Asked for by name, a table is tested whatever is in it.
	if bts, err := e.Backtest(ctx, BurnRules(o.SLOs[1:2]), BacktestOptions{Table: "web_logs"}); err != nil || len(bts) != 2 {
		t.Errorf("a table by name: %v %+v", err, bts)
	}

	// It comes with a later load, failing, and fires there.
	alb("b.log.gz", "app/two/2", 360, 502)
	load()
	check("when it is there", fmt.Sprintf("map[:[alb_logs 720 web_logs 361] app/one/1:[alb_logs 360] app/two/2:[alb_logs 360] %s:[alb_logs 720 web_logs 360]]", in),
		fmt.Sprintf("map[app/one/1:[alb_logs] app/two/2:[alb_logs] %s:[alb_logs web_logs]]", in))
	if all := strings.Join(changes, "\n"); !strings.Contains(all, "app/two/2 availability 99% fast burn on alb_logs true") || strings.Contains(all, "app/one") || strings.Contains(all, "web_logs") {
		t.Errorf("fired:\n%s", all)
	}
}
