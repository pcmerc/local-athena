package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustSLO(t *testing.T, s string) SLO {
	t.Helper()
	o, err := ParseSLO(s)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestParseBoardSLO(t *testing.T) {
	for in, want := range map[string]string{
		"nlb availability=99.9%":            "nlb availability=99.9%/30d|nlb availability 99.9%|nlb|availability|99.9|0|30",
		"  NLB  Availability = 99.5% / 7d ": "nlb availability=99.5%/7d|nlb availability 99.5%|nlb|availability|99.5|0|7",
		"nlb latency=p95<100ms":             "nlb latency=p95<100ms/30d|nlb latency p95 < 100 ms|nlb|latency|95|0.1|30",
		"cloudwatch latency=99%<3s/7d":      "cloudwatch latency=99%<3s/7d|cloudwatch latency p99 < 3.00 s|cloudwatch|latency|99|3|7",
		"ALB-conn availability=99%":         "alb-conn availability=99%/30d|alb-conn availability 99%|alb-conn|availability|99|0|30",
	} {
		o, err := ParseSLO(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := fmt.Sprintf("%s|%s|%s|%s|%g|%g|%g", o.Text, o.Name, o.Logs, o.Kind, o.Target, o.Threshold, o.PeriodDays); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
		if again, err := ParseSLO(o.Text); err != nil || again != o {
			t.Errorf("%q read back: %+v %v", o.Text, again, err)
		}
	}
	for in, want := range map[string]string{
		"waf availability=99%":       "AWS WAF logs take no objective",
		"vpc availability=99%":       "use --alert 'vpc rejected>5%'",
		"netfw latency=p95<1s":       "take no objective",
		"resolver latency=p95<1s":    "have no times to hold to one: give resolver availability=99.9%",
		"cloudtrail latency=p95<1s":  "have no times",
		"nlb availability=100%":      "leaves no error budget",
		"nlb uptime=99%":             "the objectives are availability and latency",
		"nlb /checkout latency=9%":   "a route is for HTTP logs",
		"nlbs availability=99%":      "before it a kind of log other than HTTP (alb-conn, alb-health, cloudtrail, cloudwatch, nlb, resolver, tgw)",
		"nlb availability=99%'; --":  "write it as",
		"nlb":                        "write it as",
		"/checkout nlb availability": "write it as",
	} {
		if o, err := ParseSLO(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", in, o, err, want)
		}
	}
}

// Every kind with objectives has its words, and every kind its alert rules
// measure a time of has a time for them.
func TestBoardSLOsComplete(t *testing.T) {
	for kind, b := range boardSLOs {
		if boardRules[kind] == nil || b.unit == "" || b.bad == "" || b.good == "" || b.went == "" {
			t.Errorf("%s: a part is missing", kind)
		}
	}
	for kind, b := range boardRules {
		if tm, has := boardTimes[kind]; b.lat != "" && (!has || tm.sql != b.lat) {
			t.Errorf("%s: its rules go by %s, its objectives by %s", kind, b.lat, tm.sql)
		}
	}
}

// Every objective is SQL that runs on its kind's sample logs, live, on the
// dashboard and replayed, and a replay counts what a live check does.
func TestBoardSLOsOnSamples(t *testing.T) {
	ctx := context.Background()
	for kind := range boardSLOs {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := boardSample(t, kind)
			slos := []SLO{mustSLO(t, "availability=99%"), mustSLO(t, kind+" availability=99.9%")}
			if boardTimes[kind].sql != "" {
				slos = append(slos, mustSLO(t, kind+" latency=p90<10ms"))
			}
			e.opts.SLOs = slos
			sts, err := e.SLOs(ctx, "")
			if err != nil || len(sts) != len(slos)-1 {
				t.Fatalf("%v %+v", err, sts)
			}
			for _, st := range sts {
				if st.Logs != kind || st.Requests == 0 || st.Bad > st.Requests || st.Good == nil || st.Unit == "" || st.GoodIs == "" || len(st.Burn) != 4 {
					t.Errorf("%+v", st)
				}
			}
			name := e.tablesNow()[0].name
			dash, err := e.Dashboard(ctx, DashboardRequest{Table: name, Last: -1})
			if err != nil || len(dash.SLOs) != len(sts) || dash.SLOs[0].Bad != sts[0].Bad {
				t.Errorf("dashboard: %v %+v", err, dash)
			}
			e.opts.Alerts = BurnRules(slos)
			res, err := e.Backtest(ctx, e.opts.Alerts, BacktestOptions{})
			if err != nil || len(res) != 2*len(sts) {
				t.Fatalf("replayed: %v %+v", err, res)
			}
			for _, r := range res {
				if r.Error != "" {
					t.Errorf("%s: %s", r.Rule, r.Error)
				}
			}
		})
	}
}

// nlbSLOFixture is two days of connections every 30 seconds, then thirty
// failed handshakes in the last five minutes.
func nlbSLOFixture(t *testing.T, o Options) *Engine {
	t.Helper()
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var lines []string
	add := func(at time.Time, hs int64) {
		cipher, version := "TLS_AES_128_GCM_SHA256", "tlsv13"
		if hs < 0 {
			cipher, version = "-", "-"
		}
		lines = append(lines, nlbBoardLine(at, "net/front/aaa", "listener/1", "198.51.100.1", "10.0.0.1:443", 1000, hs, 1, 1, "-", cipher, version, "api.example.com"))
	}
	for i := range 5760 {
		hs := int64(5)
		if i%10 == 0 {
			hs = 150
		}
		add(base.Add(time.Duration(i)*30*time.Second), hs)
	}
	for j := range 30 {
		add(base.Add(47*time.Hour+55*time.Minute+time.Duration(j)*10*time.Second), -1)
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_net.front.aaa_20261210T0000Z_a.log.gz"), lines...)
	o.Source = dir
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBoardBurnAlerts(t *testing.T) {
	ctx := context.Background()
	var o Options
	for _, s := range []string{"nlb availability=99.9%", "nlb latency=p85<100ms", "availability=99.9%"} {
		o.SLOs = append(o.SLOs, mustSLO(t, s))
	}
	o.Alerts = BurnRules(o.SLOs)
	var got []string
	o.OnAlert = func(c AlertChange) { got = append(got, c.Message) }
	e := nlbSLOFixture(t, o)
	want := []string{
		"Alert nlb availability 99.9% fast burn: error budget burning 200x over 1 h, 750x over 5 min, over 14.4x (30 of 150 connections without a finished TLS handshake in the newest 1 h of logs) in nlb_logs",
		"Alert nlb availability 99.9% slow burn: error budget burning 40x over 6 h, 333x over 30 min, over 6x (30 of 750 connections without a finished TLS handshake in the newest 6 h of logs) in nlb_logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range e.Alerts() {
		if a.Rule == "nlb latency p85 < 100 ms slow burn" && (a.Firing || a.Detail != "72 of 720 TLS handshakes slower than 100 ms in the newest 6 h of logs") {
			t.Errorf("latency: %+v", a)
		}
	}
	// The HTTP objective has no logs here, and says so.
	if u := strings.Join(e.Unwatched(), ","); u != "availability 99.9% fast burn,availability 99.9% slow burn" {
		t.Errorf("unwatched: %s", u)
	}
	sts, err := e.SLOs(ctx, "nlb_logs")
	if err != nil || len(sts) != 2 {
		t.Fatalf("%v %+v", err, sts)
	}
	if a := sts[0]; a.Requests != 5790 || a.Bad != 30 || a.State != "fast burn" || a.Unit != "connections" || a.GoodIs != "finishing their TLS handshake" {
		t.Errorf("availability: %+v", a)
	}
	// The failed handshakes have no time, so latency doesn't count them.
	if l := sts[1]; l.Requests != 5760 || l.Bad != 576 || l.State != "ok" || l.Unit != "TLS handshakes" {
		t.Errorf("latency: %+v", l)
	}

	// Replayed, the fast burn fires once, near the end.
	rules, err := e.ParseBacktestRule("nlb availability=99.9%")
	if err != nil || len(rules) != 2 {
		t.Fatalf("%v %+v", err, rules)
	}
	res, err := e.Backtest(ctx, rules, BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r := res[0]; r.Fired != 1 || len(r.Episodes) != 1 || r.Episodes[0].Start != "2026-12-11T23:57:00Z" {
		t.Errorf("fast burn replayed: %+v", r)
	}
	if _, err := e.Backtest(ctx, BurnRules([]SLO{mustSLO(t, "resolver availability=99%")}), BacktestOptions{}); err == nil || !strings.Contains(err.Error(), "resolver rules are tested on Route 53 Resolver logs") {
		t.Errorf("no such logs: %v", err)
	}

	d, err := e.Digest(ctx, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(d.Lines(), "\n")
	for _, w := range []string{"Objective nlb availability 99.9% on nlb_logs: error budget spent", "Objective nlb latency p85 < 100 ms on nlb_logs: 33% of the error budget left"} {
		if !strings.Contains(text, w) {
			t.Errorf("digest lacks %q:\n%s", w, text)
		}
	}
}

// What counts as a failed Lambda run: a timeout, a crash, and what a
// function threw, as AWS's runtimes write each, once. What a function
// logged and went on from isn't one.
func TestLambdaSLO(t *testing.T) {
	const fn, st = "/aws/lambda/checkout", "2026/12/21/[$LATEST]abc"
	id := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	at := func(s int) time.Time { return cwT0.Add(time.Duration(s) * time.Second) }
	var lines []string
	add := func(s int, msg string) { lines = append(lines, cwEvent(t, at(s), fn, st, msg)) }
	for i := range 40 {
		add(i, fmt.Sprintf("REPORT RequestId: %s\tDuration: %d.00 ms\tBilled Duration: 1000 ms\tMemory Size: 1024 MB\tMax Memory Used: 512 MB\t", id(i), 100*(i+1)))
	}
	// Four failed:
	add(1, "2026-12-21T05:00:01.000Z "+id(1)+" Task timed out after 3.00 seconds")
	add(2, "RequestId: "+id(2)+" Error: Runtime exited with error: signal: killed")
	add(3, "[ERROR] KeyError: 'sku'\nTraceback (most recent call last):\n  File \"/var/task/app.py\", line 7, in handler")
	add(4, "2026-12-21T05:00:04.000Z\t"+id(4)+"\tERROR\tInvoke Error \t{\"errorType\":\"TypeError\",\"errorMessage\":\"x is not a function\"}")
	// And these didn't: errors a function logged, one with its traceback.
	add(5, "2026-12-21T05:00:05.000Z\t"+id(5)+"\tERROR\tcard declined, will retry")
	add(6, "[ERROR]\t2026-12-21T05:00:06.000Z\t"+id(6)+"\tretrying\nTraceback (most recent call last):\n  File \"/var/task/app.py\", line 9, in pay")
	add(7, "2026-12-21T05:00:07.000Z\t"+id(7)+"\tINFO\tthe last one said ERROR\tInvoke Error")
	// The JSON log format says it in the report itself.
	for i, status := range []string{"success", "error", "timeout", "failure"} {
		add(50+i, fmt.Sprintf(`{"time":"2026-12-21T05:01:00.000Z","type":"platform.report","record":{"requestId":"%s","metrics":{"durationMs":50,"billedDurationMs":50,"memorySizeMB":128,"maxMemoryUsedMB":60},"status":"%s"}}`, id(100+i), status))
	}
	add(60, `{"timestamp":"2026-12-21T05:01:00Z","level":"ERROR","errorMessage":"boom","errorType":"ValueError","requestId":"`+id(101)+`","stackTrace":[]}`)
	o := Options{SLOs: []SLO{mustSLO(t, "cloudwatch availability=99%"), mustSLO(t, "cloudwatch latency=p90<3s")}}
	e := cwFixture(t, o, lines...)
	sts, err := e.SLOs(context.Background(), "")
	if err != nil || len(sts) != 2 {
		t.Fatalf("%v %+v", err, sts)
	}
	if a := sts[0]; a.Requests != 44 || a.Bad != 7 || a.Unit != "Lambda runs" {
		t.Errorf("availability: %d of %d %s", a.Bad, a.Requests, a.Unit)
	}
	if l := sts[1]; l.Requests != 44 || l.Bad != 10 { // 3.1 to 4 s
		t.Errorf("latency: %d of %d", l.Bad, l.Requests)
	}
}

func TestResolverSLO(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var dns []string
	for i := range 30 {
		dns = append(dns, dnsLine(t0.Add(time.Duration(i)*time.Second), "www.example.com", "A", "NOERROR", "10.0.1.5", ""))
	}
	const block = `,"firewall_rule_group_id":"rslvr-frg-1","firewall_rule_action":"BLOCK","firewall_domain_list_id":"rslvr-fdl-1"`
	dns = append(dns,
		dnsLine(t0, "gone.example.com", "A", "NXDOMAIN", "10.0.1.5", ""),
		dnsLine(t0, "flaky.example.com", "A", "SERVFAIL", "10.0.1.5", ""),
		dnsLine(t0, "no.example.com", "A", "REFUSED", "10.0.1.5", ""),
		dnsLine(t0, "bad.example.net", "A", "SERVFAIL", "10.0.1.5", block),
		dnsLine(t0, "bad.example.net", "A", "NODATA", "10.0.1.5", block),
	)
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcdnsquerylogs/vpc-1/2026/12/01/1_vpcdnsquerylogs_vpc-1_20261201T1000Z_a.log.gz"), dns...)
	e := open(t, Options{Source: dir, SLOs: []SLO{mustSLO(t, "resolver availability=99%")}})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	sts, err := e.SLOs(context.Background(), "")
	if err != nil || len(sts) != 1 || sts[0].Requests != 33 || sts[0].Bad != 2 {
		t.Errorf("%v %+v", err, sts)
	}
}
