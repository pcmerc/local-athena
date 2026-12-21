package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseCostRule(t *testing.T) {
	for in, want := range map[string]struct {
		text   string
		v      float64
		window time.Duration
	}{
		"cost>2/h":          {"cost>2/h", 2, time.Hour},
		" cost > $0.50 / h": {"cost>0.5/h", 0.5, time.Hour},
		"COST>2/H/30m":      {"cost>2/h/30m", 2, 30 * time.Minute},
		"cost>2/h/1h":       {"cost>2/h", 2, time.Hour},
		"cost>.75/h/2h":     {"cost>0.75/h/2h", 0.75, 2 * time.Hour},
	} {
		r, err := ParseAlertRule(in)
		if err != nil || r.Text != want.text || r.Metric != "cost" || !r.Above || r.Threshold != want.v || r.Window != want.window {
			t.Errorf("%q: %+v %v", in, r, err)
		}
	}
	for in, want := range map[string]string{
		"cost>2":                     "write it as cost>2/h",
		"cost<2/h":                   "write it as cost>2/h",
		"cost>2/1h":                  "write it as cost>2/h",
		"cost>0/h":                   "over $0 an hour",
		"cost>2/h/25h":               "from 1m to 24h",
		"cost>2/h/0m":                "from 1m to 24h",
		"cost>2/h/2562048h":          "from 1m to 24h",
		"cost>9999999999/h":          "write it as cost>2/h",
		"/checkout cost>2/h":         "leave the route out",
		"suspects/2562047788015216h": "from 1m to 24h",
	} {
		if _, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	r, _ := ParseAlertRule("cost>2/h")
	if r.threshold() != "$2.00 an hour" {
		t.Errorf("threshold: %s", r.threshold())
	}
}

func TestCostAlert(t *testing.T) {
	dir := t.TempDir()
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	albDir := filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10")
	// In the newest hour, 09:59 to 10:59: lb-a processes 5 GiB, lb-c 3 GiB,
	// lb-b next to nothing.
	writeGz(t, filepath.Join(albDir, "1_elasticloadbalancing_us-east-1_app.lb.1_20261210T0900Z_a.log.gz"),
		costALBLine(at(9, 0), "app/lb-a/1", "192.0.2.1:1000", "10.0.0.1:80", 0.01, 100, 100, "0", ""),
		costALBLine(at(10, 30), "app/lb-a/1", "192.0.2.1:1001", "10.0.0.1:80", 0.01, 3*gib, 2*gib, "0", ""),
		costALBLine(at(10, 40), "app/lb-c/3", "192.0.2.3:1000", "10.0.0.1:80", 0.01, 2*gib, gib, "0", ""),
		costALBLine(at(10, 59), "app/lb-b/2", "192.0.2.2:1000", "10.0.0.1:80", 0.01, 100, 100, "0", ""))
	// An NLB's TLS connection over 09:30 to 10:30, of 3 GiB, and an earlier
	// one, so its logs cover the hour.
	nlbDir := filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/eu-west-1/2026/12/10")
	cert := "arn:aws:acm:eu-west-1:111111111111:certificate/x"
	writeGz(t, filepath.Join(nlbDir, "1_elasticloadbalancing_eu-west-1_net.nlb-a.1_20261210T0900Z_a.log.gz"),
		costNLBLine(at(9, 0), at(8, 50), "net/nlb-a/1", "192.0.2.9:1000", 600000, 100, 100, cert),
		costNLBLine(at(10, 30), at(9, 30), "net/nlb-a/1", "192.0.2.9:1001", 3600000, 2*gib, gib, cert))
	e := open(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json"),
		CostPrices: &CostPrices{ALB: &ALBPrice{Hour: 1, LCU: 1}, NLB: &ALBPrice{Hour: 1, LCU: 1}}})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := ParseAlertRule("cost>2/h")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	now := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	cs := e.checkAlerts(ctx, now)
	if len(cs) != 2 {
		t.Fatalf("changes: %+v", cs)
	}
	by := map[string]AlertChange{}
	for _, c := range cs {
		by[c.Table] = c
	}
	want := "Alert cost>2/h: app/lb-a/1 at $6.00 an hour, over $2.00 an hour (the costliest of 3 load balancers in the newest 1 h of logs; " +
		"its LCUs set by processed bytes; 2 are over $2.00 an hour: app/lb-a/1, app/lb-c/3) in alb_logs"
	if c := by["alb_logs"]; c.Message != want || !c.Firing {
		t.Errorf("alb_logs:\n got %s\nwant %s", c.Message, want)
	}
	want = "Alert cost>2/h: net/nlb-a/1 at $4.00 an hour, over $2.00 an hour (the costliest load balancer in the newest 1 h of logs; its NLCUs set by processed bytes) in nlb_logs"
	if c := by["nlb_logs"]; c.Message != want || !c.Firing {
		t.Errorf("nlb_logs:\n got %s\nwant %s", c.Message, want)
	}
	// The next hour is quiet: it resolves.
	writeGz(t, filepath.Join(albDir, "1_elasticloadbalancing_us-east-1_app.lb.1_20261210T1100Z_b.log.gz"),
		costALBLine(at(11, 30), "app/lb-a/1", "192.0.2.1:1002", "10.0.0.1:80", 0.01, 100, 100, "0", ""),
		costALBLine(at(12, 0), "app/lb-b/2", "192.0.2.2:1001", "10.0.0.1:80", 0.01, 100, 100, "0", ""))
	e.opts.Alerts = nil
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e.opts.Alerts = []AlertRule{r}
	cs = e.checkAlerts(ctx, now.Add(time.Hour))
	if len(cs) != 1 || cs[0].Firing || cs[0].Table != "alb_logs" || !strings.HasPrefix(cs[0].Message, "Resolved cost>2/h after 1.0 h: app/lb-a/1 at $1.00 an hour (") {
		t.Fatalf("resolved: %+v", cs)
	}
	// Less logs than the window: it can't say.
	r2, _ := ParseAlertRule("cost>2/h/24h")
	e.opts.Alerts = []AlertRule{r2}
	if cs := e.checkAlerts(ctx, now.Add(time.Hour)); len(cs) != 0 {
		t.Fatalf("a day's window: %+v", cs)
	}
	span := map[string]string{"alb_logs": "3.0 h", "nlb_logs": "1.5 h"}
	n := 0
	for _, a := range e.Alerts() {
		if a.Rule != "cost>2/h/24h" {
			continue
		}
		n++
		if a.Value != "" || a.Detail != "the logs cover "+span[a.Table]+", less than the 24 h the rule's rate is taken over" {
			t.Errorf("unknown: %+v", a)
		}
	}
	if n != 2 {
		t.Errorf("%d tables for the rule, want 2", n)
	}
}

func TestCostBacktest(t *testing.T) {
	dir := t.TempDir()
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	// 09:10 to 13:30: lb-a processes 4 GiB in the 10:00 hour and 5 in the
	// 12:00 one; otherwise little.
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb.1_20261210T0900Z_a.log.gz"),
		costALBLine(at(9, 10), "app/lb-a/1", "192.0.2.1:1000", "10.0.0.1:80", 0.01, 100, 100, "0", ""),
		costALBLine(at(10, 20), "app/lb-a/1", "192.0.2.1:1001", "10.0.0.1:80", 0.01, 2*gib, 2*gib, "0", ""),
		costALBLine(at(11, 20), "app/lb-a/1", "192.0.2.1:1002", "10.0.0.1:80", 0.01, 100, 100, "0", ""),
		costALBLine(at(12, 20), "app/lb-a/1", "192.0.2.1:1003", "10.0.0.1:80", 0.01, 3*gib, 2*gib, "0", ""),
		costALBLine(at(13, 30), "app/lb-b/2", "192.0.2.2:1000", "10.0.0.1:80", 0.01, 100, 100, "0", ""))
	// S3 access logs, which have no cost estimate.
	writePlain(t, filepath.Join(dir, "s3-logs/2026-12-01-00-00-38-E568B2907131C0C0"), s3Lines...)
	e := open(t, Options{Source: dir, CostPrices: &CostPrices{ALB: &ALBPrice{Hour: 1, LCU: 1}}})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	rules, err := e.ParseBacktestRule("cost>2/h")
	if err != nil {
		t.Fatal(err)
	}
	five, _ := ParseAlertRule("5xx>50%")
	res, err := e.Backtest(ctx, append(rules, five), BacktestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The cost rule on alb_logs alone; 5xx on both.
	var got []string
	var b Backtest
	for _, r := range res {
		got = append(got, r.Rule+" "+r.Table)
		if r.Rule == "cost>2/h" {
			b = r
		}
	}
	if strings.Join(got, ", ") != "cost>2/h alb_logs, 5xx>50% alb_logs, 5xx>50% s3_access_logs" {
		t.Fatalf("results: %v", got)
	}
	// Windows 09:00 (before the logs start), 10:00 (fires, $5), 11:00
	// (clears), 12:00 (fires, $6) and the last, 12:30 to 13:30.
	if b.Error != "" || b.Checks != 5 || b.Unknown != 1 || b.Fired != 2 || b.EverySeconds != 3600 ||
		!strings.HasPrefix(b.Worst, "app/lb-a/1 at $6.00 an hour") || b.WorstAt != "2026-12-10T13:00:00Z" || len(b.Episodes) != 2 ||
		b.Episodes[0].Start != "2026-12-10T11:00:00Z" || b.Episodes[0].Peak != "app/lb-a/1 at $5.00 an hour" ||
		b.Episodes[1].End != "2026-12-10T13:30:00Z" || b.Episodes[1].Seconds != 1800 || b.UnknownWhy != "a window that starts before the logs can't be judged" {
		t.Errorf("backtest: %+v", b)
	}
	if _, err := e.Backtest(ctx, rules, BacktestOptions{Table: "s3_access_logs"}); !errors.Is(err, ErrBacktestCostTable) {
		t.Errorf("on S3 logs: %v", err)
	}
}
