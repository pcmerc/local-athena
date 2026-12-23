package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

func TestCostCloudWatch(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	const id = "11111111-2222-4333-8444-555555555555"
	report := "REPORT RequestId: " + id + "\tDuration: 900.10 ms\tBilled Duration: 1000 ms\tMemory Size: 512 MB\tMax Memory Used: 90 MB\t"
	platform := `{"time":"2026-12-10T10:00:00.000Z","type":"platform.report","record":{"requestId":"` + id + `","metrics":{"durationMs":1999.1,"billedDurationMs":2000,"memorySizeMB":1024,"maxMemoryUsedMB":80},"status":"success"}}`
	const text = "h\u00e9llo" // 6 bytes, 5 letters
	writeGz(t, filepath.Join(dir, "2026/12/10", logformat.ChunkName(at(0), "p1", 1, logformat.CloudWatch)),
		cwEvent(t, at(1), "/aws/lambda/checkout", "s", report),
		cwEvent(t, at(61), "/aws/lambda/checkout", "s", platform),
		cwEvent(t, at(2), "/aws/lambda/quiet", "s", text),
		cwEvent(t, at(3), "/ecs/app", "s", text),
		cwEvent(t, at(4), "/ecs/app", "s", text))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "cloudwatch_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	req := DashboardRequest{Table: "cloudwatch_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c, err := e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CostItem{}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	if c.Kind != "cloudwatch" || len(c.Items) != 3 || c.Items[0].Name != "/aws/lambda/checkout" {
		t.Fatalf("estimate: %+v", c)
	}
	// 1 s at 0.5 GB and 2 s at 1 GB.
	fn := by["/aws/lambda/checkout"]
	bytes := float64(len(report) + len(platform))
	if fn.Events != 2 || fn.Invocations != 2 || !near(fn.GBSeconds, 2.5) || !near(fn.LogCost, bytes/gib*0.5) || !near(fn.RequestCost, 2*0.2/1e6) ||
		!near(fn.ComputeCost, 2.5*16.6667/1e6) || !near(fn.Total, fn.LogCost+fn.RequestCost+fn.ComputeCost) || fn.Region != "us-east-1" {
		t.Errorf("checkout: %+v", fn)
	}
	if ecs := by["/ecs/app"]; ecs.Events != 2 || ecs.Bytes != 12 || !near(ecs.Total, 12.0/gib*0.5) || ecs.Invocations != 0 {
		t.Errorf("ecs: %+v", ecs)
	}
	if !near(c.Series[0].Cost+c.Series[1].Cost, c.Total) || !near(c.Series[1].Cost, float64(len(platform))/gib*0.5+0.2/1e6+2*16.6667/1e6) {
		t.Errorf("series: %+v", c.Series)
	}
	said := strings.Join(c.Assumptions, "\n")
	for _, want := range []string{"There are no REPORT lines in the logs of /aws/lambda/quiet, so what running it cost isn't counted", "counts 26 bytes", "about 20% less a GB-second",
		"those are priced as us-east-1"} {
		if !strings.Contains(said, want) {
			t.Errorf("the notes lack %q:\n%s", want, said)
		}
	}

	// A function's filter picks its group, and isn't named as left out.
	req.Filter = DashboardFilter{Function: "checkout", Level: "ERROR"}
	if c, err = e.Cost(ctx, req); err != nil || len(c.Items) != 1 || c.Items[0].Name != "/aws/lambda/checkout" || fmt.Sprint(c.Ignored) != "[level]" {
		t.Fatalf("function: %+v %v", c, err)
	}
	req.Filter = DashboardFilter{Group: "/ecs/app"}
	if c, err = e.Cost(ctx, req); err != nil || len(c.Items) != 1 || strings.Contains(strings.Join(c.Assumptions, " "), "REPORT line") {
		t.Fatalf("group: %+v %v", c, err)
	}

	// Prices of one's own, one of them or both.
	logs, err := ParseLogsPrice("0.25")
	if err != nil {
		t.Fatal(err)
	}
	lambda, err := ParseLambdaPrice("0.2,0.0000133334")
	if err != nil {
		t.Fatal(err)
	}
	req.Filter = DashboardFilter{Function: "checkout"}
	e.opts.CostPrices = &CostPrices{Lambda: lambda}
	if c, err = e.Cost(ctx, req); err != nil || !near(c.Items[0].ComputeCost, 2.5*0.0000133334) || !near(c.Items[0].LogCost, bytes/gib*0.5) ||
		c.Prices != "--lambda-price: $0.2 a million requests and $0.0000133334 a GB-second; AWS list prices of "+CostPricesAsOf+" for the rest" {
		t.Fatalf("lambda price: %+v %v", c, err)
	}
	e.opts.CostPrices.Logs = logs
	if c, err = e.Cost(ctx, req); err != nil || !near(c.Items[0].LogCost, bytes/gib*0.25) || strings.Contains(c.Prices, "for the rest") {
		t.Fatalf("logs price: %+v %v", c, err)
	}

	// The alert and its test on these logs.
	r, err := ParseAlertRule("cost>0.00001/h")
	if err != nil {
		t.Fatal(err)
	}
	if _, text, detail := r.measureCost(c); !strings.HasPrefix(text, "/aws/lambda/checkout at $0.0000") || !strings.HasPrefix(detail, "the costliest log group in the newest") {
		t.Errorf("measured: %q %q", text, detail)
	}
	res, err := e.Backtest(ctx, []AlertRule{r}, BacktestOptions{})
	if err != nil || len(res) != 1 || res[0].Table != "cloudwatch_logs" {
		t.Fatalf("backtest: %+v %v", res, err)
	}
}

// The region is the one the log group was pulled from; tiers are the
// month's.
func TestCWRegionAndTiers(t *testing.T) {
	e := open(t, Options{Source: t.TempDir()})
	var region *string
	for src, want := range map[string]string{
		"cloudwatch://111122223333/eu-west-1//aws/lambda/x": "eu-west-1",
		"cloudwatch://111122223333/us-gov-west-1/app":       "us-gov-west-1",
		"/logs/eu-west-1/x.gz":                              "",
	} {
		if err := e.db.QueryRowContext(context.Background(), "SELECT "+cwRegion+" FROM (SELECT ? AS source_file)", src).Scan(&region); err != nil {
			t.Fatal(err)
		}
		got := ""
		if region != nil {
			got = *region
		}
		if got != want {
			t.Errorf("%s: %q, want %q", src, got, want)
		}
	}
	if len(logsPrices) != 37 || len(lambdaPrices) != 37 {
		t.Errorf("regions priced: %d for logs, %d for Lambda", len(logsPrices), len(lambdaPrices))
	}
	// 20 TB in us-east-1: 10 at $0.50 and 10 at $0.25.
	if v := tieredPerGB(logsPrices["us-east-1"], 20*1024); !near(v, 0.375) {
		t.Errorf("20 TB: %v a GB", v)
	}
	// 12 billion GB-seconds: 6 at the first price and 6 at the second.
	if v := lambdaPrices["us-east-1"].perGBSecond(12000); !near(v, (16.6667+15)/2/1e6) {
		t.Errorf("12 billion: %v a GB-second", v)
	}
	for in, want := range map[string]string{"": "--logs-price", "1,2": "is not one price", "x": "a number of dollars"} {
		if _, err := ParseLogsPrice(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("logs price %q: %v", in, err)
		}
	}
	if _, err := ParseLambdaPrice("0.2"); err == nil || !strings.Contains(err.Error(), "--lambda-price") {
		t.Errorf("lambda price: %v", err)
	}
	if _, err := ParseWAFPrice("0.6,5,0.01,1"); err == nil || !strings.Contains(err.Error(), "--waf-price") {
		t.Errorf("waf price: %v", err)
	}
}
