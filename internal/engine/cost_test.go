package engine

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// costALBLine is an ALB log line: target "-" with a processing time of 0
// or more is a Lambda target; tgArn "" leaves the target group out, so the
// region is unknown.
func costALBLine(at time.Time, elb, client, target string, tpt float64, recv, sent int64, rule, tgArn string) string {
	if tgArn == "" {
		tgArn = "-"
	}
	return fmt.Sprintf(`https %s %s %s %s 0.001 %.3f 0.000 200 200 %d %d "GET https://ex.com:443/ HTTP/1.1" "agent" - - %s "Root=1-1" "ex.com" "-" %s %s "forward" "-" "-" "-" "-" "-" "-" TID_1 "-" "-" "-"`,
		at.Format("2006-01-02T15:04:05.000000Z"), elb, client, target, tpt, recv, sent, tgArn, rule, at.Format("2006-01-02T15:04:05.000000Z"))
}

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-9*math.Max(1, math.Abs(b)) }

func TestCostALB(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	const arnA = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/a/1"
	half := int64(gib / 2)
	lambdaBytes := int64(gib) * 2 / 5
	lines := []string{
		// lb-a, in eu-west-1: a keep-alive connection with two requests
		// ten minutes apart, 1 GiB each; another with 1 GiB; a Lambda
		// request of 0.4 GiB (as much as 1 GiB to a target).
		costALBLine(at(0), "app/lb-a/1", "10.0.0.1:1000", "10.0.1.1:80", 0.01, half, half, "1", arnA),
		costALBLine(at(10), "app/lb-a/1", "10.0.0.1:1000", "10.0.1.1:80", 0.01, half, half, "1", arnA),
		costALBLine(at(20), "app/lb-a/1", "10.0.0.2:2000", "10.0.1.1:80", 0.01, 0, gib, "0", arnA),
		costALBLine(at(40), "app/lb-a/1", "10.0.0.3:3000", "-", 0.01, 0, lambdaBytes, "1", ""),
		// Outside the range.
		costALBLine(at(90), "app/lb-a/1", "10.0.0.9:9000", "10.0.1.1:80", 0.01, gib, gib, "1", arnA),
	}
	// lb-b, region unknown: 14 connections of one request, matched by
	// rules 1 to 12 and the default rule (0) twice; rules 11, 12 and the
	// default (the 13th) are past the 10 free: 1 + 2 + 3 + 3 evaluations.
	for i := 1; i <= 14; i++ {
		rule := fmt.Sprint(i)
		if i > 12 {
			rule = "0"
		}
		lines = append(lines, costALBLine(at(i), "app/lb-b/2", fmt.Sprintf("10.0.2.1:%d", 5000+i), "10.0.3.1:80", 0.01, 50, 50, rule, ""))
	}
	writeGz(t, filepath.Join(dir, "2026/12/10/a.log.gz"), lines...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	hour := DashboardRequest{Table: "alb_logs", From: base.Format(time.RFC3339), To: base.Add(time.Hour).Format(time.RFC3339)}
	c, err := e.Cost(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Kind != "alb" || len(c.Items) != 2 || c.Hours != 1 {
		t.Fatalf("cost: %+v", c)
	}
	a, b := c.Items[0], c.Items[1]
	if a.Name != "app/lb-a/1" || b.Name != "app/lb-b/2" {
		t.Fatalf("order: %s, %s", a.Name, b.Name)
	}
	// lb-a: 3 GiB and the Lambda 0.4 GiB are 4 LCUs of processed bytes,
	// far more than its 3 connections (open 660, 60 and 60 seconds).
	if a.Region != "eu-west-1" || a.Requests != 4 || a.Driver != dimBytes || a.Drivers[dimBytes] != 1 {
		t.Fatalf("lb-a: %+v", a)
	}
	if !near(a.AvgLCU[dimBytes], 3+float64(lambdaBytes)/0.4/gib) || !near(a.AvgLCU[dimNewConns], 3.0/(25*3600)) || !near(a.AvgLCU[dimActive], 780.0/3600/3000) || a.AvgLCU[dimRules] != 0 {
		t.Fatalf("lb-a LCUs: %v", a.AvgLCU)
	}
	if !near(a.LCUHours, a.AvgLCU[dimBytes]) || !near(a.HourCost, 0.0252) || !near(a.LCUCost, a.LCUHours*0.008) || !near(a.Total, a.HourCost+a.LCUCost) {
		t.Fatalf("lb-a cost: %+v", a)
	}
	// lb-b: 14 new connections an hour set its LCUs; priced as us-east-1.
	if b.Region != "us-east-1" || b.Driver != dimNewConns || !near(b.LCUHours, 14.0/(25*3600)) || !near(b.AvgLCU[dimRules], 9.0/3600/1000) {
		t.Fatalf("lb-b: %+v", b)
	}
	if !near(b.Total, 0.0225+b.LCUHours*0.008) || !near(c.Total, a.Total+b.Total) || !near(c.PerHour, c.Total) || !near(c.PerMonth, c.Total*730) {
		t.Fatalf("totals: %+v", c)
	}
	if len(c.Series) != 1 || !near(c.Series[0].Cost, c.Total) || !strings.Contains(strings.Join(c.Assumptions, " "), "priced as us-east-1") {
		t.Fatalf("series and assumptions: %+v", c)
	}

	// Half an hour: hours in part, and the bytes at twice the rate.
	first := hour
	first.To = base.Add(30 * time.Minute).Format(time.RFC3339)
	first.Filter.Group = "app/lb-a/1"
	first.Filter.Status = "5xx"
	c, err = e.Cost(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Items) != 1 || c.Hours != 0.5 || strings.Join(c.Ignored, ",") != "status" {
		t.Fatalf("half hour: %+v", c)
	}
	a = c.Items[0]
	if a.Requests != 3 || !near(a.LCUHours, 3) || !near(a.PeakLCU, 6) || !near(a.HourCost, 0.0126) || !near(a.Total, 0.0126+3*0.008) {
		t.Fatalf("half hour lb-a: %+v", a)
	}

	// Prices of one's own.
	e.opts.CostPrices = &CostPrices{ALB: &ALBPrice{Hour: 1, LCU: 2}}
	c, err = e.Cost(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if !near(c.Total, 0.5+3*2) || !strings.Contains(c.Prices, "--alb-price") {
		t.Fatalf("own prices: %+v", c)
	}
}

// costCFLine is a CloudFront standard log line.
func costCFLine(at time.Time, edge string, bytes int64, host, proto string) string {
	return strings.Join([]string{at.Format("2006-01-02"), at.Format("15:04:05"), edge, fmt.Sprint(bytes), "192.0.2.1", "GET", host, "/", "200", "-", "agent", "-", "-",
		"Hit", "id", "ex.com", proto, "20", "0.001", "-", "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Hit", "HTTP/2.0", "-", "-", "1000", "0.001", "Hit", "text/html", "10", "-", "-"}, "\t")
}

func TestCostCloudFront(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const d1, d2 = "d111.cloudfront.net", "d222.cloudfront.net"
	lines := []string{
		costCFLine(base, "IAD89-C1", gib, d1, "https"),
		costCFLine(base.Add(time.Minute), "IAD89-C1", gib, d1, "http"),
		costCFLine(base.Add(2*time.Minute), "FRA56-P2", 2*gib, d1, "https"),
		costCFLine(base.Add(3*time.Minute), "NRT57-C3", gib, d2, "https"),
		costCFLine(base.Add(70*time.Minute), "ZZZ1", gib, d2, "https"),
	}
	writeGz(t, filepath.Join(dir, "E2EXAMPLE.2026-12-10-10.abcd1234.gz"), lines...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.Cost(ctx, DashboardRequest{Table: "cloudfront_logs", From: base.Format(time.RFC3339), To: base.Add(2 * time.Hour).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Kind != "cloudfront" || len(c.Items) != 2 || c.Hours != 2 || len(c.Series) != 2 {
		t.Fatalf("cost: %+v", c)
	}
	// Small volumes: every region's first tier.
	var one, two CostItem
	for _, it := range c.Items {
		switch it.Name {
		case d1:
			one = it
		case d2:
			two = it
		}
	}
	wantOne := 2*0.085 + 2*0.085 + (0.01+0.0075+0.012)/1e4
	if one.Requests != 3 || one.HTTPS != 2 || !near(one.Total, wantOne) || one.Region != "United States and Mexico, Europe and Israel" && one.Region != "Europe and Israel, United States and Mexico" {
		t.Fatalf("%s: %+v (want %v)", d1, one, wantOne)
	}
	// NRT is Japan; ZZZ is no edge the list knows, so priced as the US.
	wantTwo := 0.114 + 0.012/1e4 + 0.085 + 0.01/1e4
	if two.Requests != 2 || !near(two.Total, wantTwo) || !strings.Contains(strings.Join(c.Assumptions, " "), "(ZZZ)") {
		t.Fatalf("%s: %+v (want %v) %v", d2, two, wantTwo, c.Assumptions)
	}
	if !near(c.Total, wantOne+wantTwo) || !near(c.Series[0].Cost+c.Series[1].Cost, c.Total) || !near(c.Series[1].Cost, 0.085+0.01/1e4) {
		t.Fatalf("totals: %+v", c)
	}
}

func TestCloudFrontTiers(t *testing.T) {
	us := cfPrices["US"]
	for _, x := range []struct{ gb, want float64 }{
		{0, 0.085}, {100, 0.085}, {10240, 0.085},
		{20480, (10240*0.085 + 10240*0.08) / 20480},
		{6e6, (10240*0.085 + 40960*0.08 + 102400*0.06 + 358400*0.04 + 536576*0.03 + 4194304*0.025 + (6e6-5242880)*0.02) / 6e6},
	} {
		if got := us.perGB(x.gb); !near(got, x.want) {
			t.Errorf("perGB(%v) = %v, want %v", x.gb, got, x.want)
		}
	}
	for code, p := range cfPrices {
		if len(p.Tiers) != 7 || p.Tiers[6].UpTo != 0 || p.HTTP <= 0 || p.HTTPS < p.HTTP {
			t.Errorf("%s: %+v", code, p)
		}
	}
	for edge, code := range cfEdges {
		if len(edge) != 3 || cfPrices[code] == nil {
			t.Errorf("edge %s: %s", edge, code)
		}
	}
	for r, p := range albPrices {
		if p.Hour <= 0 || p.LCU <= 0 || p.Hour > 0.05 || p.LCU > 0.02 {
			t.Errorf("%s: %+v", r, p)
		}
	}
}

func TestParseCostPrices(t *testing.T) {
	if p, err := ParseALBPrice(" 0.0225, $0.008"); err != nil || p.Hour != 0.0225 || p.LCU != 0.008 {
		t.Errorf("alb: %+v %v", p, err)
	}
	if p, err := ParseCloudFrontPrice("0.085,0.01,0.0075"); err != nil || p.Tiers[0].PerGB != 0.085 || p.HTTPS != 0.01 || p.HTTP != 0.0075 {
		t.Errorf("cloudfront: %+v %v", p, err)
	}
	for _, s := range []string{"", "1", "1,2,3", "-1,1", "x,1", "NaN,1", "1e9,1", "Inf,1"} {
		if _, err := ParseALBPrice(s); err == nil {
			t.Errorf("alb %q: no error", s)
		}
	}
	if _, err := ParseCloudFrontPrice("1,2"); err == nil {
		t.Error("cloudfront 1,2: no error")
	}
}
