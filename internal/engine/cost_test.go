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
	// A filter's value is bound, not written into the SQL: one that would
	// change a query matches nothing.
	first.Filter.Group = "x' OR '1'='1"
	if c, err = e.Cost(ctx, first); err != nil || len(c.Items) != 0 {
		t.Fatalf("a quote in the filter: %+v %v", c, err)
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
	// One distribution.
	c, err = e.Cost(ctx, DashboardRequest{Table: "cloudfront_logs", From: base.Format(time.RFC3339), To: base.Add(2 * time.Hour).Format(time.RFC3339),
		Filter: DashboardFilter{Group: d2}})
	if err != nil || len(c.Items) != 1 || c.Items[0].Name != d2 || !near(c.Total, wantTwo) {
		t.Fatalf("%s alone: %+v %v", d2, c, err)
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

// costNLBLine is an NLB TLS connection that closed at end, made at made
// (zero: a version 1.0 line, without the time it was made).
func costNLBLine(end, made time.Time, elb, client string, connMS int64, recv, sent int64, cert string) string {
	l := fmt.Sprintf(`tls 2.0 %s %s listener/1 %s 10.0.0.1:443 %d 2 %d %d - %s - ECDHE-RSA-AES128-GCM-SHA256 tlsv12 x25519 ex.com - - -`,
		end.Format("2006-01-02T15:04:05"), elb, client, connMS, recv, sent, cert)
	if made.IsZero() {
		return strings.Replace(l, "tls 2.0", "tls 1.0", 1)[:strings.LastIndex(l, " x25519")] + " - ex.com"
	}
	return l + " " + made.Format("2006-01-02T15:04:05")
}

func TestCostNLB(t *testing.T) {
	dir := t.TempDir()
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	cert := "arn:aws:acm:eu-west-1:111111111111:certificate/x"
	// lb-a, in eu-west-1 by its certificate: a connection made before the
	// range and closed in it (3 GiB over an hour: 1.5 in the range), and
	// one over the hour's end (1 GiB, half in each hour).
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/eu-west-1/2026/12/10/1_elasticloadbalancing_eu-west-1_net.nlb-a.1_20261210T1000Z_a.log.gz"),
		costNLBLine(at(10, 30), at(9, 30), "net/nlb-a/1", "192.0.2.1:1000", 3600000, gib, 2*gib, cert),
		costNLBLine(at(11, 10), at(10, 50), "net/nlb-a/1", "192.0.2.2:1000", 1200000, gib/2, gib/2, cert))
	// lb-b: no certificate region, so its folder's; an old line with no
	// time made, so its end less its 10 minutes.
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-2/2026/12/10/1_elasticloadbalancing_us-east-2_net.nlb-b.2_20261210T1100Z_b.log.gz"),
		costNLBLine(at(11, 30), time.Time{}, "net/nlb-b/2", "192.0.2.3:1000", 600000, 0, 0, "-"))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "nlb_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	req := DashboardRequest{Table: "nlb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c, err := e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "nlb" || len(c.Items) != 2 || !strings.HasPrefix(c.Assumptions[0], "TLS listeners only:") {
		t.Fatalf("estimate: %+v", c)
	}
	a, b := c.Items[0], c.Items[1]
	// 10:00: 2 GiB, 2 NLCUs; 11:00: 0.5 GiB.
	if a.Name != "net/nlb-a/1" || a.Region != "eu-west-1" || a.Requests != 2 || !near(a.LCUHours, 2.5) || !near(a.PeakLCU, 2) ||
		a.Driver != dimBytes || !near(a.HourCost, 2*0.0252) || !near(a.Total, 2*0.0252+2.5*0.006) {
		t.Errorf("nlb-a: %+v", a)
	}
	if b.Name != "net/nlb-b/2" || b.Region != "us-east-2" || b.Driver != dimActive || !near(b.LCUHours, 600.0/3600/3000) ||
		!near(b.AvgLCU[dimNewConns], 1.0/(50*3600)/2) {
		t.Errorf("nlb-b: %+v", b)
	}
	if len(c.Series) != 2 || !near(c.Series[0].Cost, 0.0252+0.0225+2*0.006) {
		t.Errorf("series: %+v", c.Series)
	}
	// One load balancer, and others' prices.
	req.Filter = DashboardFilter{Group: "net/nlb-a/1", Status: "5xx"}
	e.opts.CostPrices = &CostPrices{NLB: &ALBPrice{Hour: 1, LCU: 1}}
	if c, err = e.Cost(ctx, req); err != nil {
		t.Fatal(err)
	}
	if len(c.Items) != 1 || !near(c.Total, 2+2.5) || len(c.Ignored) != 1 || c.Ignored[0] != "status" || !strings.HasPrefix(c.Prices, "--nlb-price") {
		t.Errorf("filtered: %+v", c)
	}
	// Bound, not written into the SQL.
	req.Filter = DashboardFilter{Group: "x' OR elb IS NOT NULL OR '"}
	if c, err = e.Cost(ctx, req); err != nil || len(c.Items) != 0 {
		t.Errorf("a quote in the filter: %+v %v", c, err)
	}
}

func TestCostClassic(t *testing.T) {
	dir := t.TempDir()
	line := func(at time.Time, recv, sent int64) string {
		return fmt.Sprintf(`%s my-classic 192.0.2.1:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 %d %d "GET http://ex.com:80/ HTTP/1.1" "curl/8" - -`,
			at.Format("2006-01-02T15:04:05.000000Z"), recv, sent)
	}
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-west-2/2026/12/10/1_elasticloadbalancing_us-west-2_my-classic_20261210T1000Z_10.0.0.1_a.log.gz"),
		line(at(10, 5), gib, gib/2), line(at(11, 5), 0, gib/2))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.Cost(ctx, DashboardRequest{Table: "elb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Kind != "elb" || len(c.Items) != 1 {
		t.Fatalf("estimate: %+v", c)
	}
	it := c.Items[0]
	if it.Name != "my-classic" || it.Region != "us-west-2" || it.Requests != 2 || it.Bytes != 2*gib || !near(it.HourCost, 0.05) ||
		!near(it.DataCost, 0.016) || !near(c.Total, 0.066) || !near(c.PerHour, 0.033) {
		t.Errorf("classic: %+v", it)
	}
	if len(c.Series) != 2 || !near(c.Series[0].Cost, 0.025+1.5*0.008) || !near(c.Series[1].Cost, 0.025+0.5*0.008) {
		t.Errorf("series: %+v", c.Series)
	}
}
