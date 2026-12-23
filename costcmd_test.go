package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestCostRequest(t *testing.T) {
	base := cli{format: "table"}
	r, err := costRequest(base)
	if err != nil || r.Last != 86400 || r.From != "" {
		t.Fatalf("defaults: %+v %v", r, err)
	}
	c := base
	c.replayLast = "ALL"
	c.replayFilter = listFlag{"group=app/my-alb/1", " Source = prod "}
	if r, err = costRequest(c); err != nil || r.Last != -1 || r.Filter.Group != "app/my-alb/1" || r.Filter.Source != "prod" {
		t.Fatalf("all: %+v %v", r, err)
	}
	c = base
	c.replayLast = "7d"
	if r, err = costRequest(c); err != nil || r.Last != 7*86400 {
		t.Fatalf("7d: %+v %v", r, err)
	}
	c = base
	c.replayFrom, c.replayTo = "2026-12-10T14:00Z", "2026-12-10T15:00Z"
	if r, err = costRequest(c); err != nil || r.Last != 0 || r.To != c.replayTo {
		t.Fatalf("from/to: %+v %v", r, err)
	}
	for name, f := range map[string]func(*cli){
		"both":     func(c *cli) { c.replayLast, c.replayFrom, c.replayTo = "1h", "2026-12-10T14:00Z", "2026-12-10T15:00Z" },
		"from":     func(c *cli) { c.replayFrom = "2026-12-10T14:00Z" },
		"no last":  func(c *cli) { c.replayLast = "soon" },
		"short":    func(c *cli) { c.replayLast = "10s" },
		"status":   func(c *cli) { c.replayFilter = listFlag{"status=5xx"} },
		"twice":    func(c *cli) { c.replayFilter = listFlag{"group=a", "group=b"} },
		"empty":    func(c *cli) { c.replayFilter = listFlag{"group="} },
		"csv":      func(c *cli) { c.format = "csv" },
		"follow":   func(c *cli) { c.follow = true },
		"an alert": func(c *cli) { c.alerts = alertFlags{{}} },
	} {
		c := base
		f(&c)
		if err := checkCost(c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCostPricesFlags(t *testing.T) {
	if p, err := (cli{}).costPrices(); p != nil || err != nil {
		t.Fatalf("none: %+v %v", p, err)
	}
	p, err := (cli{albPrice: "0.03,0.01"}).costPrices()
	if err != nil || p.ALB.Hour != 0.03 || p.CloudFront != nil {
		t.Fatalf("alb: %+v %v", p, err)
	}
	if _, err := (cli{cfPrice: "1,2"}).costPrices(); err == nil || !strings.Contains(err.Error(), "--cloudfront-price") {
		t.Fatalf("bad cloudfront: %v", err)
	}
	p, err = (cli{nlbPrice: "0.02,0.005", elbPrice: "$0.03,0.009"}).costPrices()
	if err != nil || p.NLB.LCU != 0.005 || p.ELB.GB != 0.009 || p.ALB != nil {
		t.Fatalf("nlb and elb: %+v %v", p, err)
	}
	if _, err := (cli{elbPrice: "0.03"}).costPrices(); err == nil || !strings.Contains(err.Error(), "--elb-price") {
		t.Fatalf("bad elb: %v", err)
	}
	p, err = (cli{apigwPrice: "3,0.9,0.8"}).costPrices()
	if err != nil || p.APIGW.REST[0].PerMillion != 3 || p.APIGW.HTTP[0].PerMillion != 0.9 || p.APIGW.Messages[0].PerMillion != 0.8 {
		t.Fatalf("apigw: %+v %v", p, err)
	}
	if _, err := (cli{apigwPrice: "3"}).costPrices(); err == nil || !strings.Contains(err.Error(), "--apigw-price") {
		t.Fatalf("bad apigw: %v", err)
	}
	p, err = (cli{wafPrice: "0.5", logsPrice: "0.3", lambdaPrice: "0.2,0.00001"}).costPrices()
	if err != nil || p.WAF.Requests != 0.5 || p.WAF.WebACL != 5 || p.WAF.Resource != 0.01 || *p.Logs != 0.3 || p.Lambda.GBSecond[0].Price != 0.00001 {
		t.Fatalf("waf, logs and lambda: %+v %v", p, err)
	}
	p, err = (cli{tgwPrice: "0.04,0.01", latticePrice: "0.02,0.03,0.1", netfwPrice: "0.4,0.06", resolverPrice: "0.1,0.4,0.6"}).costPrices()
	if err != nil || p.TGW.Attachment != 0.04 || p.Lattice.Requests != 0.1 || p.Netfw.GB != 0.06 || p.Resolver.Firewall != 0.6 {
		t.Fatalf("network: %+v %v", p, err)
	}
	for flag, c := range map[string]cli{"--tgw-price": {tgwPrice: "1"}, "--lattice-price": {latticePrice: "1,2"}, "--netfw-price": {netfwPrice: "1"}, "--resolver-price": {resolverPrice: "1"},
		"--waf-price": {wafPrice: "x"}, "--logs-price": {logsPrice: "-1"}, "--lambda-price": {lambdaPrice: "1"}} {
		if _, err := c.costPrices(); err == nil || !strings.Contains(err.Error(), flag) {
			t.Fatalf("bad %s: %v", flag, err)
		}
	}
}

func TestDollars(t *testing.T) {
	for d, want := range map[float64]string{0: "$0.00", 12.345: "$12.35", 1: "$1.00", 0.5: "$0.50", 0.0513: "$0.051", 0.005: "$0.0050", 1e-9: "$0.00000000"} {
		if got := dollars(d); got != want {
			t.Errorf("dollars(%v) = %s, want %s", d, got, want)
		}
	}
}

func TestCostCommand(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	c := cli{format: "table", replayLast: "all"}
	if err := runCost(ctx, &buf, e, c); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{"What the load balancers in alb_logs cost", "What CloudFront in cloudfront_logs cost", "LOAD BALANCER", "DISTRIBUTION",
		"What the load balancers' TLS listeners in nlb_logs cost", "NLCU-HOURS", "What the load balancers in elb_logs cost", "PROCESSED",
		"TLS listeners only:", "us-east-1", "a month at this rate", "Prices: AWS list prices of", "Taken as given:",
		"What CloudFront in cloudfront_realtime_logs cost", "LOG LINES", "Every request is taken to be in the real-time logs",
		"What API Gateway in apigw_logs cost", "A MILLION", "api.example.com", "REST", "DATA OUT COST", "at the region's internet data-out price",
		"What the web ACLs in waf_logs cost", "PROTECTS", "demo-acl", "What the log groups and their Lambda functions in cloudwatch_logs cost", "GB-SECONDS", "/aws/lambda/checkout",
		"What the transit gateways in tgw_flow_logs cost", "ATTACHMENTS COST", "tgw-0123456789abcdef0", "What the VPC Lattice services in vpc_lattice_logs cost",
		"What the firewalls in network_firewall_logs cost", "ENDPOINTS COST", "demo-firewall", "What the NAT gateways in vpc_flow_logs cost", "CROSS-ZONE COST", "eni-0e11111111111111e", "What Route 53 Resolver in resolver_query_logs cost", "rslvr-out-0123456789abcdef0"} {
		if !strings.Contains(s, want) {
			t.Errorf("the text lacks %q:\n%s", want, s)
		}
	}
	buf.Reset()
	c.format, c.tablesOnly = "json", "ALB_LOGS"
	if err := runCost(ctx, &buf, e, c); err != nil {
		t.Fatal(err)
	}
	var out struct{ Estimates []engine.Cost }
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil || len(out.Estimates) != 1 || out.Estimates[0].Kind != "alb" || out.Estimates[0].Total <= 0 {
		t.Fatalf("json: %v %s", err, buf.String())
	}
	// A next hop picks a NAT gateway, and leaves the other tables out.
	buf.Reset()
	c.tablesOnly, c.replayFilter = "", []string{"next_hop=eni-0e11111111111111e"}
	out.Estimates = nil
	if err := runCost(ctx, &buf, e, c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil || len(out.Estimates) != 1 || len(out.Estimates[0].Items) != 1 || out.Estimates[0].Items[0].Name != "eni-0e11111111111111e" {
		t.Fatalf("next_hop: %v %s", err, buf.String())
	}
	c.tablesOnly = "alb_logs"
	if err := runCost(ctx, &buf, e, c); err == nil || !strings.Contains(err.Error(), "vpc_flow_logs") {
		t.Fatalf("next_hop without a flow log: %v", err)
	}
	c.replayFilter = []string{"namespace=orders"}
	if err := runCost(ctx, &buf, e, c); err == nil || !strings.Contains(err.Error(), "--filter namespace") {
		t.Fatalf("a filter cost can't take: %v", err)
	}
	c.replayFilter = nil
	c.tablesOnly = "s3_access_logs"
	if err := runCost(ctx, &buf, e, c); err == nil || !strings.Contains(err.Error(), "not a table of "+engine.CostLogs+" logs") {
		t.Fatalf("s3_access_logs: %v", err)
	}
}
