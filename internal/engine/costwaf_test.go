package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// costWAFLine is a WAF log line for a request to resource, checked by the
// web ACL arn; groups are what ruleGroupList holds.
func costWAFLine(ts time.Time, arn, resource, action, groups string) string {
	return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":%q,"terminatingRuleId":"r","terminatingRuleType":"REGULAR","action":%q,"terminatingRuleMatchDetails":[],"httpSourceName":"ALB","httpSourceId":%q,"ruleGroupList":[%s],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[],"httpRequest":{"clientIp":"192.0.2.1","country":"US","headers":[{"name":"Host","value":"shop.example.com"}],"uri":"/","args":"","httpVersion":"HTTP/1.1","httpMethod":"GET","requestId":"x"}}`,
		ts.UnixMilli(), arn, action, resource, groups)
}

const (
	wafShop   = "arn:aws:wafv2:il-central-1:111122223333:regional/webacl/shop/aaaa"
	wafGlobe  = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/edge/bbbb"
	wafDDoS   = `{"ruleGroupId":"AWS#AWSManagedRulesAntiDDoSRuleSet","terminatingRule":{"ruleId":"DDoSRequests","action":"BLOCK"},"nonTerminatingMatchingRules":[]}`
	wafDDoSOK = `{"ruleGroupId":"AWS#AWSManagedRulesAntiDDoSRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[]}`
	wafBot    = `{"ruleGroupId":"AWS#AWSManagedRulesBotControlRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[]}`
)

func TestCostWAF(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/il-central-1/shop/2026/12/10/10/00/1_waflogs_il-central-1_shop_20261210T1000Z_a.log.gz"),
		costWAFLine(at(0), wafShop, "1-app/a/1", "ALLOW", wafBot),
		costWAFLine(at(1), wafShop, "1-app/b/2", "BLOCK", ""),
		// Blocked by the DDoS protection rules, so not billed; the next went
		// through them and was blocked by another rule.
		costWAFLine(at(2), wafShop, "1-app/b/2", "BLOCK", wafDDoS),
		costWAFLine(at(3), wafShop, "1-app/b/2", "BLOCK", wafDDoSOK),
		costWAFLine(at(4), wafShop, "1-app/b/2", "CHALLENGE", ""),
		costWAFLine(at(70), wafShop, "1-app/b/2", "CAPTCHA", ""))
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/cloudfront/edge/2026/12/10/10/00/1_waflogs_cloudfront_edge_20261210T1000Z_a.log.gz"),
		costWAFLine(at(5), wafGlobe, "E123", "ALLOW", ""))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "waf_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	req := DashboardRequest{Table: "waf_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c, err := e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != "waf" || c.Hours != 2 || len(c.Items) != 2 || len(c.Series) != 2 {
		t.Fatalf("estimate: %+v", c)
	}
	shop, edge := c.Items[0], c.Items[1]
	fee := 2 * 5.0 / 730
	if shop.Name != "shop" || shop.Region != "il-central-1" || shop.Requests != 6 || shop.Billed != 5 || shop.WebACLs != 1 || shop.Resources != 2 ||
		!near(shop.FeeCost, fee) || !near(shop.RequestCost, 5*0.70/1e6) || !near(shop.ChallengeCost, 0.40/1e6) || !near(shop.Total, fee+5*0.70/1e6+0.40/1e6) {
		t.Errorf("shop: %+v", shop)
	}
	if edge.Name != "edge" || edge.Region != "global" || edge.Requests != 1 || !near(edge.Total, fee+0.60/1e6) {
		t.Errorf("edge: %+v", edge)
	}
	if !near(c.Total, shop.Total+edge.Total) || !near(c.Series[0].Cost+c.Series[1].Cost, c.Total) || !near(c.Series[1].Cost, fee+0.70/1e6) {
		t.Errorf("total and series: %v %+v", c.Total, c.Series)
	}
	said := strings.Join(c.Assumptions, "\n")
	for _, want := range []string{"until 31 January 2027 each web ACL, $5 a month", "1 request blocked by the DDoS protection rule group (AWSManagedRulesAntiDDoSRuleSet) isn't billed, so it is left out",
		"1 CAPTCHA given, not how many were tried: up to $0.00040", "1 request went through Bot Control", "($1 a month each until 31 January 2027"} {
		if !strings.Contains(said, want) {
			t.Errorf("the notes lack %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, "protected resource") || strings.Contains(said, "From 1 February 2027") {
		t.Errorf("the notes speak of prices that aren't this range's:\n%s", said)
	}

	// One web ACL: its filter is applied, another is named as left out.
	req.Filter = DashboardFilter{Group: "edge", Action: "BLOCK"}
	if c, err = e.Cost(ctx, req); err != nil || len(c.Items) != 1 || c.Items[0].Name != "edge" || fmt.Sprint(c.Ignored) != "[action]" {
		t.Fatalf("filtered: %+v %v", c, err)
	}
	// A value with a quote in it is a value.
	req.Filter = DashboardFilter{Group: "x' OR '1'='1"}
	if c, err = e.Cost(ctx, req); err != nil || len(c.Items) != 0 {
		t.Fatalf("quoted: %+v %v", c, err)
	}

	p, err := ParseWAFPrice("1,73")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.CostPrices = &CostPrices{WAF: p}
	req.Filter = DashboardFilter{Group: "edge"}
	if c, err = e.Cost(ctx, req); err != nil || !near(c.Total, 2*0.1+1/1e6) || !strings.HasPrefix(c.Prices, "--waf-price: $1 a million requests, $73 a web ACL a month") {
		t.Fatalf("own prices: %+v %v", c, err)
	}

	// The alert counts what a web ACL costs with next to no traffic too.
	r, err := ParseAlertRule("cost>0.05/h")
	if err != nil {
		t.Fatal(err)
	}
	if v, text, _ := r.measureCost(c); !near(v, c.Total/2) || text != "edge at $0.10 an hour" {
		t.Errorf("measured: %v %q", v, text)
	}
}

// Across 1 February 2027 each hour has its day's prices.
func TestCostWAFNewPricing(t *testing.T) {
	dir := t.TempDir()
	jan, feb := time.Date(2027, 1, 31, 23, 10, 0, 0, time.UTC), time.Date(2027, 2, 1, 0, 10, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/il-central-1/shop/2027/01/31/23/00/1_waflogs_il-central-1_shop_20270131T2300Z_a.log.gz"),
		costWAFLine(jan, wafShop, "1-app/a/1", "ALLOW", ""),
		costWAFLine(jan, wafShop, "1-app/b/2", "CHALLENGE", ""),
		costWAFLine(feb, wafShop, "1-app/b/2", "CHALLENGE", ""),
		costWAFLine(feb, wafShop, "1-app/b/2", "CAPTCHA", wafBot),
		costWAFLine(feb, wafGlobe, "-", "ALLOW", ""))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := e.Cost(ctx, DashboardRequest{Table: "waf_logs", From: "2027-01-31T23:00:00Z", To: "2027-02-01T03:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CostItem{}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	// An hour of a web ACL, then three of two resources; challenges are free
	// and requests the same price everywhere from February.
	shop := by["shop"]
	if !near(shop.FeeCost, 5.0/730+3*2*0.01) || !near(shop.RequestCost, (2*0.70+2*0.60)/1e6) || !near(shop.ChallengeCost, 0.40/1e6) || shop.Resources != 2 {
		t.Errorf("shop: %+v", shop)
	}
	// What it protects isn't named: one resource.
	if edge := by["edge"]; !near(edge.FeeCost, 5.0/730+3*0.01) || edge.Resources != 1 {
		t.Errorf("edge: %+v", edge)
	}
	if !near(c.Series[1].Cost, 0.03+3*0.60/1e6) {
		t.Errorf("series: %+v", c.Series)
	}
	said := strings.Join(c.Assumptions, "\n")
	for _, want := range []string{"Each hour is priced by the model of its day", "each resource a web ACL protects $0.01 an hour", "$5 a million for fraud control's",
		"those count as protecting one resource"} {
		if !strings.Contains(said, want) {
			t.Errorf("the notes lack %q:\n%s", want, said)
		}
	}
	if strings.Contains(said, "CAPTCHA") {
		t.Errorf("a CAPTCHA of February is said to cost something:\n%s", said)
	}
	c, err = e.Cost(ctx, DashboardRequest{Table: "waf_logs", From: "2027-02-01T00:00:00Z", To: "2027-02-01T01:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if said = strings.Join(c.Assumptions, "\n"); strings.Contains(said, "January") || strings.Contains(said, "rules and rule groups") {
		t.Errorf("February alone speaks of January's prices:\n%s", said)
	}
}
