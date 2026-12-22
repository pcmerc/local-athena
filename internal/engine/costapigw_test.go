package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// apigwEntry is an API Gateway access log entry at, with fields as given.
func apigwEntry(t *testing.T, at time.Time, status int, fields map[string]string) string {
	t.Helper()
	m := map[string]string{"requestId": fmt.Sprintf("id-%d-%d", at.UnixNano(), len(fields)), "ip": "192.0.2.1",
		"requestTimeEpoch": fmt.Sprint(at.UnixMilli()), "status": fmt.Sprint(status)}
	for k, v := range fields {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCostAPIGateway(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	const rest, httpAPI, ws = "abc123.execute-api.eu-west-1.amazonaws.com", "def456.execute-api.us-west-2.amazonaws.com", "ghi789.execute-api.us-east-1.amazonaws.com"
	r := func(m, status int) string {
		return apigwEntry(t, at(m), status, map[string]string{"httpMethod": "GET", "resourcePath": "/items/{id}", "path": "/items/42", "domainName": rest})
	}
	h := func(m int) string {
		return apigwEntry(t, at(m), 200, map[string]string{"routeKey": "GET /items", "path": "/items", "domainName": httpAPI})
	}
	w := func(m int, event, route string) string {
		return apigwEntry(t, at(m), 200, map[string]string{"eventType": event, "routeKey": route, "connectionId": "c1", "domainName": ws})
	}
	lines := []string{
		r(1, 200), r(2, 429), r(70, 200),
		h(3), h(4),
		w(5, "CONNECT", "$connect"), w(6, "MESSAGE", "sendMessage"), w(7, "MESSAGE", "sendMessage"), w(8, "DISCONNECT", "$disconnect"),
		// Nothing says this one's kind or region.
		apigwEntry(t, at(9), 200, map[string]string{"httpMethod": "GET", "apiId": "zzz", "stage": "prod"}),
	}
	writeGz(t, filepath.Join(dir, "apigw", "amazon-apigateway-demo-1-2026-12-10-10-00-00-a.gz"), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "apigw_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	c, err := e.Cost(ctx, DashboardRequest{Table: "apigw_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || c.Kind != "apigw" || len(c.Items) != 4 || len(c.Series) != 2 {
		t.Fatalf("estimate: %+v", c)
	}
	by := map[string]CostItem{}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	// Two hours at these rates is far below each first tier.
	for _, x := range []struct {
		name, kind, region string
		requests, billed   int64
		rate               float64
		guessed            bool
	}{
		{rest, "REST", "eu-west-1", 3, 3, 3.5, false},
		{httpAPI, "HTTP", "us-west-2", 2, 2, 1, false},
		{ws, "WebSocket", "us-east-1", 4, 2, 1, false},
		{"zzz/prod", "REST", "us-east-1", 1, 1, 3.5, true},
	} {
		it := by[x.name]
		if it.APIType != x.kind || it.Region != x.region || it.Requests != x.requests || it.Billed != x.billed || !near(it.PerMillion, x.rate) ||
			it.KindGuessed != x.guessed || !near(it.Total, float64(x.billed)/1e6*x.rate) {
			t.Errorf("%s: %+v", x.name, it)
		}
	}
	want := (3*3.5 + 2*1 + 2*1 + 1*3.5) / 1e6
	if !near(c.Total, want) || !near(c.Series[0].Cost+c.Series[1].Cost, want) || !near(c.Series[1].Cost, 3.5/1e6) {
		t.Errorf("totals: %v %+v (want %v)", c.Total, c.Series, want)
	}
	notes := strings.Join(c.Assumptions, "\n")
	for _, s := range []string{"The logs of zzz/prod don't say which kind of API it is", "512 KB", "32 KB", "1 of the requests were refused", "Requests only", "priced as us-east-1"} {
		if !strings.Contains(notes, s) {
			t.Errorf("no %q in\n%s", s, notes)
		}
	}
	// A month at 1.5 billion REST requests an hour's rate reaches every tier.
	if got, want := perMillion(apigwPrices["us-east-1"].REST, 1500), (333*3.5+667*2.8+500*2.38)/1500; !near(got, want) {
		t.Errorf("perMillion: %v, want %v", got, want)
	}
	// One API, and your own prices.
	e.opts.CostPrices = &CostPrices{APIGW: &APIGWPrice{REST: []APIGWTier{{PerMillion: 2}}, HTTP: []APIGWTier{{PerMillion: 1}}, Messages: []APIGWTier{{PerMillion: 1}}}}
	c, err = e.Cost(ctx, DashboardRequest{Table: "apigw_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z", Filter: DashboardFilter{Group: rest}})
	if err != nil || len(c.Items) != 1 || !near(c.Total, 3*2/1e6) || !strings.HasPrefix(c.Prices, "--apigw-price: $2 a million REST") {
		t.Fatalf("one API at --apigw-price: %+v %v", c, err)
	}
	for region, p := range apigwPrices {
		if len(p.REST) == 0 || p.REST[len(p.REST)-1].UpTo != 0 || p.REST[0].PerMillion < 3 || p.REST[0].PerMillion > 5 ||
			len(p.HTTP) > 0 && (p.HTTP[0].PerMillion < 0.9 || p.HTTP[0].PerMillion > 2) {
			t.Errorf("%s: %+v", region, p)
		}
	}
	if p, err := ParseAPIGWPrice("3.5, $1,1"); err != nil || p.REST[0].PerMillion != 3.5 || p.HTTP[0].PerMillion != 1 || p.Messages[0].PerMillion != 1 {
		t.Errorf("--apigw-price: %+v %v", p, err)
	}
	if _, err := ParseAPIGWPrice("3.5,1"); err == nil {
		t.Error("--apigw-price 3.5,1: no error")
	}
}
