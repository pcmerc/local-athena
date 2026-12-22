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
		minutes := 0.0
		if x.kind == "WebSocket" {
			minutes = 3 // c1, from 10:05 to 10:08, at $0.25 a million
		}
		if it.APIType != x.kind || it.Region != x.region || it.Requests != x.requests || it.Billed != x.billed || !near(it.PerMillion, x.rate) ||
			it.KindGuessed != x.guessed || !near(it.ConnMinutes, minutes) || !near(it.Total, float64(x.billed)/1e6*x.rate+minutes*0.25/1e6) {
			t.Errorf("%s: %+v", x.name, it)
		}
	}
	want := (3*3.5 + 2*1 + 2*1 + 1*3.5 + 3*0.25) / 1e6
	if !near(c.Total, want) || !near(c.Series[0].Cost+c.Series[1].Cost, want) || !near(c.Series[1].Cost, 3.5/1e6) {
		t.Errorf("totals: %v %+v (want %v)", c.Total, c.Series, want)
	}
	notes := strings.Join(c.Assumptions, "\n")
	for _, s := range []string{"The logs of zzz/prod don't say which kind of API it is", "512 KB", "32 KB", "1 of the requests were refused", "data out isn't counted", "1 connection came to 3 minutes", "priced as us-east-1"} {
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
	for _, bad := range []string{"3.5,1", "3.5,1,1,0.25,0.09,1", "3.5,1,1,-1"} {
		if _, err := ParseAPIGWPrice(bad); err == nil {
			t.Errorf("--apigw-price %s: no error", bad)
		}
	}
	if p, err := ParseAPIGWPrice("3.5,1,1,0.5,0.1"); err != nil || !p.minutesGiven || p.Minutes != 0.5 || len(p.DataOut) != 1 || p.DataOut[0].PerGB != 0.1 {
		t.Errorf("--apigw-price with minutes and data out: %+v %v", p, err)
	}
	if p, err := ParseAPIGWPrice("3.5,1,1,0"); err != nil || !p.minutesGiven || p.Minutes != 0 || p.DataOut != nil {
		t.Errorf("--apigw-price with free minutes: %+v %v", p, err)
	}
	// Every region API Gateway is priced in has a data-out price.
	for region := range apigwPrices {
		d := dataOutPrices[region]
		if len(d) == 0 || d[len(d)-1].UpTo != 0 || d[0].PerGB < 0.05 || d[0].PerGB > 0.2 {
			t.Errorf("%s data out: %+v", region, d)
		}
	}
}

// TestCostAPIGatewayDataAndMinutes: data out from the responses' sizes,
// and WebSocket connection minutes from connects and disconnects.
func TestCostAPIGatewayDataAndMinutes(t *testing.T) {
	dir := t.TempDir()
	at := func(h, m int) time.Time { return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC) }
	const (
		rest = "abc123.execute-api.eu-west-1.amazonaws.com"
		priv = "pqr456-vpce-0123456789abcdef0.execute-api.eu-west-1.vpce.amazonaws.com"
		ws   = "ghi789.execute-api.us-east-1.amazonaws.com"
		noEv = "jkl012.execute-api.us-east-1.amazonaws.com"
		noID = "mno345.execute-api.us-east-1.amazonaws.com"
		gb   = 1 << 30
	)
	r := func(h, m int, domain string, size int64) string {
		f := map[string]string{"httpMethod": "GET", "resourcePath": "/files/{id}", "path": "/files/1", "domainName": domain}
		if size >= 0 {
			f["responseLength"] = fmt.Sprint(size)
		}
		return apigwEntry(t, at(h, m), 200, f)
	}
	w := func(h, m int, domain, conn, event, route string) string {
		f := map[string]string{"domainName": domain, "routeKey": route}
		if conn != "" {
			f["connectionId"] = conn
		}
		if event != "" {
			f["eventType"] = event
		}
		return apigwEntry(t, at(h, m), 200, f)
	}
	lines := []string{
		r(10, 1, rest, gb), r(10, 2, rest, gb), r(11, 3, rest, gb), r(11, 4, rest, -1),
		r(10, 5, priv, 512<<20),
		// c1: 3 minutes. c2: only a message, so the API's first entry to
		// its last, cut at 2 hours. c3: no disconnect, to the last entry,
		// cut. c4: 150 minutes, cut. c5: no connect, from the first.
		w(10, 5, ws, "c1", "CONNECT", "$connect"), w(10, 8, ws, "c1", "DISCONNECT", "$disconnect"),
		w(10, 6, ws, "c2", "MESSAGE", "send"),
		w(10, 10, ws, "c3", "CONNECT", "$connect"),
		w(10, 20, ws, "c4", "CONNECT", "$connect"), w(12, 50, ws, "c4", "DISCONNECT", "$disconnect"),
		w(10, 30, ws, "c5", "DISCONNECT", "$disconnect"),
		// Connection IDs but no events; events but no connection IDs.
		w(10, 40, noEv, "x1", "", "send"), w(10, 41, noEv, "x1", "", "send"),
		w(10, 42, noID, "", "MESSAGE", "send"),
	}
	writeGz(t, filepath.Join(dir, "apigw", "amazon-apigateway-demo-1-2026-12-10-10-00-00-a.gz"), lines...)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	req := DashboardRequest{Table: "apigw_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T13:00:00Z"}
	c, err := e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CostItem{}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	// 3 GB at eu-west-1's first tier, $0.09 a GB: a month at this rate is
	// 730 GB, well inside it.
	if it := by[rest]; it.Bytes != 3*gb || !near(it.TransferCost, 3*0.09) || !near(it.Total, 4*3.5/1e6+3*0.09) {
		t.Errorf("rest: %+v", it)
	}
	// A private API's region comes from its VPC endpoint's name; its data
	// out isn't billed.
	if it := by[priv]; it.Region != "eu-west-1" || it.Bytes != 0 || it.TransferCost != 0 {
		t.Errorf("private: %+v", it)
	}
	minutes := 3.0 + 120 + 120 + 120 + 25
	if it := by[ws]; it.Connections != 5 || !near(it.ConnMinutes, minutes) || !near(it.MinuteCost, minutes*0.25/1e6) {
		t.Errorf("websocket: %+v", it)
	}
	if it := by[noEv]; it.APIType != "WebSocket" || it.Connections != 0 || it.MinuteCost != 0 {
		t.Errorf("no events: %+v", it)
	}
	if it := by[noID]; it.APIType != "WebSocket" || it.Connections != 0 || it.MinuteCost != 0 {
		t.Errorf("no connection IDs: %+v", it)
	}
	sum := 0.0
	for _, h := range c.Series {
		sum += h.Cost
	}
	if !near(sum, c.Total) || len(c.Series) != 3 {
		t.Errorf("series %+v add up to %v, total %v", c.Series, sum, c.Total)
	}
	notes := strings.Join(c.Assumptions, "\n")
	for _, s := range []string{
		"5 connections came to 388 minutes",
		"2 opened before the range are counted from its first entry; 2 still open at its end to its last; 3 are cut at 2 hours",
		"The logs of " + noID + " don't give connection IDs",
		"The logs of " + noEv + " don't show connects and disconnects",
		"$context.responseLength), at the region's internet data-out price",
		"don't give a size",
		"their 512.0 MB aren't counted",
		"the first 100 GB of data out a month",
	} {
		if !strings.Contains(notes, s) {
			t.Errorf("no %q in\n%s", s, notes)
		}
	}
	if strings.Contains(notes, "Requests only") {
		t.Errorf("an old note: %s", notes)
	}

	// Your own prices for minutes and data out; the rest at list prices.
	e.opts.CostPrices = &CostPrices{APIGW: must(ParseAPIGWPrice("3.5,1,1,0.5,0.1"))}
	c, err = e.Cost(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	if !near(by[rest].TransferCost, 3*0.1) || !near(by[ws].MinuteCost, minutes*0.5/1e6) ||
		!strings.Contains(c.Prices, "$0.5 a million connection minutes, $0.1 a GB of data out") || strings.Contains(c.Prices, "for the rest") {
		t.Errorf("--apigw-price 3.5,1,1,0.5,0.1: %s %+v %+v", c.Prices, by[rest], by[ws])
	}
	e.opts.CostPrices = &CostPrices{APIGW: must(ParseAPIGWPrice("3.5,1,1"))}
	if c, err = e.Cost(ctx, req); err != nil || !strings.Contains(c.Prices, "list prices of "+CostPricesAsOf+" for the rest") {
		t.Errorf("--apigw-price 3.5,1,1: %s %v", c.Prices, err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
