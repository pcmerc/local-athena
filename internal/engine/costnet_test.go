package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func costOf(t *testing.T, e *Engine, req DashboardRequest) *Cost {
	t.Helper()
	c, err := e.Cost(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		t.Fatalf("no estimate for %s", req.Table)
	}
	sum, series := 0.0, 0.0
	for _, it := range c.Items {
		sum += it.Total
	}
	for _, h := range c.Series {
		series += h.Cost
	}
	if !near(c.Total, sum) || !near(c.Total, series) {
		t.Errorf("total %v, items %v, series %v", c.Total, sum, series)
	}
	return c
}

func saysAll(t *testing.T, c *Cost, want ...string) {
	t.Helper()
	said := strings.Join(c.Assumptions, "\n")
	for _, w := range want {
		if !strings.Contains(said, w) {
			t.Errorf("the notes lack %q:\n%s", w, said)
		}
	}
}

func saysNone(t *testing.T, c *Cost, not ...string) {
	t.Helper()
	said := strings.Join(c.Assumptions, "\n")
	for _, w := range not {
		if strings.Contains(said, w) {
			t.Errorf("the notes say %q:\n%s", w, said)
		}
	}
}

func itemsOf(c *Cost) map[string]CostItem {
	by := map[string]CostItem{}
	for _, it := range c.Items {
		by[it.Name] = it
	}
	return by
}

const tgwCostHeader = "version resource-type tgw-id tgw-attachment-id tgw-pair-attachment-id tgw-src-vpc-id tgw-dst-vpc-id srcaddr dstaddr srcport dstport protocol packets bytes start end log-status packets-lost-no-route region flow-direction"

func tgwCostLine(tgw, at, pair, srcVPC, dstVPC, bytes string, ts time.Time, status, lost, region, direction string) string {
	src, dst := "10.0.1.5", "10.0.2.6"
	if status != "OK" {
		src, dst = "-", "-"
	}
	return fmt.Sprintf("6 TransitGateway %s %s %s %s %s %s %s 40000 443 6 10 %s %d %d %s %s %s %s", tgw, at, pair, srcVPC, dstVPC, src, dst, bytes, ts.Unix(), ts.Unix()+60, status, lost, region, direction)
}

func TestCostTGW(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	const gb = "1073741824"
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/eu-central-1/2026/12/10/1_vpcflowlogs_eu-central-1_fl-1_20261210T1000Z_a.log.gz"), tgwCostHeader,
		// A flow of a GB logged at both ends: once.
		tgwCostLine("tgw-1", "att-a", "att-b", "vpc-a", "vpc-b", gb, at(0), "OK", "0", "eu-central-1", "ingress"),
		tgwCostLine("tgw-1", "att-b", "att-a", "vpc-a", "vpc-b", gb, at(0), "OK", "0", "eu-central-1", "egress"),
		// From an attachment that logs nothing itself: taken where it went.
		tgwCostLine("tgw-1", "att-b", "att-c", "vpc-c", "vpc-b", gb, at(70), "OK", "0", "eu-central-1", "egress"),
		// From a VPN, and lost: sent in all the same.
		tgwCostLine("tgw-1", "att-vpn", "-", "-", "-", gb, at(71), "OK", "10", "eu-central-1", "ingress"),
		// An attachment with no traffic costs its hours; and one skipped.
		tgwCostLine("tgw-1", "att-idle", "-", "-", "-", "-", at(5), "NODATA", "-", "eu-central-1", "-"),
		tgwCostLine("tgw-1", "att-a", "-", "-", "-", "-", at(6), "SKIPDATA", "-", "eu-central-1", "-"),
		tgwCostLine("tgw-2", "att-x", "att-y", "vpc-x", "vpc-y", "0", at(1), "OK", "0", "xx-moon-1", "ingress"))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "tgw_flow_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	req := DashboardRequest{Table: "tgw_flow_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c := costOf(t, e, req)
	if c.Kind != "tgw" || c.Hours != 2 || len(c.Items) != 2 || len(c.Series) != 2 || c.What() != "transit gateway" {
		t.Fatalf("estimate: %+v", c)
	}
	one := itemsOf(c)["tgw-1"]
	if one.Region != "eu-central-1" || one.Units != 5 || one.Requests != 4 || one.Bytes != 3<<30 || !near(one.HourCost, 5*2*0.06) || !near(one.DataCost, 3*0.02) {
		t.Errorf("tgw-1: %+v", one)
	}
	if two := itemsOf(c)["tgw-2"]; two.Units != 2 || !near(two.Total, 2*2*0.05) {
		t.Errorf("tgw-2: %+v", two)
	}
	if !near(c.Series[0].Cost, 5*0.06+2*0.05+0.02) {
		t.Errorf("series: %+v", c.Series)
	}
	saysAll(t, c, "counted once, where it went in", "$0.020 of it is data from attachments with no VPC", "1 line of the flow log say that some flows weren't recorded (SKIPDATA)",
		"No list price is built in for xx-moon-1: priced as us-east-1.")

	// One gateway; the rest of the filters are named as left out, and a
	// value with a quote in it is a value.
	req.Filter = DashboardFilter{Group: "tgw-2", Port: "443"}
	if c = costOf(t, e, req); len(c.Items) != 1 || c.Items[0].Name != "tgw-2" || fmt.Sprint(c.Ignored) != "[port]" {
		t.Errorf("filtered: %+v", c)
	}
	saysNone(t, c, "no VPC", "SKIPDATA")
	req.Filter = DashboardFilter{Group: "x' OR '1'='1"}
	if c = costOf(t, e, req); len(c.Items) != 0 || c.Total != 0 {
		t.Errorf("quoted: %+v", c)
	}

	p, err := ParseTGWPrice("1,2")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.CostPrices = &CostPrices{TGW: p}
	req.Filter = DashboardFilter{Group: "tgw-1"}
	if c = costOf(t, e, req); !near(c.Total, 5*2*1+3*2) || c.Prices != "--tgw-price: $1 an attachment an hour and $2 a GB" {
		t.Errorf("own prices: %+v", c)
	}

	// The alert goes by the costliest gateway, or the one it is for.
	r, err := ParseAlertRule("cost>5/h")
	if err != nil {
		t.Fatal(err)
	}
	if v, text, detail := r.measureCost(c); !near(v, 8) || text != "tgw-1 at $8.00 an hour" || !strings.HasPrefix(detail, "the costliest transit gateway in the newest") {
		t.Errorf("measured: %v %q %q", v, text, detail)
	}
}

// latticeCostLine is a request (or with no method, a connection passed
// through) to a service.
func latticeCostLine(ts time.Time, service, host, method string, sent, received int) string {
	status := "200"
	if method == "-" {
		status = `"-"`
	}
	return fmt.Sprintf(`{"serviceNetworkArn":"arn:aws:vpc-lattice:eu-west-1:111122223333:servicenetwork/sn-1","requestMethod":%q,"hostHeader":%q,"sourceIpPort":"10.0.0.1:1234","targetIpPort":"10.0.0.2:80","serviceArn":"arn:aws:vpc-lattice:eu-west-1:111122223333:service/%s","requestPath":"/","startTime":"%s","protocol":"HTTP/1.1","responseCode":%s,"bytesReceived":%d,"bytesSent":%d,"duration":5}`,
		method, host, service, ts.UTC().Format("2006-01-02T15:04:05Z"), status, received, sent)
}

func TestCostLattice(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	lines := []string{
		// One service under two names.
		latticeCostLine(at(0), "svc-1", "orders.example.com", "GET", 1<<29, 1<<29),
		latticeCostLine(at(1), "svc-1", "orders.example.com", "GET", 0, 0),
		latticeCostLine(at(61), "svc-1", "svc-1.7d67968.vpc-lattice-svcs.eu-west-1.on.aws", "GET", 1<<30, 0),
		latticeCostLine(at(2), "svc-2", "stock.example.com", "GET", 0, 0),
		latticeCostLine(at(3), "svc-2", "stock.example.com", "-", 0, 0),
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/VpcLattice/AccessLogs/eu-west-1/2026/12/10/sn-1/1_VpcLatticeAccessLogs_eu-west-1_sn-1_20261210T1000Z_a.json.gz"), lines...)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.CostTables(); len(got) != 1 || got[0] != "vpc_lattice_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	req := DashboardRequest{Table: "vpc_lattice_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c := costOf(t, e, req)
	orders := itemsOf(c)["orders.example.com"]
	if c.Kind != "lattice" || len(c.Items) != 2 || orders.Region != "eu-west-1" || orders.Requests != 3 || orders.Billed != 0 || orders.Bytes != 2<<30 ||
		!near(orders.HourCost, 2*0.0275) || !near(orders.DataCost, 2*0.0275) || orders.RequestCost != 0 {
		t.Fatalf("estimate: %+v", c)
	}
	saysAll(t, c, "first 300,000 of an hour", "A connection that a TLS listener passed through")
	saysNone(t, c, "takes in part gets")

	// Any of a service's names picks the whole of it, in an alert too.
	for _, name := range []string{"orders.example.com", "svc-1.7d67968.vpc-lattice-svcs.eu-west-1.on.aws"} {
		req.Filter = DashboardFilter{Group: name}
		if c = costOf(t, e, req); len(c.Items) != 1 || c.Items[0].Requests != 3 || !near(c.Total, 4*0.0275) {
			t.Errorf("%s: %+v", name, c)
		}
		tbl := e.tablesNow()[0]
		w, err := e.costWindow(context.Background(), tbl, at(120), 2*time.Hour, DashboardFilter{Group: name})
		if err != nil || !near(w.Total, c.Total) {
			t.Errorf("%s: alert's %+v %v", name, w, err)
		}
	}
	saysNone(t, c, "TLS listener")
	req.Filter = DashboardFilter{Group: "x' OR '1'='1"}
	if c = costOf(t, e, req); len(c.Items) != 0 {
		t.Errorf("quoted: %+v", c)
	}
}

// Past the free requests of an hour, each is billed; an hour cut short has
// a part of them.
func TestCostLatticeRequests(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.json.gz"), latticeCostLine(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), "svc-1", "orders.example.com", "GET", 0, 0))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// 400,000 requests in each of two hours, made of the one.
	e.db.SetMaxOpenConns(1)
	if _, err := e.db.ExecContext(ctx, `CREATE TEMP TABLE many AS SELECT * REPLACE (time + INTERVAL (i) MILLISECOND * 9 AS time) FROM vpc_lattice_logs, range(800000) AS r(i)`); err != nil {
		t.Fatal(err)
	}
	tbl := *e.tablesNow()[0]
	tbl.name = "many"
	from := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	est := func(to time.Time) *Cost {
		c, err := e.costOf(ctx, &costTarget{tbl: &tbl, spec: tbl.format.Dash, from: from, to: to}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := est(from.Add(2 * time.Hour))
	if it := c.Items[0]; it.Requests != 800000 || it.Billed != 200000 || !near(it.RequestCost, 0.2*0.11) {
		t.Errorf("two hours: %+v", it)
	}
	saysNone(t, c, "takes in part gets")
	// Half an hour: 200,000 requests, 150,000 of them free.
	c = est(from.Add(30 * time.Minute))
	if it := c.Items[0]; it.Requests != 200000 || it.Billed != 50000 {
		t.Errorf("half an hour: %+v", it)
	}
	saysAll(t, c, "An hour that the range takes in part gets that part of its free requests.")
}

func netfwCostLine(firewall, zone string, ts time.Time, body string) string {
	return fmt.Sprintf(`{"firewall_name":%q,"availability_zone":%q,"event_timestamp":"%d","event":{"timestamp":"%s","flow_id":1,"src_ip":"10.0.0.1","src_port":1,"dest_ip":"192.0.2.1","dest_port":443,"proto":"TCP",%s}}`,
		firewall, zone, ts.Unix(), ts.UTC().Format("2006-01-02T15:04:05.000000+0000"), body)
}

func TestCostNetfw(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	flow := `"event_type":"netflow","netflow":{"pkts":10,"bytes":1073741824,"start":"x","end":"y"}`
	alert := `"event_type":"alert","alert":{"action":"blocked","signature_id":1,"signature":"s","severity":1}`
	writeGz(t, filepath.Join(dir, "a.log.gz"),
		netfwCostLine("edge", "eu-west-2a", at(0), flow),
		netfwCostLine("edge", "eu-west-2b", at(65), flow),
		netfwCostLine("edge", "eu-west-2b", at(66), alert),
		// Only alerts and TLS logs: endpoints, and TLS inspection.
		netfwCostLine("inner", "us-west-2-lax-1a", at(1), alert),
		netfwCostLine("inner", "us-west-2-lax-1a", at(2), `"event_type":"tls","tls_error":{"error_message":"x"}`))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := DashboardRequest{Table: "network_firewall_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c := costOf(t, e, req)
	edge, inner := itemsOf(c)["edge"], itemsOf(c)["inner"]
	if c.Kind != "netfw" || edge.Region != "eu-west-2" || edge.Units != 2 || edge.Requests != 3 || edge.Bytes != 2<<30 || edge.InspectCost != 0 ||
		!near(edge.HourCost, 2*2*0.395) || !near(edge.DataCost, 2*0.065) {
		t.Errorf("edge: %+v", edge)
	}
	if inner.Region != "us-west-2" || inner.Units != 1 || !near(inner.HourCost, 2*0.395) || !near(inner.InspectCost, 2*0.38) || inner.Bytes != 0 {
		t.Errorf("inner: %+v", inner)
	}
	saysAll(t, c, "There are no flow logs of inner in the range", "so the GB it processed aren't counted", "inner has TLS logs, in this range or not, which only TLS inspection writes")
	// It inspects TLS in an hour with no TLS log too.
	early := costOf(t, e, DashboardRequest{Table: req.Table, From: "2026-12-10T10:01:00Z", To: "2026-12-10T10:02:00Z"})
	if len(early.Items) != 1 || !near(early.Items[0].InspectCost, 0.38/60) {
		t.Errorf("a minute: %+v", early.Items)
	}
	req.Filter = DashboardFilter{Group: "edge"}
	c = costOf(t, e, req)
	if len(c.Items) != 1 {
		t.Errorf("filtered: %+v", c)
	}
	saysNone(t, c, "no flow logs", "TLS inspection writes")

	p, err := ParseNetfwPrice("1,2")
	if err != nil || p.Advanced != 0.38 {
		t.Fatal(p, err)
	}
	e.opts.CostPrices = &CostPrices{Netfw: p}
	if c = costOf(t, e, req); !near(c.Total, 2*2*1+2*2) || c.Prices != "--netfw-price: $1 an endpoint an hour and $2 a GB" {
		t.Errorf("own prices: %+v", c)
	}
}

func resolverCostLine(ts time.Time, vpc, srcids, firewall string) string {
	return fmt.Sprintf(`{"version":"1.100000","account_id":"1","region":"us-east-1","vpc_id":%q,"query_timestamp":"%s","query_name":"a.example.com.","query_type":"A","query_class":"IN","rcode":"NOERROR","answers":[],"srcaddr":"10.0.0.1","srcport":"1","transport":"UDP","srcids":{%s}%s}`,
		vpc, ts.UTC().Format("2006-01-02T15:04:05.000Z"), srcids, firewall)
}

func TestCostResolver(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) time.Time { return time.Date(2026, 12, 10, 10, m, 0, 0, time.UTC) }
	out := func(ni string) string {
		return `"instance":"i-1","resolver_endpoint":"rslvr-out-1","resolver_network_interface":"` + ni + `"`
	}
	match := `,"firewall_rule_group_id":"rslvr-frg-1","firewall_rule_action":"ALERT","firewall_domain_list_id":"rslvr-fdl-1"`
	writeGz(t, filepath.Join(dir, "a.log.gz"),
		// Two VPCs through one endpoint, of three interfaces.
		resolverCostLine(at(0), "vpc-a", out("rni-1"), ""),
		resolverCostLine(at(1), "vpc-a", out("rni-2"), ""),
		resolverCostLine(at(62), "vpc-b", out("rni-3"), ""),
		// vpc-a has DNS Firewall, as one match shows; vpc-c asks its own.
		resolverCostLine(at(3), "vpc-a", `"instance":"i-1"`, match),
		resolverCostLine(at(4), "vpc-c", `"instance":"i-2"`, ""))
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := DashboardRequest{Table: "resolver_query_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z"}
	c := costOf(t, e, req)
	by := itemsOf(c)
	end, a := by["rslvr-out-1"], by["vpc-a"]
	if c.Kind != "resolver" || len(c.Items) != 4 || c.Items[0].Name != "rslvr-out-1" || !end.Endpoint || end.Units != 3 || end.Billed != 3 || !near(end.HourCost, 3*2*0.125) || !near(end.RequestCost, 3*0.40/1e6) {
		t.Errorf("endpoint: %+v", c.Items)
	}
	if a.Endpoint || a.Requests != 3 || a.Billed != 3 || !near(a.Total, 3*0.60/1e6) || by["vpc-b"].Total != 0 || by["vpc-c"].Requests != 1 || by["vpc-c"].Total != 0 {
		t.Errorf("VPCs: %+v", c.Items)
	}
	saysAll(t, c, "An endpoint is a line of its own", "a VPC with a match anywhere in the logs, in this range or not, is taken to have it on", "2 VPCs had no match")
	saysNone(t, c, "counts as two")

	// DNS Firewall is on in a stretch with no match too.
	early := costOf(t, e, DashboardRequest{Table: req.Table, From: "2026-12-10T10:00:00Z", To: "2026-12-10T10:02:00Z"})
	if a := itemsOf(early)["vpc-a"]; a.Requests != 2 || a.Billed != 2 {
		t.Errorf("two minutes: %+v", early.Items)
	}

	r, err := ParseAlertRule("cost>0.1/h")
	if err != nil {
		t.Fatal(err)
	}
	if v, text, detail := r.measureCost(c); !near(v, 0.375+3*0.40/1e6/2) || !strings.HasPrefix(text, "rslvr-out-1 at $0.38") || !strings.HasPrefix(detail, "the costliest of 4 VPCs and resolver endpoints") {
		t.Errorf("measured: %v %q %q", v, text, detail)
	}

	// One VPC: with it the endpoint it uses, in full, two interfaces at least.
	req.Filter = DashboardFilter{Group: "vpc-b"}
	c = costOf(t, e, req)
	if by = itemsOf(c); len(c.Items) != 2 || by["rslvr-out-1"].Units != 2 || !near(c.Total, 2*2*0.125+0.40/1e6) {
		t.Errorf("filtered: %+v", c.Items)
	}
	saysAll(t, c, "counts as two")

	p, err := ParseResolverPrice("1,2,3")
	if err != nil {
		t.Fatal(err)
	}
	e.opts.CostPrices = &CostPrices{Resolver: p}
	if c = costOf(t, e, req); !near(c.Total, 2*2+2/1e6) || !strings.HasPrefix(c.Prices, "--resolver-price: $1 an endpoint's network interface an hour, $2 a million queries") {
		t.Errorf("own prices: %+v", c)
	}
}

// The first billion queries a month cost more than those past it.
func TestResolverTiers(t *testing.T) {
	p := resolverPrices["us-east-1"]
	if v := perMillion(p.queryTiers(), 2000); !near(v, 0.30) {
		t.Errorf("queries: %v", v)
	}
	if v := perMillion(p.firewallTiers(), 4000); !near(v, 0.45) {
		t.Errorf("firewall: %v", v)
	}
}

// Every region is in each table once, and no price is out of the way.
func TestNetworkPrices(t *testing.T) {
	if n := len(tgwPrices); n != 37 {
		t.Errorf("transit gateway: %d regions", n)
	}
	if n := len(latticePrices); n != 30 {
		t.Errorf("Lattice: %d regions", n)
	}
	if n := len(netfwPrices); n != 36 {
		t.Errorf("Network Firewall: %d regions", n)
	}
	if n := len(resolverPrices); n != 37 {
		t.Errorf("Resolver: %d regions", n)
	}
	for _, r := range []string{"us-east-1", "eu-west-1", "sa-east-1"} {
		if tgwPrices[r].Attachment < 0.05 || latticePrices[r].Service < 0.025 || netfwPrices[r].Endpoint < 0.3 || resolverPrices[r].Interface < 0.1 {
			t.Errorf("%s: %+v %+v %+v %+v", r, tgwPrices[r], latticePrices[r], netfwPrices[r], resolverPrices[r])
		}
	}
}

func TestParseNetworkPrices(t *testing.T) {
	for _, bad := range []string{"", "1", "1,2,3,4", "a,b", "-1,2", "1,NaN"} {
		if _, err := ParseTGWPrice(bad); err == nil || !strings.HasPrefix(err.Error(), "--tgw-price") {
			t.Errorf("tgw %q: %v", bad, err)
		}
		if _, err := ParseLatticePrice(bad); err == nil || !strings.HasPrefix(err.Error(), "--lattice-price") {
			t.Errorf("lattice %q: %v", bad, err)
		}
		if _, err := ParseNetfwPrice(bad); err == nil || !strings.HasPrefix(err.Error(), "--netfw-price") {
			t.Errorf("netfw %q: %v", bad, err)
		}
		if _, err := ParseResolverPrice(bad); err == nil || !strings.HasPrefix(err.Error(), "--resolver-price") {
			t.Errorf("resolver %q: %v", bad, err)
		}
	}
	if p, err := ParseNetfwPrice("$0.4, 0.06, 0.5"); err != nil || *p != (NetfwPrice{0.4, 0.06, 0.5}) {
		t.Errorf("netfw: %+v %v", p, err)
	}
	if p, err := ParseLatticePrice("0.02,0.03,0.1"); err != nil || *p != (LatticePrice{0.02, 0.03, 0.1}) {
		t.Errorf("lattice: %+v %v", p, err)
	}
}

// The sample logs of each get an estimate, with nothing left to the
// default region.
func TestCostNetworkSamples(t *testing.T) {
	for format, table := range map[string]string{"tgw": "tgw_flow_logs", "lattice": "vpc_lattice_logs", "netfw": "network_firewall_logs", "resolver": "resolver_query_logs"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, Seed: 4, Format: format}); err != nil {
				t.Fatal(err)
			}
			e := open(t, Options{Source: dir})
			if _, err := e.Load(context.Background()); err != nil {
				t.Fatal(err)
			}
			c := costOf(t, e, DashboardRequest{Table: table, Last: -1})
			if c.Total <= 0 || len(c.Items) == 0 || c.Items[0].Region != "us-east-1" {
				t.Errorf("%+v", c)
			}
			saysNone(t, c, "priced as us-east-1")
		})
	}
}
