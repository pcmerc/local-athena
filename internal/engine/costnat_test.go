package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// natLog writes a VPC flow log with version 11's fields into dir, each line
// "HH:MM interface kind zone direction src dst bytes next-kind next-id
// next-zone", with resource in the rest.
func natLog(t *testing.T, dir, name, region string, lines ...string) {
	t.Helper()
	out := []string{"interface-id interface-type az-id flow-direction srcaddr dstaddr bytes next-hop-interface-type next-hop-interface-id next-hop-az-id " +
		"next-hop-vpc-id vpc-id resource-id start end action log-status"}
	for _, l := range lines {
		f := strings.Fields(l)
		at, err := time.Parse("2006-01-02 15:04", "2026-12-10 "+f[0])
		if err != nil {
			t.Fatal(err)
		}
		vpc, next, res := "vpc-1", "vpc-1", "-"
		for _, x := range f[11:] {
			switch k, v, _ := strings.Cut(x, "="); k {
			case "vpc":
				vpc = v
			case "next":
				next = v
			case "res":
				res = v
			}
		}
		if f[8] == "-" {
			next = "-"
		}
		action, status := "ACCEPT", "OK"
		switch f[7] {
		case "NODATA", "SKIPDATA":
			action, status, f[7] = "-", f[7], "-"
		}
		if strings.HasPrefix(f[7], "!") {
			action, f[7] = "REJECT", f[7][1:]
		}
		if f[7] != "-" { // in MiB
			f[7] += "048576"
			var mib int64
			fmt.Sscan(strings.TrimSuffix(f[7], "048576"), &mib)
			f[7] = fmt.Sprint(mib << 20)
		}
		out = append(out, strings.Join([]string{strings.Join(f[1:11], " "), next, vpc, res, fmt.Sprint(at.Unix()), fmt.Sprint(at.Unix() + 60), action, status}, " "))
	}
	writeGz(t, filepath.Join(dir, fmt.Sprintf("AWSLogs/111122223333/vpcflowlogs/%s/2026/12/10/111122223333_vpcflowlogs_%s_%s_20261210T1000Z_a.log.gz", region, region, name)), out...)
}

func natCostOf(t *testing.T, o Options, f DashboardFilter) (*Engine, *Cost) {
	t.Helper()
	e := open(t, o)
	if st, err := e.Load(context.Background()); err != nil || st.UnparsedRows != 0 {
		t.Fatalf("load: %+v %v", st, err)
	}
	return e, costOf(t, e, DashboardRequest{Table: "vpc_flow_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z", Filter: f})
}

// The flow log of a whole VPC has each GB at the gateway, in and out, and at
// the interface behind it: it is billed once.
func TestCostNATWholeVPC(t *testing.T) {
	dir := t.TempDir()
	natLog(t, dir, "fl-1", "eu-west-1",
		// 1 GiB out and 3 back, from another zone.
		"10:00 eni-app - euw1-az2 egress 10.0.2.5 203.0.113.5 1024 nat_gateway eni-nat euw1-az1",
		"10:00 eni-nat nat_gateway euw1-az1 ingress 10.0.2.5 10.0.0.9 1024 - eni-app euw1-az2",
		"10:00 eni-nat nat_gateway euw1-az1 egress 10.0.0.9 203.0.113.5 1024 - - -",
		"11:10 eni-nat nat_gateway euw1-az1 ingress 203.0.113.5 10.0.0.9 3072 - - -",
		"11:10 eni-nat nat_gateway euw1-az1 egress 10.0.0.9 10.0.2.5 3072 - eni-app euw1-az2",
		"11:10 eni-app - euw1-az2 ingress 203.0.113.5 10.0.2.5 3072 nat_gateway eni-nat euw1-az1",
		// A scan of the gateway that it answers nothing, and what a network
		// ACL turned away.
		"10:05 eni-nat nat_gateway euw1-az1 ingress 198.51.100.7 10.0.0.9 1 - - -",
		"10:05 eni-app - euw1-az2 egress 10.0.2.5 203.0.113.9 !999 nat_gateway eni-nat euw1-az1",
		// One that was idle, and lines that weren't recorded.
		"10:00 eni-idle nat_gateway euw1-az2 - - - NODATA - - -",
		"10:00 eni-app - euw1-az2 - - - SKIPDATA - - -",
		// Another interface's traffic, and to a transit gateway.
		"10:00 eni-app - euw1-az2 egress 10.0.2.5 10.9.0.5 5000 transit_gateway eni-tgw euw1-az1")
	e, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
	if got := e.CostTables(); len(got) != 1 || got[0] != "vpc_flow_logs" {
		t.Fatalf("cost tables: %v", got)
	}
	nat, idle := itemsOf(c)["eni-nat"], itemsOf(c)["eni-idle"]
	if c.Kind != "nat" || len(c.Items) != 2 || nat.Region != "eu-west-1" || nat.Units != 1 || nat.Bytes != 4<<30 || nat.CrossBytes != 4<<30 ||
		!near(nat.HourCost, 2*0.048) || !near(nat.DataCost, 4*0.048) || !near(nat.CrossCost, 4*0.02) || !nat.NextHop || nat.Regional {
		t.Fatalf("estimate: %+v", c.Items)
	}
	if !near(idle.Total, 2*0.048) || idle.Bytes != 0 || idle.NextHop {
		t.Errorf("idle: %+v", idle)
	}
	if len(c.Series) != 2 || !near(c.Series[0].Cost, 2*0.048+0.048+0.02) || !near(c.Series[1].Cost, 2*0.048+3*0.048+3*0.02) {
		t.Errorf("hours: %+v", c.Series)
	}
	saysAll(t, c, "The GB of eni-nat are what its own interface sent on", "taken to be charged for on both sides, so twice", "1 line of the flow log say", "public IPv4 addresses")
	saysNone(t, c, "nothing coming back", "A regional one", "isn't counted: that takes", "told apart")

	// A filter by next hop picks the gateway, or its kind; no other does.
	for _, x := range []struct {
		f       DashboardFilter
		items   int
		ignored string
	}{
		{DashboardFilter{NextHop: "eni-nat"}, 1, "[]"},
		{DashboardFilter{NextHop: "nat_gateway", Port: "443"}, 2, "[port]"},
		{DashboardFilter{NextHop: "regional_nat_gateway"}, 0, "[]"},
		{DashboardFilter{NextHop: "x' OR '1'='1"}, 0, "[]"},
		{DashboardFilter{Group: "fl-1", Tag: "web"}, 2, "[tag]"},
		{DashboardFilter{Group: "fl-2' OR '1'='1"}, 0, "[]"},
	} {
		got := costOf(t, e, DashboardRequest{Table: "vpc_flow_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T12:00:00Z", Filter: x.f})
		if len(got.Items) != x.items || fmt.Sprint(got.Ignored) != x.ignored {
			t.Errorf("%+v: %d gateways, left out %v", x.f, len(got.Items), got.Ignored)
		}
	}
}

// The flow log of the interfaces behind a gateway has each GB once. What
// came back may not say that it came through it.
func TestCostNATFromBehind(t *testing.T) {
	sent := []string{
		"10:00 eni-a - use1-az1 egress 10.0.1.5 203.0.113.5 1024 nat_gateway eni-nat use1-az1",
		"10:00 eni-b - use1-az2 egress 10.0.2.5 203.0.113.5 1024 nat_gateway eni-nat use1-az1",
		"10:00 eni-b - use1-az2 egress 10.0.2.5 10.9.0.5 1024 transit_gateway eni-tgw use1-az1",
	}
	t.Run("said", func(t *testing.T) {
		dir := t.TempDir()
		natLog(t, dir, "fl-1", "us-east-1", append(sent,
			"10:01 eni-b - use1-az2 ingress 203.0.113.5 10.0.2.5 2048 nat_gateway eni-nat use1-az1")...)
		_, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
		nat := itemsOf(c)["eni-nat"]
		if len(c.Items) != 1 || nat.Bytes != 4<<30 || nat.CrossBytes != 3<<30 || !near(nat.Total, 2*0.045+4*0.045+3*0.02) || nat.Requests != 3 {
			t.Fatalf("estimate: %+v", c.Items)
		}
		saysAll(t, c, "The GB are those the interfaces behind the gateway sent to it and got back")
		saysNone(t, c, "nothing coming back", "doesn't say what came back")
	})
	t.Run("found", func(t *testing.T) {
		dir := t.TempDir()
		natLog(t, dir, "fl-1", "us-east-1", append(sent,
			"11:01 eni-b - use1-az2 ingress 203.0.113.5 10.0.2.5 2048 - - -",
			"11:01 eni-a - use1-az1 ingress 203.0.113.5 10.0.1.5 1024 - - -",
			// From an address it sent nothing to, by another way, and turned away.
			"11:01 eni-a - use1-az1 ingress 198.51.100.7 10.0.1.5 4096 - - -",
			"11:01 eni-b - use1-az2 ingress 10.9.0.5 10.0.2.5 4096 - - -",
			"11:01 eni-c - use1-az2 ingress 203.0.113.5 10.0.2.9 4096 - - -",
			"11:01 eni-b - use1-az2 ingress 203.0.113.5 10.0.2.5 !4096 - - -")...)
		_, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
		nat := itemsOf(c)["eni-nat"]
		if len(c.Items) != 1 || nat.Bytes != 5<<30 || nat.CrossBytes != 3<<30 || nat.Requests != 4 || !near(c.Series[1].Cost, 0.045+3*0.045+2*0.02) {
			t.Fatalf("estimate: %+v %+v", c.Items, c.Series)
		}
		saysAll(t, c, "doesn't say what came back through eni-nat")
		saysNone(t, c, "nothing coming back")
	})
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		natLog(t, dir, "fl-1", "us-east-1", sent...)
		_, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
		if nat := itemsOf(c)["eni-nat"]; nat.Bytes != 2<<30 {
			t.Fatalf("estimate: %+v", c.Items)
		}
		saysAll(t, c, "The logs show nothing coming back through eni-nat, only what was sent")
	})
}

// A regional gateway is billed by the zone, and its lines have the
// gateway's ID in a field of their own.
func TestCostNATRegional(t *testing.T) {
	behind := []string{
		"10:00 eni-a - use1-az1 egress 10.0.1.5 203.0.113.5 1024 regional_nat_gateway - use1-az1",
		"10:00 eni-b - use1-az2 egress 10.0.2.5 203.0.113.5 1024 regional_nat_gateway - use1-az2",
		"10:01 eni-b - use1-az2 ingress 203.0.113.5 10.0.2.5 2048 regional_nat_gateway - use1-az2",
	}
	for i, l := range behind {
		// Its own ID isn't there, but its VPC is.
		behind[i] = strings.Replace(l, "gateway - use", "gateway eni-hidden use", 1)
	}
	own := []string{
		"10:00 - regional_nat_gateway use1-az1 ingress 10.0.1.5 203.0.113.5 1024 - - - res=nat-1",
		"10:00 - regional_nat_gateway use1-az1 egress 107.22.182.139 203.0.113.5 1024 - - - res=nat-1",
		"10:00 - regional_nat_gateway use1-az2 egress 107.22.182.140 203.0.113.5 1024 - - - res=nat-1",
		"10:01 - regional_nat_gateway use1-az2 egress 203.0.113.5 10.0.2.5 2048 - - - res=nat-1",
	}
	for name, lines := range map[string][]string{"behind": behind, "own": own, "both": append(append([]string{}, behind...), own...)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			natLog(t, dir, "fl-1", "us-east-1", lines...)
			_, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
			if len(c.Items) != 1 {
				t.Fatalf("estimate: %+v", c.Items)
			}
			it := c.Items[0]
			want := map[bool]string{true: "eni-hidden", false: "nat-1"}[name == "behind"]
			if it.Name != want || !it.Regional || it.Units != 2 || it.Bytes != 4<<30 || it.CrossBytes != 0 || !near(it.Total, 2*2*0.045+4*0.045) || it.NextHop != (name == "behind") {
				t.Errorf("estimate: %+v", it)
			}
			saysAll(t, c, "A regional one is billed for the hours of each Availability Zone")
		})
	}
}

// Without an ID the gateways are told apart by zone, without zones what
// crosses can't be told, and without a direction neither can what came back.
func TestCostNATFewerFields(t *testing.T) {
	for _, x := range []struct {
		header, line string
		names        string
		bytes        int64
		say, not     string
	}{
		{"interface-id srcaddr dstaddr bytes flow-direction next-hop-interface-type next-hop-az-id", "eni-a 10.0.1.5 203.0.113.5 1073741824 egress nat_gateway use1-az1",
			"NAT gateway in use1-az1", 1 << 30, "told apart by Availability Zone", "both sides"},
		{"interface-id srcaddr dstaddr bytes next-hop-interface-type next-hop-interface-id", "eni-a 10.0.1.5 203.0.113.5 1073741824 nat_gateway eni-nat",
			"eni-nat", 1 << 30, "no flow-direction field", "nothing coming back"},
		// Its own lines: half of what went in and out.
		{"interface-id srcaddr dstaddr bytes interface-type", "eni-nat 10.0.1.5 203.0.113.5 1073741824 nat_gateway",
			"eni-nat", 1 << 29, "that takes the fields az-id and next-hop-az-id", "no flow-direction field"},
		{"srcaddr dstaddr bytes resource-id vpc-id", "10.0.1.5 203.0.113.5 1073741824 nat-0123456789abcdef0 vpc-1",
			"nat-0123456789abcdef0", 1 << 29, "A regional one", "told apart"},
		// Nothing says what is a NAT gateway.
		{"interface-id srcaddr dstaddr bytes", "eni-nat 10.0.1.5 203.0.113.5 1073741824", "", 0, "(version 11), or resource-id", "Not counted"},
	} {
		dir := t.TempDir()
		writeGz(t, filepath.Join(dir, "1_vpcflowlogs_us-gov-west-1_fl-1_20261210T1000Z_a.log.gz"), x.header+" start end action log-status",
			x.line+" 1796896800 1796896860 ACCEPT OK")
		_, c := natCostOf(t, Options{Source: dir}, DashboardFilter{})
		var names []string
		var bytes int64
		for _, it := range c.Items {
			names = append(names, it.Name)
			bytes += it.Bytes
			if it.Region != "us-gov-west-1" || !near(it.HourCost, 2*0.054) {
				t.Errorf("%s: %+v", x.header, it)
			}
		}
		if strings.Join(names, ",") != x.names || bytes != x.bytes {
			t.Errorf("%s: %v, %d bytes", x.header, names, bytes)
		}
		saysAll(t, c, x.say)
		saysNone(t, c, x.not)
	}
}

func TestNATPrices(t *testing.T) {
	if len(natPrices) != 36 {
		t.Errorf("%d regions", len(natPrices))
	}
	for _, bad := range []string{"", "0.045", "a,b", "1,2,3,4", "-1,0", "0.045,NaN"} {
		if _, err := ParseNATPrice(bad); err == nil || !strings.Contains(err.Error(), "--nat-price") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	p, err := ParseNATPrice("0.04,0.03")
	if err != nil || *p != (NATPrice{0.04, 0.03, 0.01}) {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err = ParseNATPrice("0.04,0.03,0"); err != nil || p.Cross != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	dir := t.TempDir()
	natLog(t, dir, "fl-1", "eu-west-1", "10:00 eni-a - euw1-az2 egress 10.0.1.5 203.0.113.5 1024 nat_gateway eni-nat euw1-az1")
	_, c := natCostOf(t, Options{Source: dir, CostPrices: &CostPrices{NAT: p}}, DashboardFilter{})
	if !near(c.Total, 2*0.04+0.03) || !strings.Contains(c.Prices, "--nat-price: $0.04 an hour, $0.03 a GB, and $0 a GB each way") {
		t.Errorf("%v %q", c.Total, c.Prices)
	}
}

// A cost rule watches the NAT gateways too.
func TestCostAlertNAT(t *testing.T) {
	r, err := ParseAlertRule("cost>0.10/h")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ line, text, detail string }{
		{"11:00 eni-a - use1-az2 egress 10.0.1.5 203.0.113.5 2048 nat_gateway eni-nat use1-az1", "eni-nat at $0.18 an hour", "the costliest NAT gateway in the newest 1 h of logs"},
		{"11:00 eni-a - use1-az2 egress 10.0.1.5 203.0.113.5 2048 - - -", "$0 an hour", "no NAT gateway shows in the newest 1 h of logs"},
	} {
		dir := t.TempDir()
		natLog(t, dir, "fl-1", "us-east-1", "10:00 eni-a - use1-az2 egress 10.0.1.5 10.0.1.9 1 - - -", x.line)
		e, _ := natCostOf(t, Options{Source: dir}, DashboardFilter{})
		c, _, unknown, err := e.costNow(context.Background(), e.tablesNow()[0], time.Hour, DashboardFilter{})
		if err != nil || unknown != "" {
			t.Fatal(unknown, err)
		}
		if _, text, detail := r.measureCost(c); text != x.text || detail != x.detail {
			t.Errorf("%s: %s; %s", x.line, text, detail)
		}
	}
}
