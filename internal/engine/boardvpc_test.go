package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

// Version 11's fields: the tags of what a flow was logged at, and where the
// traffic goes next. The header's names can end in a digit (instance-tag-2),
// a tag's value is percent-encoded, and a field with no column of its own is
// in fields.
func TestVPCTagsAndNextHops(t *testing.T) {
	dir := t.TempDir()
	header := "interface-id srcaddr dstaddr dstport protocol bytes start end action log-status az-id flow-direction " +
		"interface-type next-hop-interface-id next-hop-interface-type next-hop-az-id instance-tag instance-tag-2 asg-tag interface-tag eks-pod-name"
	line := func(eni, src, dst, port, bytes, action, rest string) string {
		return strings.Join([]string{eni, src, dst, port, "6", bytes, "1796896800", "1796896860", action, "OK", rest}, " ")
	}
	const nat = "eni-0e1 nat_gateway use1-az1"
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1/2026/12/10/1_vpcflowlogs_us-east-1_fl-1_20261210T1000Z_h.log.gz"),
		header,
		line("eni-0a1", "10.0.1.5", "192.0.2.10", "443", "3000000", "ACCEPT", "use1-az1 egress - "+nat+" web%2D1 production - - shop%2D7d9f"),
		line("eni-0a2", "10.0.3.5", "192.0.2.10", "443", "5000000", "ACCEPT", "use1-az2 egress - "+nat+" Jos%C3%A9%27s%20box production - - -"),
		line("eni-0a2", "10.0.3.5", "10.20.0.9", "5432", "1000000", "ACCEPT", "use1-az2 egress - eni-0b1 transit_gateway use1-az2 Jos%C3%A9%27s%20box production - - -"),
		line("eni-0a3", "203.0.113.9", "10.0.1.7", "22", "40", "REJECT", "use1-az1 ingress network_load_balancer - - - - - fleet production -"),
		line("eni-0a4", "203.0.113.9", "10.0.1.8", "22", "40", "REJECT", "use1-az1 ingress - - - - - - - - -"))
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	st, err := e.Load(ctx)
	if err != nil || st.Rows != 5 || st.UnparsedRows != 0 {
		t.Fatalf("%d rows, %d unparsed: %v", st.Rows, st.UnparsedRows, err)
	}
	if got := fmt.Sprint(one(t, e, `SELECT count(*) FILTER (WHERE instance_tag = 'José''s box'), any_value(fields['eks-pod-name']),
		count(*) FILTER (WHERE interface_type = 'network_load_balancer'), count(asg_tag), count(asg_tag_2) FROM vpc_flow_logs`)); got != "[2 shop%2D7d9f 1 1 0]" {
		t.Errorf("columns: %s", got)
	}
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(ctx, DashboardRequest{Table: "vpc_flow_logs", Last: -1, Filter: f})
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		return d
	}
	rows := func(d *Dashboard, panel, cols string) string {
		if d.Panels[panel] == nil {
			return "no panel"
		}
		var out []string
		for i := range d.Panels[panel].Result.Rows {
			var r []string
			for _, c := range strings.Fields(cols) {
				r = append(r, col(t, d.Panels[panel].Result, i, c))
			}
			out = append(out, strings.Join(r, " "))
		}
		return strings.Join(out, ", ")
	}
	d := board(DashboardFilter{})
	for _, c := range []struct{ panel, cols, want string }{
		{"totals", "flows next_hops nat_bytes", "5 3 8000000"},
		{"tags", "tag field flows rejected mb mb_out interfaces", "production instance-tag-2 3 0 9 9 2, José's box instance-tag 2 0 6 6 1, " +
			"web-1 instance-tag 1 0 3 3 1, fleet asg-tag 1 1 0 <nil> 1, production interface-tag 1 1 0 <nil> 1"},
		{"next_hops", "next_hop type flows mb mb_other_az interfaces most_from", "eni-0e1 nat_gateway 2 8 5 2 José's box, eni-0b1 transit_gateway 1 1 <nil> 1 José's box"},
		{"interfaces", "interface type tag flows", "eni-0a2 <nil> José's box 2, eni-0a1 <nil> web-1 1, eni-0a3 network_load_balancer fleet 1, eni-0a4 <nil> <nil> 1"},
	} {
		if got := rows(d, c.panel, c.cols); got != c.want {
			t.Errorf("%s: %s, want %s", c.panel, got, c.want)
		}
	}
	// A tag filter is for the flows that have it, whatever it is of; a next
	// hop's for the interface or for what it is of.
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Tag: "production"}, "4"},
		{DashboardFilter{Tag: "José's box", NextHop: "nat_gateway"}, "1"},
		{DashboardFilter{NextHop: "eni-0b1"}, "1"},
		{DashboardFilter{Tag: "x' OR 1=1 --"}, "0"},
		{DashboardFilter{NextHop: "internet"}, "0"},
	} {
		if got := rows(board(c.f), "totals", "flows"); got != c.want {
			t.Errorf("%+v: %s flows, want %s", c.f, got, c.want)
		}
	}
	// Another board has neither.
	if (DashboardFilter{Tag: "x"}).boardOnly() == nil {
		t.Error("an HTTP log took a tag filter")
	}
	// An alert rule can be for a tag.
	r, err := ParseAlertRule(`vpc tag="José's box" rejected>10%`)
	if err != nil || r.Filter.Tag != "José's box" {
		t.Fatalf("%+v: %v", r, err)
	}
	if _, err := ParseAlertRule(`vpc next_hop=nat_gateway rejected>10%`); err == nil {
		t.Error("a rule for a next hop")
	}
}

// A flow log without the fields has neither list, and says so in no panel.
func TestVPCWithoutTags(t *testing.T) {
	dir := t.TempDir()
	writeEveryFormat(t, dir)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "vpc_flow_logs", Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if d.Panels["tags"] != nil || d.Panels["next_hops"] != nil || d.Panels["interfaces"] == nil {
		t.Errorf("panels: tags %v, next hops %v", d.Panels["tags"], d.Panels["next_hops"])
	}
}

// The sample's flow log has them, with a NAT gateway in another zone than
// the workers behind it.
func TestVPCSampleTags(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "vpc", Days: 1, Rows: 2000, Seed: 5}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir})
	st, err := e.Load(context.Background())
	if err != nil || st.UnparsedRows != 0 {
		t.Fatalf("%d unparsed: %v", st.UnparsedRows, err)
	}
	if got := fmt.Sprint(one(t, e, `SELECT count(DISTINCT instance_tag), count(*) FILTER (WHERE instance_tag = 'order-worker' AND az_id <> next_hop_az_id) > 50,
		count(*) FILTER (WHERE next_hop_interface_type = 'nat_gateway') > 100, count(fields) FROM vpc_flow_logs`)); got != "[2 true true 0]" {
		t.Errorf("sample: %s", got)
	}
}
