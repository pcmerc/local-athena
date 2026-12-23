package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const tgwHeader = `version resource-type account-id tgw-id tgw-attachment-id tgw-src-vpc-account-id tgw-dst-vpc-account-id tgw-src-vpc-id tgw-dst-vpc-id tgw-src-subnet-id tgw-dst-subnet-id tgw-src-eni tgw-dst-eni tgw-src-az-id tgw-dst-az-id tgw-pair-attachment-id srcaddr dstaddr srcport dstport protocol packets bytes start end log-status type packets-lost-no-route packets-lost-blackhole packets-lost-mtu-exceeded packets-lost-ttl-expired tcp-flags region flow-direction pkt-src-aws-service pkt-dst-aws-service`

// tgwLine is a line of the default format: a flow from VPC a to VPC b at
// one of their attachments, with the packets it lost for each reason.
func tgwLine(at time.Time, attachment, src, dst string, port, packets, bytes int, direction, lost string) string {
	pair, dstVPC := "tgw-attach-b", "vpc-b"
	if direction == "egress" {
		pair = "tgw-attach-a"
	}
	if !strings.HasPrefix(lost, "0 0") {
		pair, dstVPC = "-", "-"
	}
	return fmt.Sprintf("6 TransitGateway 123456789012 tgw-1 %s 123456789012 210987654321 vpc-a %s subnet-a subnet-b eni-a eni-b use1-az1 use1-az2 %s %s %s 40000 %d 6 %d %d %d %d OK IPv4 %s 3 us-east-1 %s - -",
		attachment, dstVPC, pair, src, dst, port, packets, bytes, at.Unix(), at.Unix()+60, lost, direction)
}

var (
	tgwAt    = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tgwLines = []string{
		tgwHeader,
		// One flow that got through, at both ends.
		tgwLine(tgwAt, "tgw-attach-a", "10.0.1.5", "10.1.1.5", 443, 10, 4_000_000, "ingress", "0 0 0 0"),
		tgwLine(tgwAt, "tgw-attach-b", "10.0.1.5", "10.1.1.5", 443, 10, 4_000_000, "egress", "0 0 0 0"),
		tgwLine(tgwAt.Add(time.Minute), "tgw-attach-a", "10.0.1.6", "10.9.9.9", 5432, 7, 420, "ingress", "7 0 0 0"),
		tgwLine(tgwAt.Add(2*time.Minute), "tgw-attach-a", "10.0.1.7", "10.9.9.9", 5432, 5, 300, "ingress", "0 5 0 0"),
		tgwLine(tgwAt.Add(3*time.Minute), "tgw-attach-a", "10.0.1.5", "10.1.1.5", 443, 20, 30000, "ingress", "0 0 2 0"),
		strings.Replace(strings.Replace(tgwLine(tgwAt, "tgw-attach-b", "-", "-", 0, 0, 0, "ingress", "- - - -"), " OK ", " NODATA ", 1), " 40000 0 6 0 0 ", " - - - - - ", 1),
		"6 TransitGateway a short line",
	}
	// Another flow log's own fields, with ones local-athena has no column
	// for: a reason for losing packets, and something else.
	tgwCustomLines = []string{
		"tgw-id tgw-attachment-id srcaddr dstaddr bytes start end packets-lost-blackhole packets-lost-some-reason src-nat-addr some-new-field",
		fmt.Sprintf("tgw-2 tgw-attach-c 10.0.2.5 10.1.2.5 900 %d %d 0 4 198.51.100.7 hello", tgwAt.Unix(), tgwAt.Unix()+60),
		fmt.Sprintf("tgw-2 tgw-attach-c 10.0.2.6 10.1.2.5 100 %d %d 0 0 - -", tgwAt.Unix(), tgwAt.Unix()+60),
	}
)

func flowLogFile(dir, id string, at time.Time) string {
	return filepath.Join(dir, "AWSLogs/1/vpcflowlogs/us-east-1", at.Format("2006/01/02"),
		"1_vpcflowlogs_us-east-1_"+id+"_"+at.Format("20060102T1504Z")+"_a1.log.gz")
}

// writeFlowLogs writes a flow log of a VPC and two of transit gateways.
func writeFlowLogs(t *testing.T, dir string) {
	t.Helper()
	writeGz(t, flowLogFile(dir, "fl-0vpc", tgwAt), vpcLines...)
	writeGz(t, flowLogFile(dir, "fl-0tgw1", tgwAt), tgwLines...)
	writeGz(t, flowLogFile(dir, "fl-0tgw1", tgwAt.Add(5*time.Minute)), tgwLines[:2]...)
	writeGz(t, flowLogFile(dir, "fl-0tgw2", tgwAt), tgwCustomLines...)
}

func TestTransitGatewayTable(t *testing.T) {
	dir := t.TempDir()
	writeFlowLogs(t, dir)
	e := open(t, Options{Source: dir})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ts := range st.Tables {
		got = append(got, fmt.Sprintf("%s %d/%d in %d", ts.Table, ts.Rows, ts.UnparsedRows, ts.Files))
	}
	if s := strings.Join(got, ", "); s != "vpc_flow_logs 3/1 in 1, tgw_flow_logs 9/1 in 3" {
		t.Errorf("tables: %s", s)
	}
	for q, want := range map[string]string{
		`SELECT tgw_id, tgw_attachment_id, tgw_pair_attachment_id, tgw_src_vpc_id, tgw_dst_vpc_id, CAST(srcaddr AS VARCHAR), dstport, protocol_name, bytes, flow_direction, packets_lost, loss_reason, fields
		 FROM tgw_flow_logs WHERE tgw_attachment_id = 'tgw-attach-b' AND log_status = 'OK'`: "tgw-1|tgw-attach-b|tgw-attach-a|vpc-a|vpc-b|10.0.1.5|443|TCP|4000000|egress|0|NULL|NULL",
		"SELECT string_agg(loss_reason || ' ' || packets_lost, ', ' ORDER BY time) FROM tgw_flow_logs WHERE tgw_id = 'tgw-1' AND packets_lost > 0": "no route 7, blackhole route 5, MTU exceeded 2",
		"SELECT count(*) FROM tgw_flow_logs WHERE log_status = 'NODATA' AND srcaddr IS NULL AND packets_lost IS NULL":                              "1",
		// A reason and a field added since: counted, named and kept.
		"SELECT packets_lost, loss_reason, src_nat_addr, fields['some-new-field'], fields['packets-lost-some-reason'], cardinality(fields), region FROM tgw_flow_logs WHERE CAST(srcaddr AS VARCHAR) = '10.0.2.5'": "4|some reason|198.51.100.7|hello|4|2|NULL",
		"SELECT packets_lost, loss_reason, src_nat_addr, fields['some-new-field'] FROM tgw_flow_logs WHERE CAST(srcaddr AS VARCHAR) = '10.0.2.6'":                                                                  "0|NULL|NULL|NULL",
	} {
		if got := rowString(t, e, q); got != want {
			t.Errorf("%s:\n got %s\nwant %s", q, got, want)
		}
	}
}

// A transit gateway's flow logs, which were read as a VPC's before they had
// a table, move to it at the next load; and each flow log is looked into
// once, not each of its files.
func TestFlowLogsToldApart(t *testing.T) {
	dir := t.TempDir()
	writeFlowLogs(t, dir)
	for i := range 20 {
		writeGz(t, flowLogFile(dir, "fl-0tgw1", tgwAt.Add(time.Duration(10+i)*time.Minute)), tgwLines[:2]...)
	}
	s3 := newFakeS3(t, dir)
	db := filepath.Join(t.TempDir(), "c.duckdb")
	count := func(e *Engine) string {
		t.Helper()
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, ts := range st.Tables {
			got = append(got, fmt.Sprintf("%s %d", ts.Table, ts.Rows))
		}
		return strings.Join(got, ", ")
	}
	remote := &fakeRemote{s3: s3}
	e := open(t, withHTTPFS(t, Options{Sources: []Source{{Path: "s3://logs/", Remote: remote}}}))
	const want = "vpc_flow_logs 3, tgw_flow_logs 29"
	if got := count(e); got != want || remote.heads != 3 {
		t.Errorf("from S3: %s after %d heads (%v)", got, remote.heads, remote.headed)
	}
	if got := count(e); got != want || remote.heads != 3 {
		t.Errorf("again: %s after %d heads", got, remote.heads)
	}

	// As an older version left it: every line one of a VPC's.
	e = open(t, Options{Source: dir, DBPath: db})
	if got := count(e); got != want {
		t.Fatalf("from the folder: %s", got)
	}
	for _, q := range []string{
		"INSERT INTO vpc_flow_logs (source_file, srcaddr) SELECT source_file, srcaddr FROM tgw_flow_logs",
		"DROP TABLE tgw_flow_logs", "DROP TABLE tgw_flow_logs_unparsed",
		"UPDATE " + filesTable + " SET format = 'vpc'",
	} {
		if _, err := e.DB().Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = open(t, Options{Source: dir, DBPath: db})
	if got := count(e); got != want {
		t.Errorf("after: %s", got)
	}

	// An empty file says nothing for the rest of its flow log.
	if err := os.MkdirAll(filepath.Join(dir, "more"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeGz(t, flowLogFile(filepath.Join(dir, "more"), "fl-0tgw3", tgwAt.Add(-24*time.Hour)))
	writeGz(t, flowLogFile(filepath.Join(dir, "more"), "fl-0tgw3", tgwAt), tgwLines[:2]...)
	if got := count(e); got != "vpc_flow_logs 3, tgw_flow_logs 30" {
		t.Errorf("with an empty file: %s", got)
	}
	// --log-format takes a kind of log by either name.
	for format, want := range map[string]string{"tgw": "tgw_flow_logs 30", "vpc": "vpc_flow_logs 3"} {
		e := open(t, Options{Source: dir, Format: format})
		if got := count(e); got != want {
			t.Errorf("--log-format %s: %s", format, got)
		}
	}
}

func TestTransitGatewayBoard(t *testing.T) {
	dir := t.TempDir()
	writeFlowLogs(t, dir)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	board := func(f DashboardFilter) *Dashboard {
		t.Helper()
		d, err := e.Dashboard(context.Background(), DashboardRequest{Table: "tgw_flow_logs", From: "2026-12-01T10:00:00Z", To: "2026-12-01T11:00:00Z", Filter: f})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	rows := func(d *Dashboard, panel, cols string) string {
		return strings.ReplaceAll(rowsText(t, d.Panels[panel].Result, strings.Fields(cols)...), "\n", ", ")
	}
	d := board(DashboardFilter{})
	if d.Kind != "tgw" || fmt.Sprint(d.Groups) != "[tgw-1 tgw-2]" || d.Labels.Group != "Transit gateway" {
		t.Errorf("kind %s, groups %v, label %s", d.Kind, d.Groups, d.Labels.Group)
	}
	for _, c := range []struct{ panel, cols, want string }{
		{"totals", "flows lost packets_lost no_route blackhole mtu lost_dests lost_sources bytes_in bytes_out sources attachments", "8 | 4 | 18 | 7 | 5 | 2 | 3 | 4 | 8031720 | 4000000 | 5 | 3"},
		{"losses", "error attachment source_vpc flows packets_lost dest port", "no route | tgw-attach-a | vpc-a | 1 | 7 | 10.9.9.9 | 5432, blackhole route | tgw-attach-a | vpc-a | 1 | 5 | 10.9.9.9 | 5432, some reason | tgw-attach-c | - | 1 | 4 | 10.1.2.5 | <nil>, MTU exceeded | tgw-attach-a | vpc-a | 1 | 2 | 10.1.1.5 | 443"},
		{"lost_dests", "dest flows packets_lost sources ports", "10.9.9.9 | 2 | 12 | 2 | 5432, 10.1.2.5 | 1 | 4 | 1 | <nil>, 10.1.1.5 | 1 | 2 | 1 | 443"},
		// The flow seen at both ends counts once.
		{"vpcs", "source_vpc dest_vpc mb flows lost", "vpc-a | vpc-b | 8 | 4 | 1, - | - | 0 | 2 | 1, vpc-a | - | 0 | 2 | 2"},
		{"attachments", "attachment flows lost mb_in mb_out vpc", "tgw-attach-a | 5 | 3 | 8 | 0 | vpc-a, tgw-attach-c | 2 | 1 | 0 | 0 | <nil>, tgw-attach-b | 1 | 0 | 0 | 4 | vpc-b"},
		{"requests", "outcome error client_ip packets_lost", "lost | MTU exceeded | 10.0.1.5 | 2, lost | blackhole route | 10.0.1.7 | 5, lost | no route | 10.0.1.6 | 7, lost | some reason | 10.0.2.5 | 4"},
	} {
		if got := rows(d, c.panel, c.cols); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.panel, got, c.want)
		}
	}
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Action: "lost"}, "4 | 4"},
		{DashboardFilter{Action: "passed", Group: "tgw-1"}, "3 | 0"},
		{DashboardFilter{Error: "no route"}, "1 | 1"},
		{DashboardFilter{Attachment: "tgw-attach-b"}, "1 | 0"},
		{DashboardFilter{VPC: "vpc-b"}, "4 | 1"},
		{DashboardFilter{VPC: "-"}, "4 | 3"},
		{DashboardFilter{VPC: "x' OR 1=1 --"}, "0 | 0"},
		{DashboardFilter{Dest: "10.9.9.9", Port: "5432"}, "2 | 2"},
		{DashboardFilter{ClientIP: "10.0.1.5"}, "4 | 1"},
	} {
		if got := rows(board(c.f), "totals", "flows lost"); got != c.want {
			t.Errorf("%+v: %s, want %s", c.f, got, c.want)
		}
	}
	// The new filters are for this board only.
	if _, err := e.Dashboard(context.Background(), DashboardRequest{Table: "vpc_flow_logs", Filter: DashboardFilter{Attachment: "x"}}); err == nil || !strings.Contains(err.Error(), "attachment filter is not for vpc_flow_logs") {
		t.Errorf("attachment on a VPC's flow logs: %v", err)
	}
}
