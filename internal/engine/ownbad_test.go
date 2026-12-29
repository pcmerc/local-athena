package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The addresses badListsFixture's lists have.
const (
	badC2  = "1.10.16.5"
	badTwo = "45.14.33.9"
)

var ownBadAt = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

// ownBadLogs: a day at the door, and three servers that call out. In VPC
// flow logs with and without TCP flags, transit gateway, firewall and DNS
// logs.
func ownBadLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	n := 0
	when := func() time.Time { n++; return ownBadAt.Add(time.Duration(n) * time.Second) }
	vpc := func(src, dst string, sport, dport, proto, bytes int, action, flags string) string {
		at := when().Unix()
		return fmt.Sprintf("eni-1 %s %s %d %d %d 5 %d %d %d %s OK %s", src, dst, sport, dport, proto, bytes, at, at+30, action, flags)
	}
	// Each has a line from two hours before, for a backtest's windows.
	early := ownBadAt.Add(-2 * time.Hour)
	lines := []string{"interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status tcp-flags",
		fmt.Sprintf("eni-1 10.0.1.5 198.51.100.9 41000 443 6 5 900 %d %d ACCEPT OK 3", early.Unix(), early.Unix()+30)}
	for i := range 40 {
		lines = append(lines, vpc("10.0.1.5", "198.51.100.9", 41000+i, 443, 6, 900, "ACCEPT", "3"))
	}
	lines = append(lines,
		// A scanner on a list, answered; and turned away.
		vpc(badTwo, "10.0.1.5", 51000, 443, 6, 400, "ACCEPT", "2"),
		vpc("10.0.1.5", badTwo, 443, 51000, 6, 4000, "ACCEPT", "18"),
		vpc("10.0.1.5", badTwo, 443, 51000, 6, 4000, "ACCEPT", "0"),
		vpc(badTwo, "10.0.1.6", 51001, 22, 6, 40, "REJECT", "2"),
		// A server that calls out: to begin with, further on, over UDP,
		// and once from a port a NAT gateway would use.
		vpc("10.0.3.99", badC2, 42000, 443, 6, 5_000_000, "ACCEPT", "2"),
		vpc("10.0.3.99", badC2, 42000, 443, 6, 5_000_000, "ACCEPT", "0"),
		vpc(badC2, "10.0.3.99", 443, 42000, 6, 7000, "ACCEPT", "18"),
		vpc("10.0.3.99", badC2, 42001, 53, 17, 100, "ACCEPT", "0"),
		vpc("10.0.3.98", badC2, 5000, 8443, 6, 60, "REJECT", "2"),
		// A ping: nobody's connection.
		vpc("10.0.1.5", badC2, 0, 0, 1, 60, "ACCEPT", "0"),
	)
	writeGz(t, flowLogFile(dir, "fl-0vpc", ownBadAt), lines...)

	writeGz(t, flowLogFile(dir, "fl-0tgw1", ownBadAt), tgwHeader,
		tgwLine(early, "tgw-attach-a", "10.0.1.5", "10.1.1.5", 443, 10, 4_000_000, "ingress", "0 0 0 0"),
		tgwLine(ownBadAt, "tgw-attach-a", "10.0.1.5", "10.1.1.5", 443, 10, 4_000_000, "ingress", "0 0 0 0"),
		tgwLine(ownBadAt, "tgw-attach-a", "10.0.3.99", badC2, 443, 10, 2_000_000, "ingress", "0 0 0 0"),
		tgwLine(ownBadAt, "tgw-attach-b", "10.0.3.99", badC2, 443, 10, 2_000_000, "egress", "0 0 0 0"),
		tgwLine(ownBadAt, "tgw-attach-a", "10.0.3.97", badTwo, 443, 7, 420, "ingress", "7 0 0 0"))

	fwAt := func(at time.Time, src string, sport int, dst string, dport int, more string) string {
		return fmt.Sprintf(`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":"%d","event":{"timestamp":"%s","flow_id":2,"src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"TCP",%s}}`,
			at.Unix(), at.Format("2006-01-02T15:04:05.000000+0000"), src, sport, dst, dport, more)
	}
	fw := func(src string, sport int, dst string, dport int, more string) string {
		return fwAt(when(), src, sport, dst, dport, more)
	}
	flow := `"event_type":"netflow","netflow":{"pkts":12,"bytes":3000000}`
	writeGz(t, filepath.Join(dir, "AWSLogs/1/network-firewall/flow/us-east-1/edge-fw/2026/12/10/10/1_network-firewall_flow_us-east-1_edge-fw_202612101000_a.log.gz"),
		fwAt(early, "10.0.1.5", 40000, "198.51.100.9", 443, flow),
		fw("10.0.1.5", 40000, "198.51.100.9", 443, flow),
		fw("10.0.3.99", 40000, badC2, 443, flow),
		fw(badC2, 443, "10.0.3.99", 40000, flow),
		fw("10.0.3.99", 40002, badC2, 443, `"event_type":"alert","alert":{"action":"blocked","signature_id":1,"signature":"s","severity":1}`),
		fw(badTwo, 50000, "10.0.1.5", 443, flow))

	dns := func(name, src, answers string) string {
		return strings.Replace(dnsLine(when(), name, "A", "NOERROR", src, ""), `"answers":[]`, `"answers":[`+answers+`]`, 1)
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcdnsquerylogs/vpc-1/2026/12/10/1_vpcdnsquerylogs_vpc-1_20261210T1000Z_a.log.gz"),
		dnsLine(early, "www.example.com", "A", "NOERROR", "10.0.1.5", ""),
		dns("www.example.com", "10.0.1.5", `{"Rdata":"198.51.100.9","Type":"A","Class":"IN"}`),
		dns("none.example.com", "10.0.1.5", ""),
		dns("cdn.evil.example", "10.0.3.99", `{"Rdata":"edge.evil.example.","Type":"CNAME","Class":"IN"},{"Rdata":"1.10.16.5","Type":"A","Class":"IN"}`),
		dns("cdn.evil.example", "10.0.3.99", `{"Rdata":"1.10.16.5","Type":"A","Class":"IN"}`),
		dns("cdn.evil.example", "10.0.3.98", `{"Rdata":"1.10.16.5","Type":"A","Class":"IN"}`))
	return dir
}

func TestOwnServersKnownBad(t *testing.T) {
	ctx := context.Background()
	dir := ownBadLogs(t)
	e := load(t, Options{Source: dir, IPRanges: badListsFixture(t, false)})
	const drop, both = "Spamhaus DROP SBL611024", "Spamhaus DROP SBL256894; Feodo Tracker"
	flowCols := []string{"what", "client_ip", "dest", "list", "flows", "stopped", "mb", "ports"}
	for _, c := range []struct {
		table, want string
		cols        []string
	}{
		{"vpc_flow_logs", "your side connected out | 10.0.3.99 | 1.10.16.5 | " + both + " | 3 | 0 | 10 | 53, 443\n" +
			"your side connected out | 10.0.3.98 | 1.10.16.5 | " + both + " | 1 | 1 | 0 | 8443\n" +
			"it connected in | 45.14.33.9 | 10.0.1.5 | " + drop + " | 1 | 0 | 0 | 443", flowCols},
		{"tgw_flow_logs", "your side connected out | 10.0.3.99 | 1.10.16.5 | " + both + " | 2 | 0 | 2 | 443\n" +
			"your side connected out | 10.0.3.97 | 45.14.33.9 | " + drop + " | 1 | 1 | 0 | 443", flowCols},
		{"network_firewall_logs", "your side connected out | 10.0.3.99 | 1.10.16.5 | " + both + " | 2 | 1 | 3 | 443\n" +
			"it connected in | 45.14.33.9 | 10.0.1.5 | " + drop + " | 1 | 0 | 3 | 443", flowCols},
		{"resolver_query_logs", "cdn.evil.example | 1.10.16.5 | " + both + " | 3 | 2 | 10.0.3.99",
			[]string{"domain", "dest", "list", "queries", "clients", "client_ip"}},
	} {
		req := DashboardRequest{Table: c.table, From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
		if got := rowsText(t, panel(t, e, req, "known_bad"), c.cols...); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.table, got, c.want)
		}
	}

	rules := []string{"vpc knownbad>0", "tgw knownbad>0", "netfw knownbad>0/1h", "resolver knownbad>0", "vpc knownbad>5%"}
	for _, s := range rules {
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		e.opts.Alerts = append(e.opts.Alerts, r)
	}
	var got []string
	for _, c := range e.checkAlerts(ctx, ownBadAt.Add(time.Hour)) {
		got = append(got, c.Rule+": "+c.Value+"; "+c.Detail)
	}
	want := []string{
		"vpc knownbad>0: 4 flows to known-bad addresses; of 50 flows in the newest 15 min of logs, most from `10.0.3.99`",
		"tgw knownbad>0: 3 flows to known-bad addresses; of 4 flows in the newest 15 min of logs, most from `10.0.3.99`",
		"netfw knownbad>0/1h: 2 events to known-bad addresses; of 5 events in the newest 1 h of logs, most from `10.0.3.99`",
		"resolver knownbad>0: 3 queries answered with a known-bad address; of 5 queries in the newest 15 min of logs, most from `10.0.3.99`",
		"vpc knownbad>5%: 8.0% flows to known-bad addresses; 4 of 50 flows in the newest 15 min of logs, most from `10.0.3.99`",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for s, b := range backtest(t, e, BacktestOptions{}, rules[:4]...) {
		if b.Error != "" || b.Fired != 1 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}
	d, err := e.Digest(ctx, ownBadAt, ownBadAt.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(d.Lines(), "\n"); !strings.Contains(s, "4 flows to known-bad addresses") || !strings.Contains(s, "3 queries answered with a known-bad address") {
		t.Errorf("digest:\n%s", s)
	}

	// Compared before and after, or with the normal range, it isn't.
	if _, err := ParseAlertRule("vpc anomaly:knownbad"); err == nil || !strings.Contains(err.Error(), "vpc anomaly takes rejected, flows") {
		t.Errorf("anomaly: %v", err)
	}

	// Without the lists there is no panel, and a rule says what to do rather
	// than that all is well.
	e = load(t, Options{Source: dir})
	d2, err := e.Dashboard(ctx, DashboardRequest{Table: "vpc_flow_logs"})
	if err != nil || d2.Panels["known_bad"] != nil {
		t.Errorf("without lists: %v %v", err, d2.Panels["known_bad"])
	}
	r, _ := ParseAlertRule("vpc knownbad>0")
	e.opts.Alerts = []AlertRule{r}
	e.checkAlerts(ctx, ownBadAt.Add(time.Hour))
	if a := e.Alerts(); len(a) != 1 || a[0].Firing || !strings.Contains(a[0].Error, "ipranges download known-bad") {
		t.Errorf("rule without lists: %+v", a)
	}
	if b := backtest(t, e, BacktestOptions{}, "vpc knownbad>0")["vpc knownbad>0"]; b.Error != ErrNoBadLists.Error() {
		t.Errorf("backtest without lists: %+v", b)
	}
	if d, err := e.Digest(ctx, ownBadAt, ownBadAt.Add(24*time.Hour)); err != nil || strings.Contains(strings.Join(d.Lines(), "\n"), "known-bad") {
		t.Errorf("digest without lists: %v", err)
	}
	// Nor where only labels of the addresses are stored.
	e = load(t, Options{Source: dir, IPRanges: badListsFixture(t, false), Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")})
	if err := e.ruleLists(r); !errors.Is(err, errAddressesHidden) {
		t.Errorf("addresses hidden: %v", err)
	}
	if d, err := e.Dashboard(ctx, DashboardRequest{Table: "vpc_flow_logs"}); err != nil || d.Panels["known_bad"] != nil {
		t.Errorf("addresses hidden: %v", err)
	}
}
