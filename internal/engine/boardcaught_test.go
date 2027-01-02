package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestParseBoardCaught(t *testing.T) {
	for in, want := range map[string]string{
		"vpc scans":                             "vpc scans|vpc|scans|1h0m0s",
		"TGW  Scans / 30M":                      "tgw scans/30m|tgw|scans|30m0s",
		"netfw scans:inside":                    "netfw scans:inside|netfw|scans:inside|1h0m0s",
		"vpc scans:inside/1h":                   "vpc scans:inside|vpc|scans:inside|1h0m0s",
		"resolver tunnels/2h":                   "resolver tunnels/2h|resolver|tunnels|2h0m0s",
		"cloudtrail newplaces":                  "cloudtrail newplaces|cloudtrail|newplaces|1h0m0s",
		"cloudtrail newplaces:countries/24h":    "cloudtrail newplaces:countries/24h|cloudtrail|newplaces:countries|24h0m0s",
		"cloudtrail region=us-east-1 newplaces": "cloudtrail region=us-east-1 newplaces|cloudtrail|newplaces|1h0m0s",
		"vpc port=22 scans ":                    "vpc port=22 scans|vpc|scans|1h0m0s",
	} {
		r, err := ParseAlertRule(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := fmt.Sprintf("%s|%s|%s|%s", r.Text, r.Kind, r.Metric, r.Window); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
		if again, err := ParseAlertRule(r.Text); err != nil || again.Text != r.Text || again.Window != r.Window {
			t.Errorf("%q read back: %+v %v", r.Text, again, err)
		}
		if r.threshold() != "none new" {
			t.Errorf("%q: over %s", in, r.threshold())
		}
	}
	for in, want := range map[string]string{
		"vpc tunnels":         "tunnels is for resolver; vpc rules take",
		"resolver scans":      "scans is for vpc, tgw, netfw",
		"waf newplaces":       "newplaces is for cloudtrail",
		"vpc scans/25h":       "1m to 24h",
		"vpc scans>5":         "vpc rules take",
		"scans":               "scans is for netfw, tgw, vpc logs: write the kind of log first, netfw scans",
		"tunnels/1h":          "tunnels is for resolver logs: write the kind of log first, resolver tunnels/1h",
		"newplaces:countries": "newplaces:countries is for cloudtrail logs",
		"vpc nonsense>5":      "scans, scans:inside",
	} {
		if r, err := ParseAlertRule(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", in, r, err, want)
		}
	}
}

// scanLogs: in each kind of flow log somebody from outside who tries one
// server's ports and finds one open, a server that tries one port of its
// neighbours, somebody who tries too few, and late answers to a server's own
// connections, which are turned away on as many ports.
func scanLogs(t *testing.T) string {
	t.Helper()
	flows := []scanFlow{{"203.0.113.9", "10.0.1.5", 40000, 443, false}}
	for i := range 25 {
		flows = append(flows, scanFlow{"203.0.113.9", "10.0.1.5", 40001 + i, 20 + i, true}, scanFlow{"203.0.113.9", "10.0.1.6", 41001 + i, 22, true})
	}
	for i := range 30 {
		flows = append(flows, scanFlow{"10.0.3.99", fmt.Sprintf("10.0.4.%d", 10+i), 42000 + i, 445, true},
			scanFlow{"198.51.100.7", "10.0.1.5", 443, 50000 + i, true})
	}
	for i := range scanMany - 1 {
		flows = append(flows, scanFlow{"203.0.113.10", "10.0.1.5", 43000 + i, 1000 + i, true})
	}
	return flowLogsOf(t, flows)
}

type scanFlow struct {
	src, dst     string
	sport, dport int
	stopped      bool
}

// flowLogsOf writes flows as each kind of flow log, a second apart, after an
// ordinary one three hours earlier.
func flowLogsOf(t *testing.T, flows []scanFlow) string {
	t.Helper()
	dir := t.TempDir()
	early := ownBadAt.Add(-3 * time.Hour)
	vpc := []string{"interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status tcp-flags",
		fmt.Sprintf("eni-1 10.0.1.5 198.51.100.9 41000 443 6 5 900 %d %d ACCEPT OK 3", early.Unix(), early.Unix()+30)}
	tgw := []string{tgwHeader, tgwLine(early, "tgw-attach-a", "10.0.1.5", "10.1.1.5", 443, 10, 4_000_000, "ingress", "0 0 0 0")}
	fwLine := func(at time.Time, f scanFlow) string {
		more := `"event_type":"netflow","netflow":{"pkts":12,"bytes":3000}`
		if f.stopped {
			more = `"event_type":"alert","alert":{"action":"blocked","signature_id":1,"signature":"s","severity":1}`
		}
		return fmt.Sprintf(`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":"%d","event":{"timestamp":"%s","flow_id":2,"src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"TCP",%s}}`,
			at.Unix(), at.Format("2006-01-02T15:04:05.000000+0000"), f.src, f.sport, f.dst, f.dport, more)
	}
	fw := []string{fwLine(early, scanFlow{"10.0.1.5", "198.51.100.9", 40000, 443, false})}
	for i, f := range flows {
		at := ownBadAt.Add(time.Duration(i) * time.Second)
		action, flags, lost, tcp := "ACCEPT", "2", "0 0 0 0", " 3 us-east-1 "
		if f.stopped {
			action, lost = "REJECT", "3 0 0 0"
		}
		if f.sport == 443 {
			flags, tcp = "18", " 18 us-east-1 "
		}
		vpc = append(vpc, fmt.Sprintf("eni-1 %s %s %d %d 6 1 40 %d %d %s OK %s", f.src, f.dst, f.sport, f.dport, at.Unix(), at.Unix()+30, action, flags))
		tgw = append(tgw, strings.Replace(tgwLine(at, "tgw-attach-a", f.src, f.dst, f.dport, 3, 120, "ingress", lost), " 3 us-east-1 ", tcp, 1))
		fw = append(fw, fwLine(at, f))
	}
	writeGz(t, flowLogFile(dir, "fl-0vpc", ownBadAt), vpc...)
	writeGz(t, flowLogFile(dir, "fl-0tgw1", ownBadAt), tgw...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/network-firewall/alert/us-east-1/edge-fw/2026/12/10/10/1_network-firewall_alert_us-east-1_edge-fw_202612101000_a.log.gz"), fw...)
	return dir
}

// A server that isn't let out to the web tries address after address there, and
// sweeps nothing. One that does so on another port does, or among its
// neighbours, and so does whoever tries many web servers of yours.
func TestScansNotTheWeb(t *testing.T) {
	var flows []scanFlow
	for i := range 30 {
		flows = append(flows,
			scanFlow{"10.0.1.20", fmt.Sprintf("198.51.100.%d", 10+i), 40000 + i, 443, true},
			scanFlow{"10.0.1.20", fmt.Sprintf("198.51.100.%d", 10+i), 41000 + i, 80, true},
			scanFlow{"10.0.1.21", fmt.Sprintf("198.51.100.%d", 10+i), 40000 + i, 23, true},
			scanFlow{"10.0.1.22", fmt.Sprintf("10.0.4.%d", 10+i), 40000 + i, 443, true},
			scanFlow{"203.0.113.9", fmt.Sprintf("10.0.4.%d", 10+i), 40000 + i, 443, true})
	}
	e := load(t, Options{Source: flowLogsOf(t, flows)})
	const want = "10.0.1.21 | address sweep | 23\n10.0.1.22 | address sweep | 443\n203.0.113.9 | address sweep | 443"
	for _, table := range []string{"vpc_flow_logs", "tgw_flow_logs", "network_firewall_logs"} {
		if got := rowsText(t, panel(t, e, DashboardRequest{Table: table, Last: -1}, "scans"), "client_ip", "looks_like", "top_ports"); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", table, got, want)
		}
	}
	got := rowsText(t, panel(t, e, DashboardRequest{Table: "vpc_flow_logs", Last: -1}, "rejected"), "client_ip", "looks_like")
	if got != "10.0.1.20 | \n10.0.1.21 | address sweep\n10.0.1.22 | address sweep\n203.0.113.9 | address sweep" {
		t.Errorf("rejected:\n%s", got)
	}
}

func TestScans(t *testing.T) {
	ctx := context.Background()
	dir := scanLogs(t)
	e := load(t, Options{Source: dir})
	cols := []string{"client_ip", "looks_like", "side", "turned_away", "ports", "top_ports", "hosts", "open_ports", "first_seen"}
	const inside, outside = "10.0.3.99 | address sweep | inside | 30 | 1 | 445 | 30 | 0 | Dec 10 10:00",
		"203.0.113.9 | port scan | outside | 50 | 25 | 22, 20, 21, 23, 24 | 2 | 1 | Dec 10 10:00"
	for _, table := range []string{"vpc_flow_logs", "tgw_flow_logs", "network_firewall_logs"} {
		if got := rowsText(t, panel(t, e, DashboardRequest{Table: table, Last: -1}, "scans"), cols...); got != inside+"\n"+outside {
			t.Errorf("%s:\n%s\nwant\n%s\n%s", table, got, inside, outside)
		}
	}
	// The panel of what is turned away takes the late answers for no scan.
	if got, want := rowsText(t, panel(t, e, DashboardRequest{Table: "vpc_flow_logs", Last: -1}, "rejected"), "client_ip", "looks_like"),
		"203.0.113.9 | port scan\n10.0.3.99 | address sweep\n198.51.100.7 | \n203.0.113.10 | "; got != want {
		t.Errorf("rejected:\n%s\nwant\n%s", got, want)
	}

	rules := []string{"vpc scans", "vpc scans:inside", "tgw scans/2h", "netfw scans:inside"}
	e.opts.Alerts = signRules(t, rules...)
	var got []string
	for _, c := range e.checkAlerts(ctx, ownBadAt.Add(time.Hour)) {
		got = append(got, c.Rule+": "+c.Value+"; "+c.Detail)
	}
	const sweep, scan = "10.0.3.99 (address sweep: tried 30 addresses, port 445, none open)", "203.0.113.9 (port scan: tried 25 ports on 2 addresses, 1 open)"
	want := []string{
		"vpc scans: 2 new clients scanning: " + sweep + ", " + scan + "; 2 clients scanning for open ports or addresses in the newest 1 h of logs",
		"vpc scans:inside: 1 new address of yours scanning: " + sweep + "; 1 address of yours scanning for open ports or addresses in the newest 1 h of logs",
		"tgw scans/2h: 2 new clients scanning: " + sweep + ", " + scan + "; 2 clients scanning for open ports or addresses in the newest 2 h of logs",
		"netfw scans:inside: 1 new address of yours scanning: " + sweep + "; 1 address of yours scanning for open ports or addresses in the newest 1 h of logs",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range e.checkAlerts(ctx, ownBadAt.Add(61*time.Minute)) {
		if c.Firing {
			t.Errorf("told again: %+v", c)
		}
	}
	for s, b := range backtest(t, e, BacktestOptions{}, rules...) {
		if b.Error != "" || b.Fired != 1 {
			t.Errorf("backtest %s: %+v", s, b)
		}
	}

	// A rule for a part of the logs that has none of it, whose key comes from
	// whoever wrote the rule.
	for _, part := range []string{"vpc group=eni-2 scans", "vpc group=x'/**/OR/**/1=1-- scans"} {
		e.opts.Alerts = signRules(t, part)
		e.checkAlerts(ctx, ownBadAt.Add(time.Hour))
		if a := e.Alerts(); len(a) != 1 || a[0].Firing || a[0].Error != "" || !strings.HasPrefix(a[0].Detail, "no client scanned") {
			t.Errorf("%s: %+v", part, a)
		}
	}

	// Somebody known is nobody to look into: the scanner you pay for.
	e = load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.9")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "vpc_flow_logs", Last: -1}, "scans"), cols...); got != inside {
		t.Errorf("allowed:\n%s", got)
	}

	// Where the addresses are hidden the scans are there, and not whose.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if got := rowsText(t, panel(t, e, DashboardRequest{Table: "vpc_flow_logs", Last: -1}, "scans"), "looks_like", "side", "turned_away"); got != "port scan |  | 50\naddress sweep |  | 30" {
		t.Errorf("hidden:\n%s", got)
	}
	e.opts.Alerts = signRules(t, "vpc scans:inside")
	e.checkAlerts(ctx, ownBadAt.Add(time.Hour))
	if a := e.Alerts(); len(a) != 1 || a[0].Firing || a[0].Error != errAddressesInside.Error() {
		t.Errorf("hidden: %+v", a)
	}
	if b := backtest(t, e, BacktestOptions{}, "vpc scans:inside")["vpc scans:inside"]; b.Error != errAddressesInside.Error() {
		t.Errorf("hidden, replayed: %+v", b)
	}
}

// Names that carry data are told from the long ones of a cloud provider and
// of a cache that is asked for the same ones all day.
func TestTunnels(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	at := ownBadAt
	line := func(name string) string {
		at = at.Add(time.Second)
		return dnsLine(at, name, "TXT", "NXDOMAIN", "10.0.3.99", "")
	}
	lines := []string{dnsLine(ownBadAt.Add(-3*time.Hour), "www.example.com", "A", "NOERROR", "10.0.1.5", "")}
	odd := func(i, salt int) string { return fmt.Sprintf("%016x", uint64(i*7919+salt)*0x9e3779b97f4a7c15) }
	for i := range 30 {
		lines = append(lines, line(odd(i, 1)+odd(i, 2)+".exfil.example.net"), line(odd(i, 3)+odd(i, 4)+".s3.amazonaws.com"))
		for range 6 {
			lines = append(lines, line(odd(i, 5)+".cache.example.org"))
		}
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/vpcdnsquerylogs/vpc-1/2026/12/10/1_vpcdnsquerylogs_vpc-1_20261210T1000Z_a.log.gz"), lines...)
	e := load(t, Options{Source: dir})
	if got, want := rowsText(t, panel(t, e, DashboardRequest{Last: -1}, "tunneling"), "domain", "looks_like"),
		"example.net | data in DNS?\namazonaws.com | \nexample.org | "; got != want {
		t.Errorf("panel:\n%s\nwant\n%s", got, want)
	}
	e.opts.Alerts = signRules(t, "resolver tunnels")
	c := e.checkAlerts(ctx, ownBadAt.Add(time.Hour))
	if len(c) != 1 || !strings.HasPrefix(c[0].Value, "1 new domain that may carry data out: `example.net` (30 different names, ") || !strings.HasSuffix(c[0].Value, "in 30 queries, most from 10.0.3.99)") {
		t.Errorf("alert: %+v", c)
	}
	if b := backtest(t, e, BacktestOptions{}, "resolver tunnels")["resolver tunnels"]; b.Error != "" || b.Fired != 1 {
		t.Errorf("backtest: %+v", b)
	}
}

// A replay reads in full only the windows that may hold something: none it
// leaves out does. On the sample logs, which have what each looks for.
func TestBoardCaughtWindows(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"vpc", "resolver", "cloudtrail", "waf", "cloudwatch"} {
		dir := t.TempDir()
		if _, err := sample.Write(dir, sample.Options{Days: 3, Rows: 3000, Seed: 3, Format: kind, Scanners: true}); err != nil {
			t.Fatal(err)
		}
		e := load(t, Options{Source: dir, GeoIP: placesGeo(t)})
		tb := e.tablesNow()[0]
		var lo, hi time.Time
		if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+tb.name).Scan(&lo, &hi); err != nil {
			t.Fatal(err)
		}
		b := &btRun{e: e, t: tb, first: lo, from: lo, to: hi.Add(time.Microsecond)}
		w := time.Hour
		start := lo.UTC().Truncate(w)
		for _, name := range boardCaught(kind) {
			if name == "manyrecords" { // it counts by the day, and has its own test
				continue
			}
			c, r := caughtRules[name], mustRule(t, kind+" "+name)
			maybe, err := b.caughtWindows(ctx, c, r.about(), start, w)
			if err != nil {
				t.Fatal(name, err)
			}
			found := 0
			for k, at := int64(0), start; at.Before(b.to); k, at = k+1, at.Add(w) {
				list, err := c.find(e, ctx, r, tb, at, at.Add(w))
				if err != nil {
					t.Fatal(name, err)
				}
				if len(list) > 0 {
					found++
					if !maybe[k] {
						t.Errorf("%s: the window at %s is left out, and holds %q", name, at.Format("Jan 2 15:04"), list[0].text)
					}
				}
			}
			if found == 0 {
				t.Errorf("%s: found nothing", name)
			}
			if len(maybe) > 12 {
				t.Errorf("%s: %d windows are read in full", name, len(maybe))
			}
		}
	}
	for name, c := range caughtRules {
		for _, k := range c.kinds {
			if boards[k] == nil || c.part == nil || c.windows == nil || !slices.Contains(boardCaught(k), name) {
				t.Errorf("%s of %s: a part is missing", name, k)
			}
		}
		// One that is for requests too has the same for those.
		if len(c.kinds) > 0 && c.list != nil && (c.might == nil || !caughtRe.MatchString(name)) {
			t.Errorf("%s of requests: a part is missing", name)
		}
	}
}

// What a rule needs to work is said when local-athena starts.
func TestBoardCaughtNeeds(t *testing.T) {
	hidden := hideFile(t, nil, "addresses")
	for _, c := range []struct {
		rule string
		o    Options
		want error
	}{
		{"cloudtrail newplaces", Options{}, ErrNoGeoIP},
		{"cloudtrail newplaces:countries", Options{Hide: hidden, GeoIP: testGeoDB(t)}, errAddressesNoCountry},
		{"cloudtrail newplaces", Options{GeoIP: testGeoDB(t)}, nil},
		{"netfw scans:inside", Options{Hide: hidden}, errAddressesInside},
		{"netfw scans", Options{Hide: hidden}, nil},
	} {
		c.o.Source, c.o.Alerts, c.o.HideKey = t.TempDir(), signRules(t, c.rule), hideKeyFor("k")
		e, err := Open(c.o)
		if err == nil {
			e.Close()
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.rule, err, c.want)
		}
	}
}
