package engine

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// whoIsIn is a network's clients, a line each.
func whoIsIn(n *BlockedNetwork) string {
	var b strings.Builder
	for _, c := range n.Clients {
		fmt.Fprintf(&b, "%s [%s] %d %d %s %s\n", c.Client, c.What, c.Requests, c.Answered, c.First.Format("15:04"), c.Last.Format("15:04"))
	}
	return b.String()
}

// netLogs are signLogs with visitors from two of its networks: one that was
// there the day before, and one that only visits.
func netLogs(t *testing.T) string {
	t.Helper()
	dir := signLogs(t)
	day := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < 5; i++ {
		lines = append(lines, sizedLine(day.Add(time.Duration(i)*time.Minute), "203.0.114.200", browser, "10.0.0.1:80", "/", 200, 4000))
	}
	lines = append(lines, sizedLine(day, "203.0.114.201", browser, "10.0.0.1:80", "/gone", 404, 400))
	writeGz(t, filepath.Join(dir, "visitors.log.gz"), lines...)
	return dir
}

func TestBlockNetwork(t *testing.T) {
	ctx := context.Background()
	dir := netLogs(t)
	e := load(t, Options{Source: dir})
	ask := func(e *Engine, network string, whole ...bool) (*Blocklist, error) {
		req := BlocklistRequest{DashboardRequest: signMorning, Network: network}
		if len(whole) > 0 {
			req.Whole = &whole[0]
		}
		return e.Blocklist(ctx, req)
	}

	// Nobody else is in it: all of it, on the list as one network.
	b, err := ask(e, "198.51.100.7/24")
	if err != nil {
		t.Fatal(err)
	}
	n := b.Network
	if n.Network != "198.51.100.0/24" || !n.Whole || n.WhyNot != "" || n.Acting != 12 || n.Others != 0 || n.Since != "2026-12-09T09:00:00Z" ||
		strings.Join(b.IPv4, " ") != "198.51.100.0/24" || len(b.IPv6)+len(b.Skipped) != 0 || b.Suspects != 12 || b.Scope != "REGIONAL" {
		t.Errorf("logins: %+v %+v", n, b.IPv4)
	}
	if first, _, _ := strings.Cut(whoIsIn(n), "\n"); !strings.Contains(first, " [failed logins] 4 0 ") {
		t.Errorf("first: %s", first)
	}
	files := blockFiles(b)
	hasAll(t, "IP set", files["local-athena-blocklist-ipv4.json"], `"198.51.100.0/24"`, `"Description": "Network 198.51.100.0/24, some of which acted together, in alb_logs, 2026-12-10 `)
	hasAll(t, "script", files["local-athena-blocklist.sh"], "# Adds the network 198.51.100.0/24 to\n# an AWS WAF IP set", "Look at the evidence (local-athena-network.csv) first: this blocks everybody in the\n# network, 0 addresses that did nothing here among them.", "ipv4='198.51.100.0/24'")
	hasAll(t, "Terraform", files["local-athena-blocklist.tf"], "# The network 198.51.100.0/24, for Terraform.", `    "198.51.100.0/24",`)

	// Somebody else is: only those that acted, unless all of it is asked for.
	b, err = ask(e, "203.0.114.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if n = b.Network; n.Whole || n.WhyNot != "" || n.Acting != 6 || n.Others != 2 || n.Requests != 6 || len(b.IPv4) != 6 || strings.Contains(strings.Join(b.IPv4, " "), "203.0.114.20") {
		t.Errorf("probes: %+v %v", n, b.IPv4)
	}
	if got := whoIsIn(n); !strings.HasSuffix(got, "203.0.114.200 [] 5 5 09:00 09:04\n203.0.114.201 [] 1 0 09:00 09:00\n") || strings.Count(got, "[probes]") != 6 {
		t.Errorf("who:\n%s", got)
	}
	recs, err := csv.NewReader(strings.NewReader(blockFiles(b)["local-athena-network.csv"])).ReadAll()
	if err != nil || len(recs) != 9 {
		t.Fatalf("%v %q", err, recs)
	}
	if got := strings.Join(recs[0], ",") + "\n" + strings.Join(recs[7], ","); got != "address,blocklist,client_ip,acted_together,what,why,requests,answered,first_seen,last_seen\n"+
		",no: it did nothing of that kind in this table and range,203.0.114.200,no,,,5,5,2026-12-09T09:00:00Z,2026-12-09T09:04:00Z" || recs[1][1] != "yes" || recs[1][3] != "yes" || recs[1][4] != "probes" {
		t.Errorf("csv: %q", recs)
	}
	if !strings.Contains(blockFiles(b)["local-athena-blocklist-ipv4.json"], "Those of 203.0.114.0/24 that acted together in alb_logs, ") {
		t.Errorf("IP set: %s", blockFiles(b)["local-athena-blocklist-ipv4.json"])
	}
	if b, err = ask(e, "203.0.114.0/24", true); err != nil || !b.Network.Whole || strings.Join(b.IPv4, " ") != "203.0.114.0/24" {
		t.Errorf("all of it: %+v %v", b, err)
	}
	if !strings.Contains(blockFiles(b)["local-athena-blocklist.sh"], "network, 2 addresses that did nothing here among them.") {
		t.Errorf("script: %s", blockFiles(b)["local-athena-blocklist.sh"])
	}
	if b, err = ask(e, "198.51.100.0/24", false); err != nil || b.Network.Whole || len(b.IPv4) != 12 {
		t.Errorf("only those: %+v %v", b, err)
	}
	// One that is suspicious alone counts as well.
	if b, err = ask(e, "203.0.113.0/24"); err != nil || !strings.Contains(whoIsIn(b.Network), "203.0.113.70 [suspicious alone] ") || !strings.HasPrefix(b.Network.Clients[0].Why, "opened a new page every 45 s for 4 hours") {
		t.Errorf("alone: %+v %v", b, err)
	}

	// Networks that are none of those.
	for network, want := range map[string]string{
		"10.0.0.0/16": "a private address", "203.0.0.0/15": "give one of /16 or smaller", "2001:db8::/31": "give one of /32 or smaller", "0.0.0.0/0": "can't be blocked",
		"203.0.114.0": "give a network such as", "x' OR 1=1 --": "give a network such as", "192.88.7.0/24": "nobody from 192.88.7.0/24 is in the logs",
	} {
		if _, err := ask(e, network); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", network, err, want)
		}
	}
	if _, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: signMorning, Network: "203.0.114.0/24", Scope: "global"}); err == nil || !strings.Contains(err.Error(), "regional") {
		t.Errorf("scope: %v", err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.Blocklist(gone, BlocklistRequest{DashboardRequest: signMorning, Network: "203.0.114.0/24"}); !errors.Is(err, ErrCancelled) && !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}

	// One with somebody on the allowlist is never blocked whole, and that one
	// isn't blocked at all.
	known := load(t, Options{Source: dir, Allowlist: allowOpen(t, "198.51.100.13")})
	if b, err = ask(known, "198.51.100.0/24"); err != nil || b.Network.Whole || b.Network.WhyNot != "the allowlist has 198.51.100.13/32 (line 1)" || len(b.IPv4) != 11 || strings.Contains(strings.Join(b.IPv4, " "), "198.51.100.13/") {
		t.Errorf("known: %+v %v", b, err)
	}
	if _, err = ask(known, "198.51.100.0/24", true); err == nil || !strings.Contains(err.Error(), "198.51.100.0/24 can't be blocked whole: the allowlist has 198.51.100.13/32") {
		t.Errorf("known, all of it: %v", err)
	}
	hidden := load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if _, err = ask(hidden, "198.51.100.0/24"); err == nil || !strings.Contains(err.Error(), "are hidden") {
		t.Errorf("hidden: %v", err)
	}
}

// The logs of connections have no groups, and so no network to block.
func TestBlockNetworkFlows(t *testing.T) {
	e := load(t, Options{Source: scanLogs(t)})
	if _, err := e.Blocklist(context.Background(), BlocklistRequest{DashboardRequest: DashboardRequest{Table: "vpc_flow_logs", Last: -1}, Network: "203.0.113.0/24"}); err == nil || !strings.Contains(err.Error(), "HTTP logs") {
		t.Errorf("%v", err)
	}
}
