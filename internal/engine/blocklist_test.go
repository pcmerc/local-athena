package engine

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBlockAddress(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.13":          "203.0.113.13/32",
		" 203.0.113.13 ":        "203.0.113.13/32",
		"203.0.113.13:443":      "203.0.113.13/32",
		"2001:db8::1":           "2001:db8::1/128",
		"2001:DB8:0:0::1":       "2001:db8::1/128",
		"[2001:db8::1]:443":     "2001:db8::1/128",
		"::ffff:203.0.113.13":   "203.0.113.13/32",
		"10.0.0.1":              "",
		"192.168.1.1":           "",
		"172.16.0.9":            "",
		"fd00::1":               "",
		"127.0.0.1":             "",
		"::1":                   "",
		"0.0.0.0":               "",
		"224.0.0.1":             "",
		"fe80::1%eth0":          "",
		"-":                     "",
		"":                      "",
		"1.2.3.4; rm -rf /":     "",
		"1.2.3.4\n5.6.7.8":      "",
		"$(id)":                 "",
		"203.0.113.13/24":       "",
		"203.0.113.013":         "",
		"203.0.113.13 2.2.2.2":  "",
		"'203.0.113.13'":        "",
		"203.0.113.13\x00":      "",
		"2001:db8::1%25eth0":    "",
		"[2001:db8::1%eth0]:80": "",
	} {
		got, why := blockAddress(in, "yours")
		if got != want || (got == "") == (why == "") {
			t.Errorf("blockAddress(%q) = %q, %q; want %q", in, got, why, want)
		}
	}
}

func TestBlocklist(t *testing.T) {
	ctx := context.Background()
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	e := suspectsFixture(t, true)
	b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: hour})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(b.IPv4, " ") != "203.0.113.50/32 198.51.100.97/32 203.0.113.51/32 203.0.113.53/32 203.0.113.52/32 203.0.113.54/32" ||
		len(b.IPv6) != 0 || len(b.Skipped) != 0 || b.Suspects != 6 || b.More {
		t.Errorf("blocklist: %+v", b)
	}
	if b.From != "2026-12-10T10:00:00Z" || b.To != "2026-12-10T11:00:00Z" || b.Table != "alb_logs" {
		t.Errorf("range: %s %s - %s", b.Table, b.From, b.To)
	}
	files := map[string]BlocklistFile{}
	for _, f := range b.Files {
		files[f.Name] = f
	}
	if len(files) != 4 || files["local-athena-blocklist-ipv6.json"].Name != "" || files["local-athena-blocklist.tf"].Name == "" {
		t.Errorf("files: %v", files)
	}

	// The IP set JSON is create-ip-set's input.
	var set struct {
		Name, Scope, Description, IPAddressVersion string
		Addresses                                  []string
	}
	if err := json.Unmarshal([]byte(files["local-athena-blocklist-ipv4.json"].Text), &set); err != nil {
		t.Fatal(err)
	}
	if set.Name != "local-athena-blocklist-ipv4" || set.Scope != "REGIONAL" || set.IPAddressVersion != "IPV4" || len(set.Addresses) != 6 ||
		set.Description != "Suspicious clients in alb_logs, 2026-12-10 10:00Z to 2026-12-10 11:00Z, from local-athena" {
		t.Errorf("IP set: %+v", set)
	}

	// The CSV: every suspect, with its evidence.
	recs, err := csv.NewReader(strings.NewReader(files["local-athena-suspects.csv"].Text)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 7 || strings.Join(recs[0][:6], ",") != "address,blocklist,client_ip,risk,days,why" ||
		recs[0][len(recs[0])-2] != "first_seen" || recs[1][0] != "203.0.113.50/32" || recs[1][1] != "yes" ||
		!strings.Contains(recs[1][5], "nuclei user agent") || !strings.HasPrefix(recs[1][len(recs[1])-2], "2026-12-10 10:20:00") {
		t.Errorf("csv: %q", recs)
	}

	// The filters narrow it, as on the dashboard.
	f := hour
	f.Filter.ClientIP = "203.0.113.50"
	if b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: f}); err != nil || strings.Join(b.IPv4, " ") != "203.0.113.50/32" {
		t.Errorf("filtered: %+v %v", b, err)
	}
	// Nothing suspicious: no addresses, no script.
	f = hour
	f.Filter.ClientIP = "198.51.100.1"
	if b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: f}); err != nil || len(b.IPv4) != 0 || len(b.Files) != 1 {
		t.Errorf("nothing suspicious: %+v %v", b, err)
	}
	if _, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Filter: DashboardFilter{Status: "abc"}}}); err == nil {
		t.Error("a bad filter accepted")
	}
}

// A private client is left out, and said so; a client column that holds
// something else can't put it in the script.
func TestBlocklistSkips(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i, c := range []string{"10.9.9.9", "2001:db8::7"} {
		for j, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
			lines = append(lines, changeLine(at.Add(time.Duration(i*10+j)*time.Second), c, browser, "10.0.0.1:80", p, 404, 0.01))
		}
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", Lazy: true})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := e.Blocklist(context.Background(), BlocklistRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.IPv4) != 0 || strings.Join(b.IPv6, " ") != "2001:db8::7/128" || len(b.Skipped) != 1 ||
		b.Skipped[0].Client != "10.9.9.9" || !strings.HasPrefix(b.Skipped[0].Why, "a private address") {
		t.Errorf("blocklist: %+v", b)
	}
	var csvText string
	for _, f := range b.Files {
		if f.Name == "local-athena-suspects.csv" {
			csvText = f.Text
		}
	}
	if !strings.Contains(csvText, `"left out: a private address`) {
		t.Errorf("csv: %s", csvText)
	}
}

// blockFiles are a blocklist's files by name.
func blockFiles(b *Blocklist) map[string]string {
	files := map[string]string{}
	for _, f := range b.Files {
		files[f.Name] = f.Text
	}
	return files
}

// In logs of connections the list is of who scans, with files for the
// network: the busiest first, and nobody of one's own.
func TestScanBlocklist(t *testing.T) {
	ctx := context.Background()
	dir := scanLogs(t)
	e := load(t, Options{Source: dir})
	for _, table := range []string{"vpc_flow_logs", "tgw_flow_logs", "network_firewall_logs"} {
		b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: table, Last: -1}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(b.Scanners, " ") != "203.0.113.9/32" || strings.Join(b.IPv4, " ") != "203.0.113.9/32" || b.Suspects != 2 || b.More || b.Table != table ||
			len(b.Skipped) != 1 || b.Skipped[0] != (SkippedClient{"10.0.3.99", "a private address: " + ownScans}) {
			t.Errorf("%s: %+v", table, b)
		}
		files := blockFiles(b)
		if len(files) != 5 || b.Scope != "" || strings.Contains(files["local-athena-blocklist.tf"], "aws_wafv2") || !strings.Contains(files["local-athena-firewall.json"], `"203.0.113.9/32"`) || !strings.Contains(files["local-athena-firewall.json"], `"Port scanners in `+table+`, `) ||
			!strings.Contains(files["local-athena-firewall.sh"], "list='203.0.113.9/32'") || !strings.Contains(files["local-athena-acl.sh"], "list='203.0.113.9/32'") {
			t.Errorf("%s: %v", table, files)
		}
		recs, err := csv.NewReader(strings.NewReader(files["local-athena-scanners.csv"])).ReadAll()
		if err != nil || len(recs) != 3 {
			t.Fatalf("%v %q", err, recs)
		}
		if got := strings.Join(recs[1][:10], "|"); got != "203.0.113.9/32|yes|203.0.113.9|port scan|outside|50|25|22, 20, 21, 23, 24|2|1" {
			t.Errorf("%s: %s", table, got)
		}
		if len(b.Steps) != 4 || len(b.Notes) != 4 || b.Steps[2].Run[0] != "sh local-athena-acl.sh NETWORK_ACL_ID" {
			t.Errorf("steps: %+v %q", b.Steps, b.Notes)
		}
	}
	// The board's filters narrow it; a filter's value is only compared.
	b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: "vpc_flow_logs", Last: -1, Filter: DashboardFilter{ClientIP: "10.0.3.99"}}})
	if err != nil || len(b.Scanners) != 0 || len(b.Files) != 1 || len(b.Steps) != 0 {
		t.Errorf("only mine: %+v %v", b, err)
	}
	if b, err = e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: "vpc_flow_logs", Last: -1, Filter: DashboardFilter{ClientIP: "x' OR 1=1 --"}}}); err != nil || b.Suspects != 0 {
		t.Errorf("odd filter: %+v %v", b, err)
	}
	e = load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.9")})
	if b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: "vpc_flow_logs", Last: -1}}); err != nil || len(b.Scanners) != 0 || b.Suspects != 1 {
		t.Errorf("known good: %+v %v", b, err)
	}
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: "vpc_flow_logs", Last: -1}}); err != nil || len(b.Scanners) != 0 || len(b.Skipped) != 2 || !strings.Contains(b.Skipped[0].Why, "hidden") {
		t.Errorf("hidden: %+v %v", b, err)
	}

	// One that was reported and scanned since gets both kinds of files.
	e = load(t, Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")})
	reportOn(t, e, ownBadAt.Add(-time.Hour), "203.0.113.9 10.0.3.99")
	b, err = e.ReportedBlocklist(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	files := blockFiles(b)
	if strings.Join(b.Scanners, " ") != "203.0.113.9/32" || len(b.IPv4) != 1 || len(b.Skipped) != 1 || !strings.HasPrefix(b.Skipped[0].Why, "a private address: the WAF") ||
		files["local-athena-blocklist.sh"] == "" || files["local-athena-firewall.json"] == "" || files["local-athena-acl.sh"] == "" || len(b.Steps) != 6 || len(b.Notes) != 5 || b.Scope != "REGIONAL" {
		t.Errorf("reported: %+v", b)
	}
	if script := files["local-athena-acl.sh"]; !strings.HasPrefix(script, "#!/bin/sh\n# Adds addresses that attacked again after an abuse report on them to\n# a network ACL, keeping") {
		t.Errorf("script: %.300s", script)
	}
}
