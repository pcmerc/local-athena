package engine

import (
	"context"
	"encoding/csv"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseBlocked(t *testing.T) {
	for _, c := range []struct{ name, in, kind, want string }{
		{"WAF", `{"IPSet": {"Name": "bad", "Id": "a1", "ARN": "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/bad/a1", "IPAddressVersion": "IPV4",
  "Addresses": ["203.0.113.50/32", "198.51.100.0/24"]}, "LockToken": "11111111-2222"}`, "waf", "203.0.113.50/32 198.51.100.0/24"},
		{"IPv6", `{"IPSet": {"Addresses": ["2001:0db8:0000:0000:0000:0000:0000:0007/128", "2001:db8::7/128"]}}`, "waf", "2001:db8::7/128"},
		{"ours", `{"Name": "local-athena-blocklist", "Addresses": ["203.0.113.50/32"]}`, "waf", "203.0.113.50/32"},
		{"firewall", `{"UpdateToken": "t", "RuleGroup": {"RuleVariables": {"IPSets": {"LOCAL_ATHENA_BLOCKLIST": {"Definition": ["203.0.113.50/32"]}}},
  "RulesSource": {"RulesString": "drop ip $LOCAL_ATHENA_BLOCKLIST any -> any any (sid:1;)"}}, "RuleGroupResponse": {}}`, "firewall", "203.0.113.50/32"},
		{"ACL", `{"NetworkAcls": [{"VpcId": "vpc-1", "Entries": [
  {"CidrBlock": "203.0.113.50/32", "Egress": false, "Protocol": "-1", "RuleAction": "deny", "RuleNumber": 1},
  {"Ipv6CidrBlock": "2001:db8::7/128", "Egress": false, "RuleAction": "deny", "RuleNumber": 2},
  {"CidrBlock": "198.51.100.9/32", "Egress": true, "RuleAction": "deny", "RuleNumber": 1},
  {"CidrBlock": "192.0.2.0/24", "Egress": false, "RuleAction": "allow", "RuleNumber": 100},
  {"CidrBlock": "0.0.0.0/0", "Egress": false, "RuleAction": "deny", "RuleNumber": 32767}]}]}`, "acl", "203.0.113.50/32 2001:db8::7/128"},
		{"addresses", "203.0.113.50\n198.51.100.7/32, 198.51.100.9 # 192.0.2.1 is the office\n\"2001:db8::7\"\r\n::ffff:192.0.2.9\n198.51.100.77/24", "",
			"203.0.113.50/32 198.51.100.7/32 198.51.100.9/32 2001:db8::7/128 192.0.2.9/32 198.51.100.0/24"},
		{"a bare array", `["203.0.113.50/32"]`, "", "203.0.113.50/32"},
	} {
		kind, list, unread, err := parseBlocked(c.in)
		if got := strings.Trim(fmt.Sprint(list), "[]"); err != nil || kind != c.kind || got != c.want || unread != 0 {
			t.Errorf("%s: %q %s, %d unread, %v", c.name, kind, got, unread, err)
		}
	}
	if _, list, unread, err := parseBlocked("203.0.113.50 203.0.113.999 on 2026-12-10T10:00:00Z, 2001:db8::1::2"); err != nil || len(list) != 1 || unread != 2 {
		t.Errorf("mistyped: %v, %d unread, %v", list, unread, err)
	}
	var many strings.Builder
	for i := range MaxBlocklist + 1 {
		fmt.Fprintf(&many, "198.%d.%d.%d\n", 18+i/62500, i/250%250, i%250)
	}
	for name, in := range map[string]string{"nothing": "", "no address": "hello, world", "cut off": `{"IPSet": {"Addresses": ["203.0.113.50/32",`,
		"all": "0.0.0.0/0", "too many": many.String()} {
		if _, list, _, err := parseBlocked(in); err == nil {
			t.Errorf("%s: %v", name, list)
		}
	}
}

// unblockLogs has 40 days of requests, and flows of the last 40 days or of
// the last few.
func unblockLogs(t *testing.T, flowDays int, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	end := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return end.AddDate(0, 0, -n) }
	var lines []string
	for n := 40; n >= 0; n-- {
		lines = append(lines, changeLine(day(n), "192.0.2.200", browser, "10.0.0.1:80", "/", 200, 0.01))
	}
	for _, c := range []struct {
		client string
		ago    int
	}{{"203.0.113.50", 35}, {"203.0.113.51", 3}, {"203.0.113.51", 38}, {"2001:db8::7", 33}, {"198.51.100.40", 2}} {
		lines = append(lines, changeLine(day(c.ago).Add(-time.Minute), c.client, browser, "10.0.0.1:80", "/.env", 403, 0.01))
	}
	writeGz(t, filepath.Join(dir, "alb/a.log.gz"), lines...)
	vpc := []string{"interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status tcp-flags"}
	for n := flowDays; n >= 0; n-- {
		vpc = append(vpc, fmt.Sprintf("eni-1 192.0.2.200 10.0.1.5 41000 443 6 5 900 %d %d ACCEPT OK 2", day(n).Unix(), day(n).Unix()+30))
	}
	vpc = append(vpc, fmt.Sprintf("eni-1 203.0.113.60 10.0.1.5 41000 22 6 1 40 %d %d REJECT OK 2", day(1).Unix(), day(1).Unix()+30))
	writeGz(t, flowLogFile(dir, "fl-0vpc", end), vpc...)
	o.Source = dir
	return load(t, o)
}

func TestUnblock(t *testing.T) {
	ctx := context.Background()
	const list = "203.0.113.50 203.0.113.51 203.0.113.52 203.0.113.60 2001:db8::7 198.51.100.0/24 198.51.101.0/24"
	e := unblockLogs(t, 40, Options{})
	u, err := e.Unblock(ctx, UnblockRequest{List: list})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range u.Addresses {
		last := "never"
		if a.Last != nil {
			last = a.Last.Format(time.DateOnly) + " in " + a.Table
		}
		got = append(got, fmt.Sprintf("%s %v %s", a.Address, a.Quiet, last))
	}
	if want := `203.0.113.52/32 true never
198.51.101.0/24 true never
203.0.113.50/32 true 2026-11-10 in alb_logs
2001:db8::7/128 true 2026-11-12 in alb_logs
203.0.113.51/32 false 2026-12-12 in alb_logs
198.51.100.0/24 false 2026-12-13 in alb_logs
203.0.113.60/32 false 2026-12-14 in vpc_flow_logs`; strings.Join(got, "\n") != want {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
	if u.Days != 30 || u.Quiet != 4 || u.Kind != "" || len(u.Logs) != 2 || !u.Logs[0].Far || !u.Logs[1].Far || len(u.Files) != 4 || len(u.Steps) != 3 || len(u.Notes) != 1 {
		t.Errorf("%+v", u)
	}
	files := map[string]string{}
	for _, f := range u.Files {
		files[f.Name] = f.Text
	}
	recs, err := csv.NewReader(strings.NewReader(files["local-athena-unblock.csv"])).ReadAll()
	if err != nil || len(recs) != 8 || strings.Join(recs[3], "|") != "203.0.113.50/32|yes|2026-11-10T09:59:00Z|alb_logs" || strings.Join(recs[1], "|") != "203.0.113.52/32|yes||" || recs[5][1] != "no" {
		t.Errorf("%v %q", err, recs)
	}
	waf := files["local-athena-unblock.sh"]
	hasAll(t, "WAF script", waf, "#!/bin/sh\n# Takes addresses off an AWS WAF IP set that weren't seen for 30 days\n# before 2026-12-15 10:00Z. Made by local-athena from\n# alb_logs, vpc_flow_logs.\n",
		"ipv4='203.0.113.52/32\n198.51.101.0/24\n203.0.113.50/32'", "ipv6='2001:db8::7/128 2001:0db8:0000:0000:0000:0000:0000:0007/128'", "# Usage: sh local-athena-unblock.sh ")
	for _, name := range []string{"local-athena-unblock-firewall.sh", "local-athena-unblock-acl.sh"} {
		hasAll(t, name, files[name], "# Usage: sh "+name+" ", "list='203.0.113.52/32\n")
		if strings.Contains(files[name], "203.0.113.51/32") {
			t.Errorf("%s takes one off that was seen", name)
		}
	}

	// Fewer days, and a list that says what it is of.
	u, err = e.Unblock(ctx, UnblockRequest{List: `{"IPSet": {"Addresses": ["203.0.113.51/32"]}}`, Days: 2})
	if err != nil || u.Quiet != 1 || u.Kind != "waf" || len(u.Files) != 2 || len(u.Steps) != 1 {
		t.Errorf("%+v %v", u, err)
	}
	// Nobody quiet: only the evidence.
	if u, err = e.Unblock(ctx, UnblockRequest{List: "203.0.113.51"}); err != nil || u.Quiet != 0 || len(u.Files) != 1 || len(u.Steps) != 0 {
		t.Errorf("%+v %v", u, err)
	}
	for _, days := range []int{-1, 4000} {
		if _, err := e.Unblock(ctx, UnblockRequest{List: list, Days: days}); err == nil {
			t.Errorf("%d days taken", days)
		}
	}
	// The logs go back 40 days.
	if _, err = e.Unblock(ctx, UnblockRequest{List: list, Days: 41}); err == nil || !strings.Contains(err.Error(), "go back 40 days, so nobody can be said to have been quiet for 41") {
		t.Errorf("41 days: %v", err)
	}
	if u, err = e.Unblock(ctx, UnblockRequest{List: list, Days: 40}); err != nil || u.Quiet != 2 {
		t.Errorf("40 days: %+v %v", u, err)
	}
}

// What a firewall drops is seen in the network's logs only.
func TestUnblockShortFlows(t *testing.T) {
	ctx := context.Background()
	e := unblockLogs(t, 5, Options{})
	u, err := e.Unblock(ctx, UnblockRequest{List: "203.0.113.50 203.0.113.60"})
	if err != nil || u.Quiet != 1 || len(u.Files) != 2 || len(u.Steps) != 1 || len(u.Notes) != 3 {
		t.Fatalf("%+v %v", u, err)
	}
	hasAll(t, "notes", strings.Join(u.Notes, "\n"), "vpc_flow_logs is only from 2026-12-10 to 2026-12-15", "for an AWS WAF IP set only")
	acl := `{"NetworkAcls": [{"Entries": [{"CidrBlock": "203.0.113.50/32", "Egress": false, "RuleAction": "deny"}]}]}`
	if _, err = e.Unblock(ctx, UnblockRequest{List: acl}); err == nil || !strings.Contains(err.Error(), "go back 5 days") {
		t.Errorf("ACL: %v", err)
	}
	if u, err = e.Unblock(ctx, UnblockRequest{List: acl, Days: 4}); err != nil || u.Quiet != 1 || len(u.Files) != 2 || !strings.HasPrefix(u.Steps[0].Run[0], "sh local-athena-unblock-acl.sh") {
		t.Errorf("ACL, 4 days: %+v %v", u, err)
	}

	e = unblockLogs(t, 40, Options{Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")})
	if _, err = e.Unblock(ctx, UnblockRequest{List: "203.0.113.50"}); err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Errorf("hidden addresses: %v", err)
	}
}
