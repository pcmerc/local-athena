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

var checkAt = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

// actionLine is an ALB log line with the actions the load balancer took.
func actionLine(at time.Time, lb, client, target, status, actions string) string {
	return fmt.Sprintf(`https %s app/%s/1 %s:1000 %s 0.001 0.010 0.000 %s %s 10 100 "GET https://ex.com:443/ HTTP/1.1" "%s" - - - "Root=1-1-1" "ex.com" "-" 0 %s "%s" "-" "-" "-" "-" "-" "-"`,
		at.Format("2006-01-02T15:04:05.000000Z"), lb, client, target, status, map[bool]string{true: "-", false: status}[target == "-"], browser, at.Format("2006-01-02T15:04:05.000000Z"), actions)
}

// ruleLine is a WAF log line: who, what ended it, and what only counted it,
// on its own or in rule groups.
func ruleLine(at time.Time, acl, client, action, by, counted, groups string) string {
	return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/%s/a1","terminatingRuleId":%q,"terminatingRuleType":"REGULAR","action":%q,"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[%s],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[%s],"httpRequest":{"clientIp":%q,"country":"US","headers":[],"uri":"/","args":"","httpVersion":"HTTP/1.1","httpMethod":"GET","requestId":"r"}}`,
		at.UnixMilli(), acl, by, action, groups, counted, client)
}

// checked is a block check in short: each address with what became of it,
// and where.
func checked(b *BlockCheck) string {
	var out []string
	for _, a := range b.Addresses {
		out = append(out, a.Address+" "+a.State)
		for _, p := range a.Seen {
			out = append(out, fmt.Sprintf("  %s (%s) %s: %d let in, %d stopped, %d of %d: %s", p.Table, p.Where, p.State, p.Through, p.Stopped, p.Open, p.Clients, strings.Join(p.Why, "; ")))
		}
	}
	return strings.Join(out, "\n")
}

func checkOf(t *testing.T, e *Engine, req BlockCheckRequest) *BlockCheck {
	t.Helper()
	b, err := e.BlockCheck(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func times(n int, from time.Time, line func(at time.Time) string) (out []string) {
	for i := range n {
		out = append(out, line(from.Add(time.Duration(i)*time.Second)))
	}
	return out
}

func TestBlockCheckWAF(t *testing.T) {
	dir := t.TempDir()
	count := func(rules ...string) string {
		var out []string
		for _, r := range rules {
			out = append(out, fmt.Sprintf(`{"ruleId":%q,"action":"COUNT"}`, r))
		}
		return strings.Join(out, ",")
	}
	h := checkAt.Add(-time.Hour)
	waf := []string{}
	add := func(n int, from time.Time, acl, client, action, by, counted, groups string) {
		waf = append(waf, times(n, from, func(at time.Time) string { return ruleLine(at, acl, client, action, by, counted, groups) })...)
	}
	// .1's rule only counts, as does one of AWS's own and one of ours, which
	// say nothing of a block list.
	add(9, h, "shop", "203.0.113.1", "ALLOW", "Default_Action", count("block-list", "local-athena-rate-login-2026-12-10", "local-athena-bots-2026-12-10"),
		`{"ruleGroupId":"AWS#AWSManagedRulesCommonRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[`+count("NoUserAgent_HEADER")+`]}`)
	// .2 is let in by an earlier rule, .3 by none, and .4 in a group whose
	// rule is overridden.
	add(4, h, "shop", "203.0.113.2", "ALLOW", "partners", "", "")
	add(3, h, "blog", "203.0.113.3", "ALLOW", "Default_Action", "", "")
	add(2, h, "shop", "203.0.113.4", "ALLOW", "Default_Action", "", `{"ruleGroupId":"arn:aws:wafv2:us-east-1:111122223333:regional/rulegroup/mine/1","terminatingRule":null,"nonTerminatingMatchingRules":[{"ruleId":"listed","action":"COUNT","overriddenAction":"BLOCK"},{"ruleId":"x","action":"CAPTCHA"}]}`)
	// .5 is stopped; .6 has been since the block was added, and .7 may be.
	add(3, h, "shop", "203.0.113.5", "BLOCK", "block-list", "", "")
	add(20, h, "shop", "203.0.113.6", "ALLOW", "Default_Action", "", "")
	add(blockSure, h.Add(time.Minute), "shop", "203.0.113.6", "BLOCK", "block-list", "", "")
	add(20, h, "shop", "203.0.113.7", "ALLOW", "Default_Action", "", "")
	add(blockSure-1, h.Add(time.Minute), "shop", "203.0.113.7", "BLOCK", "scanners", "", "")
	// Two of a network, one of which is stopped; and one long before.
	add(1, h, "shop", "198.51.100.7", "ALLOW", "partners", count("block-list"), "")
	add(1, h, "shop", "198.51.100.8", "CHALLENGE", "block-list", "", "")
	add(1, h.Add(-48*time.Hour), "shop", "203.0.113.8", "ALLOW", "Default_Action", "", "")
	writeGz(t, filepath.Join(dir, "aws-waf-logs-shop.log.gz"), waf...)

	alb := times(1, checkAt, func(at time.Time) string {
		return actionLine(at, "shop", "192.0.2.1", "10.0.0.1:80", "200", "waf,forward")
	})
	for _, l := range []struct {
		n                                      int
		lb, client, target, status, actionList string
	}{{5, "shop", "203.0.113.1", "10.0.0.1:80", "200", "waf,forward"}, {6, "old", "203.0.113.5", "10.0.0.1:80", "404", "forward"}, {2, "shop", "203.0.113.5", "-", "403", "waf"},
		{1, "shop", "203.0.113.9", "10.0.0.1:80", "200", "waf-failed,forward"}, {3, "shop", "203.0.113.10", "-", "400", "-"}, {2, "shop", "203.0.113.11", "-", "302", "waf,redirect"}} {
		alb = append(alb, times(l.n, h, func(at time.Time) string { return actionLine(at, l.lb, l.client, l.target, l.status, l.actionList) })...)
	}
	writeGz(t, filepath.Join(dir, "alb/a.log.gz"), alb...)
	e := load(t, Options{Source: dir})

	list := "2001:db8::7 198.51.100.0/24"
	for i := 11; i > 0; i-- {
		list += fmt.Sprintf(" 203.0.113.%d", i)
	}
	b := checkOf(t, e, BlockCheckRequest{List: list})
	if got, want := checked(b), `203.0.113.7/32 through
  waf_logs (shop) through: 20 let in, 4 stopped, 1 of 1: no rule stopped or counted it
203.0.113.1/32 through
  waf_logs (shop) through: 9 let in, 0 stopped, 1 of 1: only counted by block-list
  alb_logs (app/shop/1) through: 5 let in, 0 stopped, 1 of 1: AWS WAF let it in
203.0.113.5/32 through
  alb_logs (app/old/1) through: 6 let in, 0 stopped, 1 of 1: no web ACL is in front of this load balancer
  waf_logs (shop) stopped: 0 let in, 3 stopped, 0 of 1: `+`
  alb_logs (app/shop/1) stopped: 0 let in, 2 stopped, 0 of 1: `+`
203.0.113.2/32 through
  waf_logs (shop) through: 4 let in, 0 stopped, 1 of 1: let in by the rule partners
203.0.113.3/32 through
  waf_logs (blog) through: 3 let in, 0 stopped, 1 of 1: no rule stopped or counted it
198.51.100.0/24 through
  waf_logs (shop) through: 1 let in, 1 stopped, 1 of 2: only counted by block-list, then let in by the rule partners
203.0.113.11/32 through
  alb_logs (app/shop/1) through: 2 let in, 0 stopped, 1 of 1: AWS WAF let it in
203.0.113.4/32 through
  waf_logs (shop) through: 2 let in, 0 stopped, 1 of 1: only counted by listed
203.0.113.9/32 through
  alb_logs (app/shop/1) through: 1 let in, 0 stopped, 1 of 1: AWS WAF didn't answer the load balancer, which let it in
203.0.113.6/32 stopped
  waf_logs (shop) stopped: 20 let in, 5 stopped, 0 of 1: `+`
2001:db8::7/128 unseen
203.0.113.10/32 unseen
203.0.113.8/32 unseen`; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if b.Through != 9 || b.Stopped != 1 || b.Unseen != 3 || b.Kind != "" || b.To != "2026-12-15T10:00:01Z" || b.From != "2026-12-14T10:00:01Z" || len(b.Logs) != 2 {
		t.Errorf("%+v", b)
	}
	if p := b.Addresses[9].Seen[0]; p.LastThrough == nil || p.LastThrough.Format(time.TimeOnly) != "09:00:19" || p.LastStopped == nil || p.LastStopped.Format(time.TimeOnly) != "09:01:04" {
		t.Errorf("%+v", p)
	}
	fixes := strings.Join(b.Fixes, "\n")
	hasAll(t, "fixes", fixes, fixCount, fixNoRule, fixBefore, fixNoACL)
	if strings.Contains(fixes, fixLetIn) {
		t.Errorf("says to load the WAF's logs, which are there: %s", fixes)
	}
	if notes := strings.Join(b.Notes, "\n"); !strings.HasPrefix(notes, "Not seen can be") || len(b.Notes) != 1 {
		t.Errorf("notes: %q", b.Notes)
	}
	recs, err := csv.NewReader(strings.NewReader(b.Files[0].Text)).ReadAll()
	if err != nil || len(b.Files) != 1 || b.Files[0].Name != blockCheckFile || len(recs) != 1+16 ||
		strings.Join(recs[1], "|") != "203.0.113.7/32|through|waf_logs|shop|1|1|20|2026-12-15T09:00:19Z|4|2026-12-15T09:01:03Z|no rule stopped or counted it" || strings.Join(recs[16], "|") != "203.0.113.8/32|unseen|||||||||" {
		t.Errorf("%v %q", err, recs)
	}

	// The range: all of it, some of it, and none that is one.
	if b = checkOf(t, e, BlockCheckRequest{List: "203.0.113.8", Last: -1}); b.Through != 1 || b.From != "2026-12-13T09:00:00Z" {
		t.Errorf("all: %s %s", b.From, checked(b))
	}
	if b = checkOf(t, e, BlockCheckRequest{List: "203.0.113.6", From: "2026-12-15T09:00:30Z", To: "2026-12-15T09:01:02Z"}); checked(b) != "203.0.113.6/32 stopped\n  waf_logs (shop) stopped: 0 let in, 2 stopped, 0 of 1: " {
		t.Errorf("part: %s", checked(b))
	}
	if b = checkOf(t, e, BlockCheckRequest{List: "203.0.113.6", Last: 60}); b.Unseen != 1 || b.From != "2026-12-15T09:59:01Z" {
		t.Errorf("a minute: %s %s", b.From, checked(b))
	}
	for _, r := range []BlockCheckRequest{{List: "nobody"}, {List: "203.0.113.6", From: "yesterday"}, {List: "203.0.113.6", From: "2026-12-15T09:00:00Z", To: "2026-12-15T08:00:00Z"}} {
		if _, err := e.BlockCheck(context.Background(), r); err == nil {
			t.Errorf("%+v taken", r)
		}
	}

	// For a network ACL's list, whatever reaches a load balancer got through.
	b = checkOf(t, e, BlockCheckRequest{List: `{"NetworkAcls": [{"Entries": [{"CidrBlock": "203.0.113.5/32", "RuleAction": "deny"}, {"CidrBlock": "203.0.113.10/32", "RuleAction": "deny"}]}]}`})
	if got, want := checked(b), `203.0.113.5/32 through
  alb_logs (app/old/1) through: 6 let in, 0 stopped, 1 of 1: its requests reach the load balancer
  waf_logs (shop) through: 3 let in, 0 stopped, 1 of 1: its requests reach the load balancer
  alb_logs (app/shop/1) through: 2 let in, 0 stopped, 1 of 1: its requests reach the load balancer
203.0.113.10/32 through
  alb_logs (app/shop/1) through: 3 let in, 0 stopped, 1 of 1: its requests reach the load balancer`; got != want || b.Kind != "acl" || len(b.Fixes) != 1 || b.Fixes[0] != fixACL {
		t.Errorf("got\n%s\nwant\n%s\n%q", got, want, b.Fixes)
	}

	hidden := load(t, Options{Source: dir, Hide: hideFile(t, nil, "addresses all"), HideKey: hideKeyFor("k")})
	if _, err := hidden.BlockCheck(context.Background(), BlockCheckRequest{List: "203.0.113.6"}); !errors.Is(err, errUnblockHidden) {
		t.Errorf("hidden: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.BlockCheck(ctx, BlockCheckRequest{List: "203.0.113.6"}); !errors.Is(err, ErrCancelled) {
		t.Errorf("cancelled: %v", err)
	}
}

// CloudFront's and API Gateway's logs only have the answer, and AWS WAF
// can't be in front of a bucket or a Classic Load Balancer.
func TestBlockCheckOthers(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "cf/E1.2026-12-15-10.a1.gz"), "#Version: 1.0", "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status x-edge-result-type x-host-header",
		"2026-12-15\t10:00:00\tIAD\t100\t203.0.113.1\tGET\td1.cloudfront.net\t/\t200\tHit\twww.example.com",
		"2026-12-15\t10:00:01\tIAD\t100\t203.0.113.2\tGET\td1.cloudfront.net\t/\t403\tError\twww.example.com",
		"2026-12-15\t10:00:02\tIAD\t100\t203.0.113.3\tGET\td1.cloudfront.net\t/\t0\tError\twww.example.com",
		"2026-12-15\t10:00:03\tIAD\t100\t203.0.113.4\tGET\td1.cloudfront.net\t/\t403\tMiss\twww.example.com")
	writeGz(t, filepath.Join(dir, "api/a.log.gz"),
		`{"requestId":"a1","ip":"203.0.113.5","requestTime":"15/Dec/2026:10:00:00 +0000","httpMethod":"GET","resourcePath":"/x","status":"200","integrationStatus":"200","domainName":"api.example.com"}`,
		`{"requestId":"a2","ip":"203.0.113.6","requestTime":"15/Dec/2026:10:00:00 +0000","httpMethod":"GET","resourcePath":"/x","status":"403","integrationStatus":"-","domainName":"api.example.com"}`)
	e := load(t, Options{Source: dir})
	b := checkOf(t, e, BlockCheckRequest{List: "203.0.113.1 203.0.113.2 203.0.113.3 203.0.113.4 203.0.113.5 203.0.113.6"})
	if got, want := checked(b), `203.0.113.1/32 through
  cloudfront_logs (d1.cloudfront.net) through: 1 let in, 0 stopped, 1 of 1: CloudFront answered it
203.0.113.4/32 through
  cloudfront_logs (d1.cloudfront.net) through: 1 let in, 0 stopped, 1 of 1: CloudFront answered it
203.0.113.5/32 through
  apigw_logs (api.example.com) through: 1 let in, 0 stopped, 1 of 1: API Gateway answered it
203.0.113.2/32 stopped
  cloudfront_logs (d1.cloudfront.net) stopped: 0 let in, 1 stopped, 0 of 1: `+`
203.0.113.6/32 stopped
  apigw_logs (api.example.com) stopped: 0 let in, 1 stopped, 0 of 1: `+`
203.0.113.3/32 unseen`; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if len(b.Notes) != 2 || !strings.Contains(b.Notes[0], "an answer of 403") || len(b.Fixes) != 2 {
		t.Errorf("%q %q", b.Notes, b.Fixes)
	}
	if _, err := e.BlockCheck(context.Background(), BlockCheckRequest{List: `{"NetworkAcls": [{"Entries": [{"CidrBlock": "203.0.113.5/32", "RuleAction": "deny"}]}]}`}); !errors.Is(err, errNoFlows) {
		t.Errorf("an ACL's: %v", err)
	}

	dir = t.TempDir()
	writeGz(t, filepath.Join(dir, "s3/2026-12-15-10-00-00-ABCDEF0123456789"),
		`79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be files [15/Dec/2026:10:00:00 +0000] 203.0.113.1 - A1206F460EXAMPLE REST.GET.OBJECT big.bin "GET /files/big.bin HTTP/1.1" 200 - 10 10 5 4 "-" "curl/8" - id SigV4 TLS_AES_128_GCM_SHA256 QueryString s3.amazonaws.com TLSv1.3 - - us-west-2`)
	b = checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: "203.0.113.1"})
	if got := checked(b); !strings.HasSuffix(got, "(files) through: 1 let in, 0 stopped, 1 of 1: AWS WAF can't be in front of a bucket itself") || b.Fixes[0] != fixAll {
		t.Errorf("%s %q", got, b.Fixes)
	}
}

// What gets past a network ACL or a firewall is in the logs of connections.
func TestBlockCheckFlows(t *testing.T) {
	dir := t.TempDir()
	at := checkAt.Unix()
	flow := func(eni, src, dst string, sport, dport int, action string, flags int) string {
		return fmt.Sprintf("%s %s %s %d %d 6 5 900 %d %d %s OK %d", eni, src, dst, sport, dport, at, at+30, action, flags)
	}
	writeGz(t, flowLogFile(dir, "fl-0vpc", checkAt), "interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status tcp-flags",
		flow("eni-1", "203.0.113.1", "10.0.1.5", 41000, 443, "ACCEPT", 2), flow("eni-1", "10.0.1.5", "203.0.113.1", 443, 41000, "ACCEPT", 18),
		flow("eni-1", "203.0.113.2", "10.0.1.5", 41000, 22, "REJECT", 2),
		flow("eni-fw", "203.0.113.3", "10.0.1.5", 41000, 443, "ACCEPT", 2),
		flow("eni-2", "10.0.1.6", "203.0.113.4", 42000, 443, "ACCEPT", 2))
	e := load(t, Options{Source: dir})
	const addrs = `"203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32", "203.0.113.4/32"`
	acl := `{"NetworkAcls": [{"Entries": [{"RuleAction": "deny", "CidrBlocks": [` + addrs + `]}]}]}`
	firewall := `{"RuleGroup": {"RuleVariables": {"IPSets": {"X": {"Definition": [` + addrs + `]}}}}}`

	// An ACL is asked for each connection from outside, so one that was let
	// in is proof; and a list that doesn't say what it is of is taken for one.
	const byACL = `203.0.113.1/32 through
  vpc_flow_logs (eni-1) through: 1 let in, 0 stopped, 1 of 1: its connections are let in
203.0.113.3/32 through
  vpc_flow_logs (eni-fw) through: 1 let in, 0 stopped, 1 of 1: its connections are let in
203.0.113.2/32 stopped
  vpc_flow_logs (eni-1) stopped: 0 let in, 1 stopped, 0 of 1: ` + `
203.0.113.4/32 unseen`
	for _, list := range []string{acl, "[" + addrs + "]"} {
		if b := checkOf(t, e, BlockCheckRequest{List: list}); checked(b) != byACL || b.Fixes[0] != fixACL || len(b.Notes) != 1 {
			t.Errorf("got\n%s\nwant\n%s\n%q", checked(b), byACL, b.Notes)
		}
	}
	// A firewall's endpoint lets in what the firewall drops: only an answer
	// is proof. One of ours that called them isn't one.
	b := checkOf(t, e, BlockCheckRequest{List: firewall})
	if got, want := checked(b), `203.0.113.1/32 through
  vpc_flow_logs (eni-1) through: 1 let in, 0 stopped, 1 of 1: its connections are answered
203.0.113.2/32 unseen
203.0.113.3/32 unseen
203.0.113.4/32 unseen`; got != want || b.Fixes[0] != fixFirewall {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if _, err := e.BlockCheck(context.Background(), BlockCheckRequest{List: `{"IPSet": {"Addresses": [` + addrs + `]}}`}); !errors.Is(err, errNoRequests) {
		t.Errorf("an IP set's: %v", err)
	}

	// With a firewall's own logs, what it dropped is told too; an alert that
	// let a packet by isn't proof, as a later rule can drop it.
	dir = t.TempDir()
	event := func(typ, src, dst string, sport, dport int, more string) string {
		return fmt.Sprintf(`{"firewall_name":"edge","availability_zone":"us-east-1a","event_timestamp":"%d","event":{"timestamp":"2026-12-15T10:00:00.000000+0000","flow_id":1,"event_type":%q,"src_ip":%q,"src_port":%d,"dest_ip":%q,"dest_port":%d,"proto":"TCP",%s}}`, at, typ, src, sport, dst, dport, more)
	}
	const drop, pass, pkts = `"alert":{"action":"blocked","signature_id":1,"signature":"x"}`, `"alert":{"action":"allowed","signature_id":2,"signature":"y"}`, `"netflow":{"pkts":3,"bytes":200}`
	writeGz(t, filepath.Join(dir, "fw/a.log.gz"), event("alert", "203.0.113.1", "10.0.1.5", 41000, 443, drop), event("alert", "203.0.113.2", "10.0.1.5", 41000, 443, pass),
		event("netflow", "203.0.113.3", "10.0.1.5", 41000, 443, pkts), event("netflow", "10.0.1.5", "203.0.113.3", 443, 41000, pkts))
	b = checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: firewall})
	if got, want := checked(b), `203.0.113.3/32 through
  network_firewall_logs (edge) through: 1 let in, 0 stopped, 1 of 1: its connections are answered
203.0.113.1/32 stopped
  network_firewall_logs (edge) stopped: 0 let in, 1 stopped, 0 of 1: `+`
203.0.113.2/32 unseen
203.0.113.4/32 unseen`; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	// Next to requests, a list of nobody knows what isn't looked for among
	// the connections, which AWS WAF lets everybody open.
	writeGz(t, filepath.Join(dir, "alb/a.log.gz"), actionLine(checkAt, "shop", "192.0.2.1", "10.0.0.1:80", "200", "waf,forward"))
	b = checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: "203.0.113.3"})
	if b.Unseen != 1 || len(b.Notes) != 2 || !strings.Contains(b.Notes[1], "The logs of connections weren't looked at") {
		t.Errorf("%s %q", checked(b), b.Notes)
	}
	if _, err := load(t, Options{Source: healthOnly(t)}).BlockCheck(context.Background(), BlockCheckRequest{List: "203.0.113.3"}); !errors.Is(err, errNoTraffic) {
		t.Errorf("no traffic: %v", err)
	}
}

// healthOnly is a folder with logs that have no clients in them.
func healthOnly(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "r/a.log.gz"), `{"version":"1.100000","account_id":"1","region":"us-east-1","vpc_id":"vpc-1","query_timestamp":"2026-12-15T10:00:00Z","query_name":"example.com.","query_type":"A","query_class":"IN","rcode":"NOERROR","answers":[],"srcaddr":"10.0.0.1","srcport":"5000","transport":"UDP","srcids":{"instance":"i-1"}}`)
	return dir
}
