package engine

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
)

// mistakenLogs are a WAF's logs of 15 December 2026, from 10:00: visitors a
// rule stops now and then, and others who are stopped and look like them.
func mistakenLogs(t *testing.T) string {
	t.Helper()
	var lines []string
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const common = "AWS-AWSManagedRulesCommonRuleSet"
	add := func(ip, ua, verb, path, action, by, typ, inGroup string) {
		at = at.Add(time.Second)
		groups := ""
		if inGroup != "" {
			groups = fmt.Sprintf(`{"ruleGroupId":"AWS#AWSManagedRulesKnownBadInputsRuleSet","terminatingRule":null},{"ruleGroupId":"AWS#AWSManagedRulesCommonRuleSet","terminatingRule":{"ruleId":%q,"action":"BLOCK"}}`, inGroup)
		}
		uri, args, _ := strings.Cut(path, "?")
		lines = append(lines, fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/shop/1","terminatingRuleId":%q,"terminatingRuleType":%q,"action":%q,"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[%s],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[],"httpRequest":{"clientIp":%q,"country":"US","headers":[{"name":"User-Agent","value":%q}],"uri":%q,"args":%q,"httpVersion":"HTTP/2.0","httpMethod":%q,"requestId":"r%d"}}`,
			at.UnixMilli(), by, typ, action, groups, ip, ua, uri, args, verb, len(lines)))
	}
	pages := func(ip, ua string, n int) {
		for i := range n {
			add(ip, ua, "GET", fmt.Sprintf("/pages/p%d", i%5), "ALLOW", "Default_Action", "REGULAR", "")
		}
	}
	upload := func(ip, ua string, n int) {
		for range n {
			add(ip, ua, "POST", "/files/Zelda_Quimby/17", "BLOCK", common, "MANAGED_RULE_GROUP", "SizeRestrictions_BODY")
		}
	}
	// Two whose upload is too large for a rule, one of them on a phone and
	// twice; one never went on, as it didn't work.
	pages("203.0.113.1", uaEdge, 8)
	upload("203.0.113.1", uaEdge, 1)
	pages("203.0.113.1", uaEdge, 3)
	pages("203.0.113.2", uaCriOS, 9)
	upload("203.0.113.2", uaCriOS, 2)
	// Somebody whose search has a word a rule of ours doesn't like.
	pages("203.0.113.3", uaFirefox, 6)
	add("203.0.113.3", uaFirefox, "GET", "/search?q=union+station", "BLOCK", "no-sql", "REGULAR", "")
	pages("203.0.113.3", uaFirefox, 1)
	// An app that sends all day, and is stopped once.
	for range 60 {
		add("203.0.113.4", "ScanSender/2.1", "POST", "/files", "ALLOW", "Default_Action", "REGULAR", "")
	}
	add("203.0.113.4", "ScanSender/2.1", "POST", "/files", "BLOCK", common, "MANAGED_RULE_GROUP", "SizeRestrictions_BODY")
	pages("203.0.113.4", "ScanSender/2.1", 1)

	// Not they: whom a block list caught halfway,
	pages("198.51.100.1", uaEdge, 30)
	for range 5 {
		add("198.51.100.1", uaEdge, "GET", "/pages/p1", "BLOCK", "block-list", "REGULAR", "")
	}
	// who is over a rate limit, or was only challenged,
	pages("198.51.100.2", uaEdge, 30)
	add("198.51.100.2", uaEdge, "GET", "/pages/p1", "BLOCK", "limit", "RATE_BASED", "")
	pages("198.51.100.2", uaEdge, 2)
	pages("198.51.100.3", uaEdge, 9)
	add("198.51.100.3", uaEdge, "GET", "/pages/p1", "CHALLENGE", "bots", "REGULAR", "")
	// who looks for a way in, or sends an attack, next to pages,
	pages("198.51.100.4", uaEdge, 9)
	add("198.51.100.4", uaEdge, "GET", "/.env", "ALLOW", "Default_Action", "REGULAR", "")
	upload("198.51.100.4", uaEdge, 1)
	pages("198.51.100.5", uaEdge, 9)
	add("198.51.100.5", uaEdge, "GET", "/search?q=1'+union+select+password+from+users--", "BLOCK", "no-sql", "REGULAR", "")
	pages("198.51.100.5", uaEdge, 1)
	// who is stopped as often as not, opens one page over and over, says it
	// is a bot, or is a script that is stopped now and then.
	pages("198.51.100.6", uaEdge, 6)
	upload("198.51.100.6", uaEdge, 5)
	pages("198.51.100.6", uaEdge, 1)
	for range 9 {
		add("198.51.100.7", uaEdge, "GET", "/login", "ALLOW", "Default_Action", "REGULAR", "")
	}
	upload("198.51.100.7", uaEdge, 1)
	pages("198.51.100.8", "ExampleBot/1.0 (+https://bot.example.com)", 70)
	upload("198.51.100.8", "ExampleBot/1.0 (+https://bot.example.com)", 1)
	pages("198.51.100.9", "python-requests/2.32", 60)
	upload("198.51.100.9", "python-requests/2.32", 9)
	pages("198.51.100.9", "python-requests/2.32", 1)

	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "111122223333_waflogs_us-east-1_shop_20261215T1000Z_1.log.gz"), lines...)
	return dir
}

func mistakenRows(t *testing.T, e *Engine, req DashboardRequest) string {
	t.Helper()
	req.Table = "waf_logs"
	if req.From == "" {
		req.Last = -1
	}
	d, err := e.Dashboard(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	res := d.Panels["mistaken"].Result
	var out []string
	for i := range res.Rows {
		var r []string
		for _, c := range []string{"rule", "in_group", "visitors", "turned_away", "of all %", "paths", "top_path", "let_through", "software", "client_ip"} {
			r = append(r, col(t, res, i, c))
		}
		out = append(out, strings.Join(r, "|"))
	}
	return strings.Join(out, "\n")
}

func TestMistaken(t *testing.T) {
	dir := mistakenLogs(t)
	e := load(t, Options{Source: dir})
	// 21 were stopped at the uploads, 4 of them the three visitors'.
	const upload = "AWS-AWSManagedRulesCommonRuleSet|SizeRestrictions_BODY|3|4|19|2|/files/Zelda_Quimby/{n}|81|Chrome Mobile iOS|203.0.113.2"
	const search = "no-sql||1|1|50|1|/search|7|Firefox|203.0.113.3"
	got := mistakenRows(t, e, DashboardRequest{})
	if got != upload+"\n"+search {
		t.Errorf("%s\nwant\n%s\n%s", got, upload, search)
	}
	// They are who they are whatever is picked: a rule, or one of them.
	for _, c := range []struct {
		f    DashboardFilter
		want string
	}{
		{DashboardFilter{Rule: "no-sql"}, search},
		{DashboardFilter{Rule: "SizeRestrictions_BODY"}, upload},
		{DashboardFilter{ClientIP: "203.0.113.3"}, strings.Replace(search, "|50|", "|100|", 1)},
		{DashboardFilter{ClientIP: "198.51.100.5"}, ""},
		{DashboardFilter{Action: "ALLOW"}, ""},
	} {
		if got := mistakenRows(t, e, DashboardRequest{Filter: c.f}); got != c.want {
			t.Errorf("%+v:\n%s\nwant\n%s", c.f, got, c.want)
		}
	}
	// A range in which nobody was let in tells nothing of anybody.
	if got := mistakenRows(t, e, DashboardRequest{From: "2026-12-15T10:00:09Z", To: "2026-12-15T10:00:10Z"}); got != "" {
		t.Errorf("one second: %s", got)
	}
	// What is hidden stays so.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/files/*", "addresses"), HideKey: hideKeyFor("k")})
	if got := mistakenRows(t, e, DashboardRequest{}); !strings.Contains(got, "|3|4|") || !strings.Contains(got, "/files/{hidden}") || strings.Contains(got, "Quimby") || strings.Contains(got, "203.0.113") {
		t.Errorf("hidden: %s", got)
	}
}

// The alert rule tells of a rule that turned several visitors away, or the
// same one again and again, and not of one who was stopped once.
func TestMistakenRule(t *testing.T) {
	ctx := context.Background()
	for s, want := range map[string]string{"WAF mistaken": "waf mistaken|6h0m0s", "waf mistaken / 24H": "waf mistaken/24h|24h0m0s", "waf group=shop mistaken": "waf group=shop mistaken|6h0m0s"} {
		if r, err := ParseAlertRule(s); err != nil || r.Text+"|"+r.Window.String() != want {
			t.Errorf("%s: %+v, %v", s, r, err)
		}
	}
	if _, err := ParseAlertRule("vpc mistaken"); err == nil || !strings.Contains(err.Error(), "mistaken is for waf") {
		t.Error(err)
	}
	find := func(e *Engine, rule, from, to string) string {
		t.Helper()
		r := mustRule(t, rule)
		at := func(s string) time.Time {
			x, err := time.Parse(time.RFC3339, "2026-12-15T"+s+"Z")
			if err != nil {
				t.Fatal(err)
			}
			return x
		}
		list, err := caughtRules["mistaken"].find(e, ctx, r, e.tablesNow()[0], at(from), at(to))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, it := range list {
			out = append(out, strings.ReplaceAll(it.key, "\n", "+")+": "+it.text)
		}
		return strings.Join(out, "\n")
	}
	dir := mistakenLogs(t)
	e := load(t, Options{Source: dir})
	const upload = "AWS-AWSManagedRulesCommonRuleSet+SizeRestrictions_BODY: `SizeRestrictions_BODY` of `AWS-AWSManagedRulesCommonRuleSet` (turned away 3 visitors 4 times, most at `/files/Zelda_Quimby/{n}`)"
	if got := find(e, "waf mistaken", "10:00:00", "12:00:00"); got != upload {
		t.Errorf("%s\nwant\n%s", got, upload)
	}
	// One for a part of the logs looks at that part alone.
	if got := find(e, "waf group=shop mistaken", "10:00:00", "12:00:00"); got != upload {
		t.Errorf("a part: %s", got)
	}
	if got := find(e, "waf group=blog mistaken", "10:00:00", "12:00:00"); got != "" {
		t.Errorf("another part: %s", got)
	}
	// Two of them, in the first half minute.
	if got := find(e, "waf mistaken", "10:00:00", "10:00:30"); got != "" {
		t.Errorf("two visitors are enough: %s", got)
	}
	// What is hidden stays so.
	e = load(t, Options{Source: dir, Hide: hideFile(t, nil, "/files/*", "addresses"), HideKey: hideKeyFor("k")})
	if got := find(e, "waf mistaken", "10:00:00", "12:00:00"); !strings.Contains(got, "3 visitors 4 times, most at `/files/{hidden}`") || strings.Contains(got, "Quimby") {
		t.Errorf("hidden: %s", got)
	}
}

// Many people can be behind one address: what counts then is how often it
// was turned away. The digest has the same line, and a redacted one no
// file's name.
func TestMistakenOften(t *testing.T) {
	ctx := context.Background()
	var lines []string
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for i := range 40 {
		at = at.Add(time.Minute)
		uri, action, by := fmt.Sprintf("/pages/p%d", i%5), "ALLOW", "Default_Action"
		if i%8 == 3 {
			uri, action, by = "/reports/Zelda_Quimby_Report.pdf", "BLOCK", "no-large-body"
		}
		lines = append(lines, fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/shop/1","terminatingRuleId":%q,"terminatingRuleType":"REGULAR","action":%q,"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[],"httpRequest":{"clientIp":"203.0.113.7","country":"US","headers":[{"name":"User-Agent","value":%q}],"uri":%q,"args":"","httpVersion":"HTTP/2.0","httpMethod":"GET","requestId":"r%d"}}`,
			at.UnixMilli(), by, action, uaEdge, uri, i))
	}
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "111122223333_waflogs_us-east-1_shop_20261215T1000Z_1.log.gz"), lines...)
	e := load(t, Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{7}, 32))})
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	const line = "1 WAF rule that may block real visitors: `no-large-body` (turned away 1 visitor 5 times, most at `/reports/"
	for _, redacted := range []bool{false, true} {
		digest := e.Digest
		if redacted {
			digest = e.RedactedDigest
		}
		d, err := digest(ctx, day, day.AddDate(0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(d.Lines(), "\n")
		if !strings.Contains(got, line) || strings.Contains(got, "Quimby") == redacted {
			t.Errorf("redacted %v:\n%s", redacted, got)
		}
	}
}
