package engine

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

// A limited is a request in front of a rate limit: what the limit did is let
// (""), turned away, or only counted.
type limited struct {
	at       time.Time
	ip, ua   string
	url      string
	status   int
	did      string
	byServer bool // it was the server behind that answered 429
}

const (
	didTurn  = "turned away"
	didCount = "counted"
)

// limitedRows are requests of 15 December 2026, from 10:00, on a shop with a
// limit on its login. Those turned away are: a visitor who mistyped the
// password, an office behind one address, a login bot, a scanner, a partner's
// program that is known, and one that asks for nothing but the login.
func limitedRows(over string) []limited {
	var out []limited
	start := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	add := func(sec int, ip, ua, url string, status int, did string) {
		if did == didTurn {
			status = 429
		}
		out = append(out, limited{at: start.Add(time.Duration(sec) * time.Second), ip: ip, ua: ua, url: url, status: status, did: did})
	}
	pages := func(sec int, ip, ua string, n int) {
		for i := range n {
			add(sec+i*7, ip, ua, []string{"/", "/shoes", "/boots", "/cart", "/help"}[i%5], 200, "")
		}
	}
	pages(0, "203.0.113.1", uaFirefox, 9)
	for i := range 12 {
		did, status := "", 401
		if i >= 10 {
			did = over
		}
		add(100+i*4, "203.0.113.1", uaFirefox, "/login", status, did)
	}
	for i, ua := range []string{uaEdge, uaFirefox, uaCriOS, uaChrome, uaSafari} {
		pages(200+i, "203.0.113.2", ua, 10)
		add(240+i, "203.0.113.2", ua, "/login", 200, "")
		add(250+i, "203.0.113.2", ua, "/login", 200, "")
		add(260+i, "203.0.113.2", ua, "/login", 200, over)
	}
	for i := range 300 {
		did := over
		if i < 10 {
			did = ""
		}
		add(600+i, "198.51.100.1", uaChrome, "/login", 401, did)
	}
	for i := range 15 {
		did := over
		if i < 10 {
			did = ""
		}
		add(1000+i, "198.51.100.2", uaChrome, "/login", 200, did)
	}
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/backup.sql"} {
		add(1020, "198.51.100.2", uaChrome, p, 404, "")
	}
	for i := range 16 {
		did := over
		if i < 10 {
			did = ""
		}
		add(1100+i, "198.51.100.3", "partner-sync/2.1", "/login", 200, did)
		add(1200+i, "198.51.100.4", "okhttp/4.12.0", "/login", 200, did)
	}
	// Who stays under it.
	for i := range 30 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i)
		pages(1300+i*9, ip, uaEdge, 6)
		add(1310+i*9, ip, uaEdge, "/login", 200, "")
	}
	slices.SortStableFunc(out, func(a, b limited) int { return a.at.Compare(b.at) })
	return out
}

const limitName = "local-athena-rate-login"

// limitedLine is such a request as each of these logs it.
var limitedLine = map[string]func(r limited, i int) string{
	"web": func(r limited, _ int) string {
		return fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d 153 "-" "%s"`, r.ip, r.at.Format("02/Jan/2006:15:04:05 -0700"), r.url, r.status, r.ua)
	},
	"haproxy": func(r limited, _ int) string {
		to, ended, heads := "app/web1 0/0/1/2/3", "----", "|"
		if r.did != "" {
			heads = limitName + "|"
		}
		if r.did == didTurn {
			to, ended = "web/<NOSRV> 0/-1/-1/-1/0", "PR--"
		}
		return fmt.Sprintf(`%s:41000 [%s] web %s %d 190 - - %s 1/1/0/0/0 0/0 {%s%s} "GET %s HTTP/1.1"`, r.ip, r.at.Format("02/Jan/2006:15:04:05.000"), to, r.status, ended, heads, r.ua, r.url)
	},
	"envoy": func(r limited, _ int) string {
		details, flags, host := "via_upstream", "-", `"10.0.2.15:8080"`
		if r.did == didTurn {
			details, flags, host = "local_rate_limited", "RL", "null"
		}
		return fmt.Sprintf(`{"start_time":"%s","method":"GET","path":"%s","protocol":"HTTP/1.1","response_code":%d,"response_flags":"%s","response_code_details":"%s","bytes_sent":19,"duration":1,"authority":"shop.example.com","upstream_host":%s,"upstream_cluster":"shop","downstream_remote_address":"%s:41000","user_agent":"%s"}`,
			r.at.Format(time.RFC3339), r.url, r.status, flags, details, host, r.ip, r.ua)
	},
	"traefik": func(r limited, _ int) string {
		from := r.status
		if r.did == didTurn {
			from = 0
		}
		return fmt.Sprintf(`{"ClientHost":"%s","DownstreamContentSize":9,"DownstreamStatus":%d,"Duration":50433,"OriginContentSize":0,"OriginDuration":0,"OriginStatus":%d,"RequestHost":"shop.example.com","RequestMethod":"GET","RequestPath":"%s","RequestProtocol":"HTTP/1.1","RequestScheme":"http","RouterName":"shop@file","StartUTC":"%s","entryPointName":"web","level":"info","msg":"","request_User-Agent":"%s","time":"%[5]s"}`,
			r.ip, r.status, from, r.url, r.at.Format(time.RFC3339), r.ua)
	},
	"cloudflare": func(r limited, i int) string {
		did, rule := "unknown", ""
		switch r.did {
		case didTurn:
			did, r.status = "managedChallenge", 403
		case didCount:
			did = "log"
		}
		if r.did != "" {
			rule = `,"SecurityRuleID":"f00d","SecurityRuleDescription":"` + limitName + `","SecurityActions":["` + did + `"],"SecurityRuleIDs":["f00d"],"SecuritySources":["rateLimit"]`
		}
		return fmt.Sprintf(`{"ClientIP":"%s","ClientRequestHost":"shop.example.com","ClientRequestMethod":"GET","ClientRequestPath":"%s","ClientRequestURI":"%[2]s","ClientRequestUserAgent":"%s","EdgeEndTimestamp":"%s","EdgeStartTimestamp":"%[4]s","EdgeResponseBytes":300,"EdgeResponseStatus":%d,"OriginResponseStatus":200,"RayID":"r%d","SecurityAction":"%s"%s,"ZoneName":"example.com"}`,
			r.ip, r.url, r.ua, r.at.Format(time.RFC3339), r.status, i, did, rule)
	},
	"waf": func(r limited, i int) string {
		action, by, typ, counted := "ALLOW", "Default_Action", "REGULAR", ""
		switch r.did {
		case didTurn:
			action, by, typ = "BLOCK", limitName, "RATE_BASED"
		case didCount:
			counted = `{"ruleId":"` + limitName + `","action":"COUNT"}`
		}
		return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/shop/1","terminatingRuleId":%q,"terminatingRuleType":%q,"action":%q,"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[],"rateBasedRuleList":[{"rateBasedRuleId":"a1","rateBasedRuleName":"everything","limitKey":"IP","maxRateAllowed":5000,"evaluationWindowSec":"300","limitValue":%[5]q},{"rateBasedRuleId":"a2","rateBasedRuleName":"`+limitName+`","limitKey":"IP","maxRateAllowed":10,"evaluationWindowSec":"120","limitValue":%[5]q}],"nonTerminatingMatchingRules":[%[6]s],"httpRequest":{"clientIp":%[5]q,"country":"US","headers":[{"name":"User-Agent","value":%[7]q}],"uri":%[8]q,"args":"","httpVersion":"HTTP/2.0","httpMethod":"GET","requestId":"r%[9]d"}}`,
			r.at.UnixMilli(), by, typ, action, r.ip, counted, r.ua, r.url, i)
	},
	"alb": func(r limited, _ int) string {
		target := fmt.Sprint(r.status)
		return fmt.Sprintf(`https %s app/lb-a/1 %s:1000 10.0.1.5:80 0.001 0.010 0.000 %d %s 10 100 "GET https://shop.example.com:443%s HTTP/1.1" "%s" - - arn:tg`,
			r.at.Format("2006-01-02T15:04:05.000000Z"), r.ip, r.status, target, r.url, r.ua)
	},
}

func writeLimited(t *testing.T, kind string, rows []limited) string {
	t.Helper()
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = limitedLine[kind](r, i)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (c *RateCheck) kinds() string {
	var out []string
	for _, a := range c.Clients {
		out = append(out, fmt.Sprintf("%s %s %d+%d", a.Client, a.Kind, a.Turned, a.Counted))
	}
	return strings.Join(out, "\n")
}

func (c *RateCheck) told() string {
	return c.Says + "\n" + strings.Join(c.Fixes, "\n") + "\n" + strings.Join(c.Notes, "\n")
}

func TestRateCheck(t *testing.T) {
	for _, c := range []struct {
		kind, did, limit string
		told             []string
	}{
		{"web", didTurn, "", nil},
		{"haproxy", didTurn, limitName, nil},
		{"haproxy", didCount, limitName, []string{"So far it only counts at /login: it would have turned away"}},
		{"envoy", didTurn, "", nil},
		{"traefik", didTurn, "", nil},
		{"cloudflare", didTurn, limitName, []string{"got a CAPTCHA or a challenge", "ask for a Challenge in place of Block"}},
		{"cloudflare", didCount, limitName, []string{"So far it only counts at /login"}},
		{"waf", didTurn, limitName, []string{"ask for a Challenge in place of Block"}},
		{"waf", didCount, limitName, []string{"So far it only counts at /login"}},
		{"alb", didTurn, rateBehind, []string{"AWS WAF answers 403", "by a server behind the load balancer"}},
	} {
		t.Run(c.kind+" "+c.did, func(t *testing.T) {
			t.Parallel()
			e := load(t, Options{Source: writeLimited(t, c.kind, limitedRows(c.did)), Allowlist: allowOpen(t, "198.51.100.3")})
			got, err := e.RateCheck(context.Background(), RateCheckRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/login"})
			if err != nil {
				t.Fatal(err)
			}
			n := func(k int) string {
				if c.did == didTurn {
					return fmt.Sprintf("%d+0", k)
				}
				return fmt.Sprintf("0+%d", k)
			}
			// The bot went on though nothing worked, which AWS WAF's logs
			// don't tell, nor Cloudflare's for what it let through.
			bot := RateSuspect
			if c.kind == "waf" {
				bot = RateUnclear
			}
			want := []string{"203.0.113.2 visitor " + n(5), "203.0.113.1 visitor " + n(2), "198.51.100.3 known good " + n(6)}
			if bot == RateUnclear {
				want = append(want, "198.51.100.1 unclear "+n(290), "198.51.100.4 unclear "+n(6), "198.51.100.2 suspicious "+n(5))
			} else {
				want = append(want, "198.51.100.4 unclear "+n(6), "198.51.100.1 suspicious "+n(290), "198.51.100.2 suspicious "+n(5))
			}
			if k := got.kinds(); k != strings.Join(want, "\n") {
				t.Errorf("%s\nwant\n%s", k, strings.Join(want, "\n"))
			}
			if got.Turned+got.Counted != 314 || got.Addresses != 6 || got.Visitors != (RateKind{2, 7}) || got.Good != (RateKind{1, 6}) || got.OK {
				t.Errorf("%+v", got)
			}
			if len(got.Limits) != 1 || got.Limits[0].Name != c.limit || len(got.Pages) != 1 || got.Pages[0].Page != "/login" {
				t.Errorf("limits %+v, pages %+v", got.Limits, got.Pages)
			}
			if c.kind == "waf" && (got.Limit != 10 || got.Window != 120 || got.Limits[0].Limit != 10) {
				t.Errorf("the WAF's limit: %d in %d, %+v", got.Limit, got.Window, got.Limits)
			}
			if got.Higher != 20 || got.StillOver != 1 {
				t.Errorf("higher: %d, %d still over", got.Higher, got.StillOver)
			}
			for _, s := range append(c.told, "2 of them look like real visitors.", "A limit of 20 requests in", "addresses that several people share", "known to be good was turned away") {
				if !strings.Contains(got.told(), s) {
					t.Errorf("no %q in\n%s", s, got.told())
				}
			}
			rows, err := csv.NewReader(strings.NewReader(got.Files[0].Text)).ReadAll()
			if err != nil || len(rows) != 7 || rows[1][0] != "203.0.113.2" || rows[1][1] != RateVisitor {
				t.Errorf("%v, %v", rows, err)
			}
		})
	}
}

// With the limit known, who should have been turned away and wasn't is told;
// with none in place, what the page is asked for at most.
func TestRateCheckMissed(t *testing.T) {
	ctx := context.Background()
	rows := limitedRows(didTurn)
	at := rows[len(rows)-1].at
	for i := range 60 { // by another way
		rows = append(rows, limited{at: at.Add(time.Duration(i) * time.Second), ip: "198.51.100.9", ua: uaChrome, url: "/login", status: 401})
	}
	e := load(t, Options{Source: writeLimited(t, "web", rows)})
	ask := func(e *Engine, req RateCheckRequest) *RateCheck {
		t.Helper()
		req.Last = -1
		c, err := e.RateCheck(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := ask(e, RateCheckRequest{Page: "/login", Limit: 10, Window: 300})
	if c.Missed != 1 || c.Most != 60 || len(c.MissedTop) != 1 || c.MissedTop[0] != (RateMissed{"198.51.100.9", 60}) || !strings.Contains(c.told(), "1 address asked for the page over 20 times in 5 minutes since it first turned somebody away and never was turned away: 198.51.100.9 (60).") {
		t.Errorf("%+v\n%s", c, c.told())
	}
	if c = ask(e, RateCheckRequest{Page: "/login"}); c.Missed != 0 || c.Most != 60 {
		t.Errorf("no limit known: %+v", c)
	}
	// Every page: the limits can be others.
	if c = ask(e, RateCheckRequest{}); c.Turned != 314 || c.Higher != 0 || !strings.Contains(c.told(), "Pick a page") || c.Missed != 0 {
		t.Errorf("every page: %+v", c)
	}
	// A page with none.
	if c = ask(e, RateCheckRequest{Page: "/cart", Limit: 5, Window: 60}); c.Turned != 0 || c.Says != "No rate limit turned anybody away at /cart in this range. The busiest address asked for it 10 times in 1 minute, over the limit of 5 but not by far." {
		t.Errorf("none there: %s", c.told())
	}
	if c = ask(e, RateCheckRequest{Page: "/cart", Limit: 20, Window: 60}); !c.OK || !strings.HasSuffix(c.Says, ", within the limit of 20.") || len(c.Files) != 0 || !strings.Contains(c.told(), "nginx answers 503") {
		t.Errorf("none needed: %s", c.told())
	}
	if c = ask(e, RateCheckRequest{Page: "/nowhere"}); c.Says != "No rate limit turned anybody away at /nowhere in this range." || c.OK {
		t.Errorf("no such page: %s", c.told())
	}

	// A filter that counts narrows it, as the rate limit's do.
	for _, req := range []RateCheckRequest{{Window: -1}, {Window: 1e6}, {Limit: -1}, {Limit: 3e9}, {Page: "/" + strings.Repeat("x", 5000)}} {
		if _, err := e.RateCheck(ctx, req); err == nil {
			t.Errorf("%.80v was taken", req)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.RateCheck(stopped, RateCheckRequest{}); !errors.Is(err, ErrCancelled) && !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// Once nobody real is among them, there is nothing to do but to let it work.
func TestRateCheckWorks(t *testing.T) {
	bots := func(did string) []limited {
		return slices.DeleteFunc(limitedRows(did), func(r limited) bool {
			return strings.HasPrefix(r.ip, "203.0.113.") || r.ip == "198.51.100.3"
		})
	}
	for did, want := range map[string]string{didTurn: "301 requests of 3 addresses were turned away at /login. None of them looks like a real visitor.",
		didCount: "So far it only counts at /login: it would have turned away 301 requests of 3 addresses. None of them looks like a real visitor."} {
		e := load(t, Options{Source: writeLimited(t, "waf", bots(did))})
		c, err := e.RateCheck(context.Background(), RateCheckRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/login"})
		if err != nil {
			t.Fatal(err)
		}
		if c.Says != want || !c.OK || (did == didCount) != strings.Contains(c.told(), "ready to be put to work: change its action from Count to Block") {
			t.Errorf("%s: %v\n%s", did, c.OK, c.told())
		}
	}
}

// A rule in a rule group of one's own is named by the group's line, one that
// counts in there too; a CAPTCHA is told from a refusal; what other rules
// stopped is none of a limit's; and Envoy can answer with another status.
func TestRateCheckOtherWays(t *testing.T) {
	ask := func(dir string) *RateCheck {
		t.Helper()
		c, err := load(t, Options{Source: dir}).RateCheck(context.Background(), RateCheckRequest{DashboardRequest: DashboardRequest{Last: -1}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(ip, by, typ, action, groups, rates string) {
		lines = append(lines, fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/shop/1","terminatingRuleId":%q,"terminatingRuleType":%q,"action":%q,"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[%s],"rateBasedRuleList":[%s],"nonTerminatingMatchingRules":[],"httpRequest":{"clientIp":%q,"country":"US","headers":[{"name":"User-Agent","value":%q}],"uri":"/login","args":"","httpVersion":"HTTP/2.0","httpMethod":"GET","requestId":"r"}}`,
			at.Add(time.Duration(len(lines))*time.Second).UnixMilli(), by, typ, action, groups, rates, ip, uaEdge))
	}
	const group, rate = "arn:aws:wafv2:us-east-1:111122223333:regional/rulegroup/mine/1", `{"rateBasedRuleName":"fast","maxRateAllowed":100,"evaluationWindowSec":"60"}`
	stops := func(rule, action string) string {
		return fmt.Sprintf(`{"ruleGroupId":%q,"terminatingRule":{"ruleId":%q,"action":%q},"nonTerminatingMatchingRules":[]}`, group, rule, action)
	}
	add("203.0.113.1", group, "GROUP", "BLOCK", stops("fast", "BLOCK"), rate)
	add("203.0.113.2", group, "GROUP", "CAPTCHA", stops("fast", "CAPTCHA"), rate)
	add("203.0.113.3", "Default_Action", "REGULAR", "ALLOW", fmt.Sprintf(`{"ruleGroupId":%q,"terminatingRule":null,"nonTerminatingMatchingRules":[{"ruleId":"fast","action":"COUNT"}]}`, group), rate)
	// None of these is a limit's: a rule of the same group, one that counts,
	// and a managed group's.
	add("203.0.113.4", group, "GROUP", "BLOCK", stops("no-bots", "BLOCK"), rate)
	add("203.0.113.5", "Default_Action", "REGULAR", "ALLOW", fmt.Sprintf(`{"ruleGroupId":%q,"terminatingRule":null,"nonTerminatingMatchingRules":[{"ruleId":"odd","action":"COUNT"}]}`, group), rate)
	add("203.0.113.6", "AWS-AWSManagedRulesCommonRuleSet", "MANAGED_RULE_GROUP", "BLOCK", stops("fast", "BLOCK"), rate)
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "waf.log.gz"), lines...)
	c := ask(dir)
	if c.kinds() != "203.0.113.1 unclear 1+0\n203.0.113.2 unclear 1+0\n203.0.113.3 unclear 0+1" || len(c.Limits) != 1 || c.Limits[0] != (LimitSeen{Name: "fast", Turned: 2, Counted: 1, Addresses: 3, Limit: 100, Window: 60}) || c.Challenged != 1 ||
		!strings.HasPrefix(c.Says, "2 requests of 3 addresses were turned away, and 1 only counted.") {
		t.Errorf("%s\n%+v\n%s", c.kinds(), c.Limits, c.told())
	}

	dir = t.TempDir()
	writePlain(t, filepath.Join(dir, "envoy.log"), `{"start_time":"2026-12-15T10:00:00Z","method":"GET","path":"/login","protocol":"HTTP/1.1","response_code":503,"response_flags":"RL","response_code_details":"local_rate_limited","bytes_sent":19,"duration":1,"authority":"shop.example.com","upstream_host":null,"upstream_cluster":"shop","downstream_remote_address":"203.0.113.1:41000"}`,
		`{"start_time":"2026-12-15T10:00:01Z","method":"GET","path":"/login","protocol":"HTTP/1.1","response_code":503,"response_flags":"UF","response_code_details":"upstream_reset","bytes_sent":19,"duration":1,"authority":"shop.example.com","upstream_host":null,"upstream_cluster":"shop","downstream_remote_address":"203.0.113.2:41000"}`)
	if c := ask(dir); c.kinds() != "203.0.113.1 unclear 1+0" || !strings.Contains(c.told(), "no user agents") {
		t.Errorf("%s\n%s", c.kinds(), c.told())
	}
}

// A limit that counts by a load balancer's address turns everybody away.
func TestRateCheckProxy(t *testing.T) {
	rows := limitedRows(didTurn)
	for i := range rows {
		rows[i].ip = fmt.Sprintf("10.0.0.%d", 5+i%2)
	}
	e := load(t, Options{Source: writeLimited(t, "haproxy", rows)})
	c, err := e.RateCheck(context.Background(), RateCheckRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil {
		t.Fatal(err)
	}
	if c.OK || !strings.Contains(c.told(), "mostly private ones, such as of a load balancer in front") || !strings.Contains(c.told(), "set-src") {
		t.Errorf("%s", c.told())
	}
}

// The sample WAF logs have an office that the login's limit turns away with
// the bots, and what the limit is.
func TestRateCheckSample(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "waf", Days: 2, Rows: 3000, Seed: 7, FilesPerDay: 4, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir})
	c, err := e.RateCheck(context.Background(), RateCheckRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/api/login"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Visitors != (RateKind{Addresses: 1, Requests: 6}) || c.Suspicious.Addresses != 36 || c.Limit != 10 || c.Window != 60 || c.Higher != 20 || c.StillOver != 0 || c.Missed != 0 ||
		!strings.Contains(c.Clients[0].Why, "5 browsers or apps, as of people who share an address") || !strings.Contains(c.told(), "would have let that visitor through, but stopped none of the 36 addresses that don't look like one") {
		t.Errorf("%+v\n%s", c.Clients[:min(2, len(c.Clients))], c.told())
	}
}
