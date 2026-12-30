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

// wafReq is a request in a WAF log: at a minute of the hour, from ip, with a
// fingerprint and a user agent, for a path.
type wafReq struct {
	min          int
	ip, fp       string
	ua, path, do string
}

const (
	uaEdge    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0"
	uaSafari  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
	uaFirefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
	uaCriOS   = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0.0.0 Mobile/15E148 Safari/604.1"
)

func wafLogsOf(t *testing.T, reqs []wafReq) string {
	t.Helper()
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i, q := range reqs {
		do := q.do
		if do == "" {
			do = "ALLOW"
		}
		prints := ""
		if ja3, ok := strings.CutPrefix(q.fp, "ja3:"); ok {
			prints = fmt.Sprintf(`,"ja3Fingerprint":%q`, ja3)
		} else if q.fp != "" {
			prints = fmt.Sprintf(`,"ja3Fingerprint":"%032x","ja4Fingerprint":%q`, i, q.fp)
		}
		fmt.Fprintf(&b, `{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:111122223333:regional/webacl/shop/1","terminatingRuleId":"r","terminatingRuleType":"REGULAR","action":%q,"terminatingRuleMatchDetails":[],"httpSourceName":"ALB","httpSourceId":"x","ruleGroupList":[],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[],"httpRequest":{"clientIp":%q,"country":"US","headers":[{"name":"Host","value":"shop.example.com"},{"name":"User-Agent","value":%q}],"uri":%q,"args":"","httpVersion":"HTTP/2.0","httpMethod":"GET","requestId":"r%d"}%s}`+"\n",
			at.Add(time.Duration(q.min)*time.Minute+time.Duration(i)*time.Millisecond).UnixMilli(), do, q.ip, q.ua, q.path, i, prints)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "111122223333_waflogs_us-east-1_shop_20261215T1000Z_1.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// people are clients with a browser each: n addresses that open pages
// pages, every so many of them blocked (0 for none).
func people(fp, ua string, net, n, pages, blocked int) (out []wafReq) {
	for i := range n * pages {
		q := wafReq{min: i % 50, ip: fmt.Sprintf("192.0.%d.%d", net, 1+i%n), fp: fp, ua: ua, path: fmt.Sprintf("/p%d", i%7)}
		if blocked > 0 && i%blocked == 0 {
			q.do = "BLOCK"
		}
		out = append(out, q)
	}
	return out
}

func bots(fp, path string, net, n, each, blocked int, uas ...string) (out []wafReq) {
	for i := range n * each {
		q := wafReq{min: i % 50, ip: fmt.Sprintf("198.51.%d.%d", net, 1+i/each), fp: fp, ua: uas[i%len(uas)], path: path}
		if i%each >= each-blocked {
			q.do = "BLOCK"
		}
		out = append(out, q)
	}
	return out
}

func looks(t *testing.T, e *Engine, f DashboardFilter) map[string]string {
	t.Helper()
	res := panel(t, e, DashboardRequest{Last: -1, Filter: f}, "fingerprints")
	out := map[string]string{}
	for i := range res.Rows {
		out[col(t, res, i, "fingerprint")] = col(t, res, i, "looks_like")
	}
	return out
}

func TestFingerprints(t *testing.T) {
	const chrome, firefox, stuffer, reader = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1715h2_bbbbbbbbbbbb_000000000002", "t13d1713h1_cccccccccccc_000000000003", "t13d1311h1_dddddddddddd_000000000004"
	var reqs []wafReq
	reqs = append(reqs, people(chrome, uaChrome, 2, 40, 12, 50)...)
	reqs = append(reqs, people(firefox, uaFirefox, 3, 12, 12, 40)...)
	reqs = append(reqs, bots(stuffer, "/login", 100, 6, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(reader, "/items/1", 101, 24, 2, 0, uaChrome, uaSafari, uaFirefox)...)
	// A request over plain HTTP has none.
	reqs = append(reqs, wafReq{ip: "192.0.2.250", ua: "curl/8", path: "/"})
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	res := panel(t, e, DashboardRequest{Last: -1}, "fingerprints")
	want := reader + " | claims several browsers | 24 | 0 | 48 | 0 | 48 | Chrome, Firefox, Safari | /items/{n}\n" +
		stuffer + " | changes address | 6 | 6 | 36 | 12 | 24 | Chrome | /login\n" +
		chrome + " |  | 40 | 4 | 480 | 10 | 470 | Chrome | /p3\n" +
		firefox + " |  | 12 | 3 | 144 | 4 | 140 | Firefox | /p3"
	got := rowsText(t, res, "fingerprint", "looks_like", "addresses", "turned_away_at", "requests", "turned_away", "let_through", "says_it_is", "top_path")
	if got != want {
		t.Errorf("fingerprints:\n%s\nwant\n%s", got, want)
	}
	// Its value filters the board, a JA3 as well as a JA4.
	ctx := context.Background()
	for _, c := range []struct{ v, want string }{{stuffer, "36"}, {fmt.Sprintf("%032x", 1), "1"}, {"x' OR 1=1 --", "0"}} {
		d, err := e.Dashboard(ctx, DashboardRequest{Last: -1, Filter: DashboardFilter{Fingerprint: c.v}})
		if err != nil {
			t.Fatal(err)
		}
		if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != c.want {
			t.Errorf("fingerprint %s: %s requests, want %s", c.v, got, c.want)
		}
	}

	// The alert says who, and what the bot says only by the browsers' names.
	from := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	list, err := e.rotatingIn(ctx, e.tablesNow()[0], DashboardFilter{}, from, from.Add(time.Hour))
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	if want := "`" + reader + "` (24 addresses with 48 requests in all, says it is Chrome, Firefox and Safari, most for `/items/{n}`)"; list[0].text != want {
		t.Errorf("%s\nwant %s", list[0].text, want)
	}
	if want := "`" + stuffer + "` (turned away or probing at 6 of 6 addresses, 24 requests let through, most for `/login`)"; list[1].text != want {
		t.Errorf("%s\nwant %s", list[1].text, want)
	}
}

// What isn't a bot that changes address.
func TestFingerprintsNotABot(t *testing.T) {
	const fp, other = "t13d1713h1_cccccccccccc_000000000003", "t13d1516h2_aaaaaaaaaaaa_000000000001"
	ordinary := people(other, uaChrome, 2, 40, 12, 50)
	for _, c := range []struct {
		name string
		reqs []wafReq
		o    Options
		rest []wafReq // the others, if they aren't ordinary
		want string
	}{
		{name: "it is one", reqs: bots(fp, "/login", 100, 6, 6, 2, uaChrome), want: "changes address"},
		{name: "at a few addresses", reqs: bots(fp, "/login", 100, 4, 10, 3, uaChrome)},
		{name: "nothing let through", reqs: bots(fp, "/login", 100, 6, 6, 6, uaChrome)},
		{name: "blocked at two addresses", reqs: append(bots(fp, "/login", 100, 2, 9, 8, uaChrome), bots(fp, "/x", 101, 4, 9, 0, uaChrome)...)},
		// A library with many users, a few of them blocked over and over.
		{name: "ten of a hundred", reqs: append(bots(fp, "/login", 100, 10, 12, 10, uaChrome), bots(fp, "/x", 101, 100, 1, 0, uaChrome)...)},
		// A WAF that blocks a third of everybody, as one that blocks countries can.
		{name: "all are blocked as often", reqs: people(fp, uaSafari, 4, 12, 12, 3),
			rest: append(people(other, uaChrome, 2, 40, 12, 3), people("t13d1715h2_bbbbbbbbbbbb_000000000002", uaFirefox, 3, 12, 12, 4)...)},
		{name: "another bot beside it", reqs: bots(fp, "/login", 100, 6, 6, 2, uaChrome),
			rest: append(bots("t13d1311h1_dddddddddddd_000000000004", "/login", 101, 9, 9, 8, uaChrome), ordinary...), want: "changes address"},
		// A company that reads its own TLS traffic: many browsers, one
		// fingerprint, and people who open page after page.
		{name: "a company's proxy", reqs: append(append(people(fp, uaChrome, 4, 25, 9, 0), people(fp, uaFirefox, 4, 25, 9, 0)...), people(fp, uaSafari, 4, 25, 9, 0)...)},
		{name: "one maker's browsers", reqs: bots(fp, "/news", 100, 24, 2, 0, uaChrome, uaEdge)},
		{name: "an app", reqs: bots(fp, "/beat", 100, 24, 2, 0, "Shop/3.1 CFNetwork/1498 Darwin/23.5.0")},
		{name: "iPhones, whose browsers are all Safari", reqs: bots(fp, "/news", 100, 24, 2, 0, uaCriOS, uaSafari)},
		{name: "one in fifty makes its name up", reqs: append(bots(fp, "/news", 100, 50, 2, 0, uaChrome), wafReq{ip: "198.51.103.9", fp: fp, ua: uaFirefox, path: "/news"})},
		{name: "different pages", reqs: append(append(bots(fp, "/a", 100, 10, 2, 0, uaChrome, uaFirefox), bots(fp, "/b", 101, 10, 2, 0, uaChrome, uaFirefox)...), bots(fp, "/c", 102, 10, 2, 0, uaChrome, uaFirefox)...)},
		{name: "known-good addresses", reqs: bots(fp, "/login", 100, 6, 6, 2, uaChrome), o: Options{Allowlist: allowOpen(t, "198.51.100.0/24")}},
	} {
		if c.rest == nil {
			c.rest = ordinary
		}
		c.o.Source = wafLogsOf(t, append(c.reqs, c.rest...))
		e := load(t, c.o)
		if got := looks(t, e, DashboardFilter{})[fp]; got != c.want {
			t.Errorf("%s: looks like %q, want %q", c.name, got, c.want)
		}
	}
}

// Logs from before JA4 have only a JA3, and a WAF in front of something
// else than a load balancer or CloudFront neither.
func TestFingerprintsOlder(t *testing.T) {
	const fp = "773906b0efdefa24a7f2b8eb6985bf37"
	reqs := append(bots("ja3:"+fp, "/login", 100, 6, 6, 2, uaChrome), people("", uaChrome, 2, 5, 5, 0)...)
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	if got := looks(t, e, DashboardFilter{}); len(got) != 1 || got[fp] != "changes address" {
		t.Errorf("%v", got)
	}
	e = load(t, Options{Source: wafLogsOf(t, people("", uaChrome, 2, 5, 5, 0))})
	if got := looks(t, e, DashboardFilter{}); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestRotatingRule(t *testing.T) {
	for _, c := range []struct{ s, text, about string }{
		{"waf rotating", "waf rotating", ""},
		{"WAF Rotating/6h", "waf rotating/6h", ""},
		{"waf group=shop rotating", "waf group=shop rotating", "shop"},
	} {
		r, err := ParseAlertRule(c.s)
		if err != nil || r.Text != c.text || r.Metric != "rotating" || r.about().Group != c.about {
			t.Errorf("%s: %+v, %v", c.s, r, err)
		}
	}
	if _, err := ParseAlertRule("vpc rotating"); err == nil || !strings.Contains(err.Error(), "rotating is for waf") {
		t.Error(err)
	}
	r := mustRule(t, "waf fingerprint=t13d1713h1_cccccccccccc_000000000003 blocked>0")
	if r.about().Fingerprint != "t13d1713h1_cccccccccccc_000000000003" {
		t.Errorf("%+v", r.about())
	}
}
