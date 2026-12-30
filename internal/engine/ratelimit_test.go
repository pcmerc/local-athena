package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/ipranges"
	"github.com/pcmerc/local-athena/internal/routes"
)

type rateReq struct {
	sec    int // after 10:00
	ip     string
	method string
	url    string
	status int
	ua     string
}

func rateLogsOf(t *testing.T, reqs []rateReq) string {
	t.Helper()
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var b strings.Builder
	for _, q := range reqs {
		if q.method == "" {
			q.method = "GET"
		}
		if q.status == 0 {
			q.status = 200
		}
		if q.ua == "" {
			q.ua = uaChrome
		}
		fmt.Fprintf(&b, "https %s app/shop/1 %s:1000 10.0.0.1:80 0.001 0.020 0.000 %d %d 10 100 \"%s https://shop.example.com:443%s HTTP/1.1\" \"%s\" - - arn:tg\n",
			at.Add(time.Duration(q.sec)*time.Second).Format("2006-01-02T15:04:05.000000Z"), q.ip, q.status, q.status, q.method, q.url, q.ua)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

type rateRule struct {
	Name      string
	Action    map[string]map[string]any
	Statement struct {
		RateBasedStatement struct {
			Limit               int64
			EvaluationWindowSec int
			AggregateKeyType    string
			ScopeDownStatement  map[string]map[string]any
		}
	}
}

func ruleOf(t *testing.T, r *RateLimit) rateRule {
	t.Helper()
	if r.File == nil {
		t.Fatalf("no rule: %+v", r)
	}
	var out rateRule
	if err := json.Unmarshal([]byte(r.File.Text), &out); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(out.Action) != "map[Count:map[]]" || out.Name != r.Name || !regexp.MustCompile(`^[\w-]{1,128}$`).MatchString(out.Name) {
		t.Errorf("%s", r.File.Text)
	}
	return out
}

func TestRateLimit(t *testing.T) {
	var reqs []rateReq
	for i := range 200 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i)
		for k := range 1 + i%4 { // 4 searches in a few minutes at most...
			reqs = append(reqs, rateReq{sec: 10*i + 40*k, ip: ip, url: "/search?q=shoes"})
		}
		reqs = append(reqs, rateReq{sec: 10 * i, ip: ip, url: "/about"}, rateReq{sec: 10 * i, ip: ip, method: "POST", url: "/login"})
	}
	reqs = append(reqs, rateReq{sec: 45, ip: "192.0.2.4", url: "/search"}, rateReq{sec: 46, ip: "192.0.2.4", url: "/search"}) // ...but one, with 6
	for i := range 300 {                                                                                                      // a scanner's tool, and some with the path written another way
		u := "/search?q=1"
		if i%30 == 0 {
			u = "/%73earch?q=1"
		}
		reqs = append(reqs, rateReq{sec: i, ip: "198.51.100.7", url: u, ua: "sqlmap/1.7"})
	}
	for i := range 150 {
		reqs = append(reqs, rateReq{sec: i, ip: "198.51.100.8", url: "/search"}) // looks like a person, but for how many
		reqs = append(reqs, rateReq{sec: i, ip: "203.0.113.9", url: "/search"})  // the uptime monitor
	}
	for i := range 40 { // a slow guesser
		reqs = append(reqs, rateReq{sec: 180 * i, ip: "198.51.100.66", method: "POST", url: "/login", status: 401})
	}
	e := load(t, Options{Source: rateLogsOf(t, reqs), Allowlist: allowOpen(t, "203.0.113.9")})
	ctx := context.Background()
	ask := func(req RateLimitRequest) *RateLimit {
		t.Helper()
		req.Last = -1
		r, err := e.RateLimit(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// None picked: the page a limit does something for.
	r := ask(RateLimitRequest{})
	if r.Page != "/search" || r.Window != 300 || r.Suggested != 15 || r.Limit != 15 {
		t.Fatalf("%+v", r)
	}
	for _, c := range []struct {
		what      string
		got, want RateGroup
	}{
		{"flagged", r.Flagged, RateGroup{Addresses: 1, Requests: 300, Busiest: 300, Usual: 300, Over: 1, OverRequests: 285}},
		{"apart", r.Apart, RateGroup{Addresses: 1, Requests: 150, Busiest: 150, Usual: 150, Over: 1, OverRequests: 135}},
		{"known good", r.Known, RateGroup{Addresses: 1, Requests: 150, Busiest: 150, Usual: 150, Over: 1, OverRequests: 135}},
		{"normal", r.Normal, RateGroup{Addresses: 200, Requests: 502, Busiest: 6, Usual: 6}},
	} {
		if c.got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, c.got, c.want)
		}
	}
	if len(r.Top) != rateTop || r.Top[0].Client != "198.51.100.7" || r.Top[0].Kind != "flagged" || !strings.Contains(r.Top[0].Why, "sqlmap") || r.Top[1].Client != "198.51.100.8" || r.Top[1].Kind != "apart" ||
		r.Top[2].Kind != "known good" || r.Top[3] != (RateClient{Client: "192.0.2.4", Requests: 6, Busiest: 6}) {
		t.Errorf("top: %+v", r.Top)
	}
	if len(r.Where) != 1 || r.Where[0] != (BotRuleACL{"app/shop/1", "", 1102}) || r.WhereWhat != "load balancer" || r.Stopped || r.CDN != 0 {
		t.Errorf("%+v", r)
	}
	var pages []string
	for _, p := range r.Pages {
		pages = append(pages, fmt.Sprintf("%s %v %d %d %d %d", p.Page, p.Login, p.Requests, p.Addresses, p.FlaggedRequests, p.FlaggedAddresses))
	}
	if got, want := strings.Join(pages, "\n"), "/search false 1092 203 290 1\n/login true 240 201 40 1\n/%73earch false 10 1 10 1\n/about false 200 200 0 0"; got != want {
		t.Errorf("pages:\n%s\nwant\n%s", got, want)
	}
	rule := ruleOf(t, r)
	st := rule.Statement.RateBasedStatement
	if rule.Name != "local-athena-rate-search-2026-12-15" || st.Limit != 15 || st.EvaluationWindowSec != 300 || st.AggregateKeyType != "IP" ||
		fmt.Sprint(st.ScopeDownStatement) != "map[ByteMatchStatement:map[FieldToMatch:map[UriPath:map[]] PositionalConstraint:EXACTLY SearchString:/search TextTransformations:[map[Priority:0 Type:URL_DECODE] map[Priority:1 Type:NORMALIZE_PATH]]]]" {
		t.Errorf("%s", r.File.Text)
	}

	// Another page, window and limit.
	r = ask(RateLimitRequest{Page: "/login", Window: 60})
	if r.Page != "/login" || r.Window != 60 || r.Limit != 10 || r.Flagged.Busiest != 1 || r.Flagged.Over != 0 || r.Normal != (RateGroup{Addresses: 200, Requests: 200, Busiest: 1, Usual: 1}) {
		t.Errorf("login: %+v", r)
	}
	if r = ask(RateLimitRequest{Page: "/search", Limit: 200}); r.Limit != 200 || r.Suggested != 15 || r.Flagged.OverRequests != 100 || r.Apart.Over != 0 || ruleOf(t, r).Statement.RateBasedStatement.Limit != 200 {
		t.Errorf("limit: %+v", r)
	}
	// A page nobody asked for is not taken over from the request.
	if r = ask(RateLimitRequest{Page: `/x"}'; DROP`}); r.Page != "/search" || strings.Contains(r.File.Text, "DROP") {
		t.Errorf("made up: %+v", r)
	}
	// Written with a %, it's compared as it was sent.
	if r = ask(RateLimitRequest{Page: "/%73earch"}); r.Flagged.Requests != 10 || !strings.Contains(r.File.Text, `"NONE"`) || strings.Contains(r.File.Text, "URL_DECODE") {
		t.Errorf("as sent: %+v", r)
	}
	// Other filters don't count: a rule has none.
	if r = ask(RateLimitRequest{Page: "/search", DashboardRequest: DashboardRequest{Filter: DashboardFilter{ClientIP: "192.0.2.4"}}}); r.Normal.Addresses != 200 {
		t.Errorf("filtered: %+v", r)
	}
	if r = ask(RateLimitRequest{DashboardRequest: DashboardRequest{Filter: DashboardFilter{Group: "app/other/1"}}}); r.Page != "" || len(r.Pages) != 0 || r.File != nil {
		t.Errorf("no requests: %+v", r)
	}
	for _, req := range []RateLimitRequest{{Window: 90}, {Limit: 9}, {Limit: -1}, {Limit: 3e9}, {Page: strings.Repeat("x", 5000)}} {
		if r, err := e.RateLimit(ctx, req); err == nil {
			t.Errorf("%+v: %+v", req, r)
		}
	}
}

// TestRateLimitCounts holds the counting against the plain way to do it.
func TestRateLimitCounts(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	var reqs []rateReq
	at := map[string][]int{}
	for i := range 12 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i)
		for range 20 + rnd.Intn(150) {
			s := rnd.Intn(60 * (3 + 5*i))
			at[ip] = append(at[ip], s)
			reqs = append(reqs, rateReq{sec: s, ip: ip, url: fmt.Sprintf("/items/%d", rnd.Intn(50))})
		}
	}
	// The window is 60 seconds: the 61st is the next one's.
	for i, gap := range []int{59, 60} {
		ip := fmt.Sprintf("192.0.2.%d", 101+i)
		for range 4 {
			at[ip] = append(at[ip], 5, 5+gap)
			reqs = append(reqs, rateReq{sec: 5, ip: ip, url: "/items/1"}, rateReq{sec: 5 + gap, ip: ip, url: "/items/2"})
		}
	}
	e := load(t, Options{Source: rateLogsOf(t, reqs)})
	const limit = 11
	for _, w := range RateWindows {
		r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/items/{n}", Window: w, Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		most, over, overN := 0, 0, 0
		peaks := map[string]int{}
		for ip, secs := range at {
			n := map[int]int{}
			for _, s := range secs {
				n[s]++
			}
			went := 0
			for s := range n {
				c := 0
				for q, k := range n {
					if q <= s && q > s-w {
						c += k
					}
				}
				peaks[ip] = max(peaks[ip], c)
				went += max(0, min(n[s], c-limit))
			}
			most = max(most, peaks[ip])
			if went > 0 {
				over, overN = over+1, overN+went
			}
		}
		g := r.Normal
		g.Addresses += r.Flagged.Addresses
		g.Requests += r.Flagged.Requests
		g.Busiest, g.Over, g.OverRequests = max(g.Busiest, r.Flagged.Busiest), g.Over+r.Flagged.Over, g.OverRequests+r.Flagged.OverRequests
		if g.Addresses != 14 || g.Requests != int64(len(reqs)) || g.Busiest != int64(most) || g.Over != int64(over) || g.OverRequests != int64(overN) {
			t.Errorf("%d s: %+v, want busiest %d, over %d (%d)", w, g, most, over, overN)
		}
		for _, c := range r.Top {
			if c.Busiest != int64(peaks[c.Client]) {
				t.Errorf("%d s: %s %d, want %d", w, c.Client, c.Busiest, peaks[c.Client])
			}
		}
		if w == 60 && (peaks["192.0.2.101"] != 8 || peaks["192.0.2.102"] != 4) {
			t.Errorf("the edge of the window: %v", peaks)
		}
		if got := fmt.Sprint(ruleOf(t, r).Statement.RateBasedStatement.ScopeDownStatement["RegexMatchStatement"]["RegexString"]); got != "^/items/[0-9]+$" {
			t.Errorf("%s", got)
		}
	}
}

func TestRateLimitWAF(t *testing.T) {
	const chrome, stuffer = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1713h1_cccccccccccc_000000000003"
	reqs := people(chrome, uaChrome, 2, 60, 12, 0)
	reqs = append(reqs, bots(stuffer, "/p1", 100, 6, 6, 2, uaChrome)...)
	reqs = append(reqs, bots(stuffer, "/p1", 102, 1, 5, 0, uaChrome)...)
	for i := range 60 { // turned away, with a browser's own fingerprint
		reqs = append(reqs, wafReq{min: 1, ip: "203.0.113.5", fp: chrome, ua: uaChrome, path: "/login", do: "BLOCK"}, wafReq{min: i % 3, ip: "203.0.113.5", fp: chrome, ua: uaChrome, path: "/p1"})
	}
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/p1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.WhereWhat != "web ACL" || len(r.Where) != 1 || r.Where[0].Name != "shop" || r.Where[0].Region != "us-east-1" || r.Stopped || r.Flagged.Addresses != 8 || r.Normal.Addresses == 0 || r.Top[0].Client != "203.0.113.5" ||
		r.Top[0].Why != "60 of 120 requests turned away by the WAF" || r.Top[1].Why != "a bot's TLS fingerprint (changes address)" || r.Flagged.Over == 0 {
		t.Errorf("%+v", r)
	}
	ruleOf(t, r)
	if r, err = e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: "/login"}); err != nil || !r.Stopped || r.Suggested != 0 || r.Limit != 100 {
		t.Errorf("only turned away: %v %+v", err, r)
	}
}

func TestRateMatch(t *testing.T) {
	db := open(t, Options{Source: rateLogsOf(t, []rateReq{{ip: "192.0.2.1", url: "/"}})})
	long := "/" + strings.Repeat("a", 210)
	for _, c := range []struct {
		page  string
		route bool
		exact string
		regex string
		none  string // part of why there is no rule
		in    []string
		out   []string
	}{
		{page: "/login", exact: "/login", in: []string{"/login", "/%6Cogin", "/login?next=/x"}, out: []string{"/login/", "/Login", "/x/login"}},
		{page: "/", exact: "/", in: []string{"/", "/?a=b"}, out: []string{"/x"}},
		{page: "/items/{n}/pay", regex: "^/items/[0-9]+/pay$", in: []string{"/items/12/pay"}, out: []string{"/items/ab/pay", "/items/1/2/pay", "/items/12/payx"}},
		{page: "/u/{uuid}", regex: "^/u/[0-9a-fA-F-]+$", in: []string{"/u/0b9c2f4e-1111-4222-8333-444455556666"}, out: []string{"/u/x"}},
		{page: "/{n}", regex: "^/[0-9]+$", in: []string{"/12"}, out: []string{"/", "/a"}},
		{page: "/files/{hidden}.pdf", regex: `^/files/.+\.pdf$`, in: []string{"/files/{hidden}.pdf", "/files/a/b.pdf"}, out: []string{"/files/aXpdf"}},
		{page: "/shop/{sku}/a+b", route: true, regex: `^/shop/[^/]+/a\+b/?$`, in: []string{"/shop/x-1/a+b", "/shop/x-1/a+b/"}, out: []string{"/shop/x/y/a+b", "/shop/x/aab"}},
		{page: "/shop/{n}", route: true, regex: "^/shop/[^/]+/?$", in: []string{"/shop/abc"}, out: []string{"/shop/"}},
		{page: "/login", route: true, regex: "^/login/?$", in: []string{"/login", "/login/"}, out: []string{"/login/x"}},
		{page: "/", route: true, exact: "/", in: []string{"/"}, out: []string{"/x"}},
		{page: "/static/*", route: true, regex: "^/static/.+/?$", in: []string{"/static/a/b.js"}, out: []string{"/static", "/static/"}},
		{page: "/a/*/b", route: true, regex: "^/a/[^/]+/b/?$", in: []string{"/a/x/b"}, out: []string{"/a/x/y/b"}},
		{page: "/a/*", exact: "/a/*", in: []string{"/a/*"}, out: []string{"/a/b"}}, // no routes: a star someone sent
		{page: "/50%25", exact: "/50%25", in: []string{"/50%25"}, out: []string{"/50%"}},
		{page: "/it's\"$", exact: "/it's\"$", in: []string{"/it's\"$"}},
		{page: "/search?{hidden}", exact: "/search", in: []string{"/search?{hidden}", "/search"}, out: []string{"/searches"}}, // its query is hidden
		{page: "/u/{n}?{hidden}", regex: "^/u/[0-9]+$", in: []string{"/u/1?{hidden}"}},
		{page: "/{t}/{where}", none: "always the same"},
		{page: "/{hidden}", none: "always the same"},
		{page: "/a b", none: "characters"},
		{page: "/ü", none: "characters"},
		{page: "/a\nb", none: "characters"},
		{page: long, none: "200"},
		{page: "/" + strings.Repeat("a", 520) + "/{n}", none: "512"},
	} {
		m, why := rateMatch(c.page, c.route)
		if m.exact != c.exact || m.regex != c.regex || (why == "") != (c.none == "") || !strings.Contains(why, c.none) {
			t.Errorf("%.40s: %+v %q", c.page, m, why)
			continue
		}
		if why != "" {
			continue
		}
		for i, raw := range append(c.in, c.out...) {
			var got bool
			args := make([]any, strings.Count(m.sql, "{raw_path}"))
			for k := range args {
				args[k] = raw
			}
			if err := db.db.QueryRow("SELECT "+strings.ReplaceAll(m.sql, "{raw_path}", "?::VARCHAR"), args...).Scan(&got); err != nil {
				t.Fatalf("%s: %v", c.page, err)
			}
			if got != (i < len(c.in)) {
				t.Errorf("%s: %q is %v", c.page, raw, got)
			}
		}
	}
	for n, want := range map[int64]int64{0: 10, 10: 10, 11: 15, 21: 25, 41: 50, 81: 100, 101: 150, 350: 400, 3_000_000_000: rateMost} {
		if got := niceLimit(n); got != want {
			t.Errorf("niceLimit(%d) = %d, want %d", n, got, want)
		}
	}
	for page, want := range map[string]string{"/": "home", "/API/Items/{n}": "api-items-n", "/ü": "home", "/" + strings.Repeat("ab-", 40): strings.Trim(strings.Repeat("ab-", 20), "-")} {
		if got := rateSlug(page); got != want {
			t.Errorf("rateSlug(%s) = %s, want %s", page, got, want)
		}
	}
}

// TestRateLimitRefused: logs without every request or an address, and an
// allowlist that can't be read.
func TestRateLimitRefused(t *testing.T) {
	dir := rateLogsOf(t, []rateReq{{ip: "192.0.2.1", url: "/"}})
	p := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(p, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := allowlist.Open(p, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, Allowlist: f})
	ask := func() error {
		_, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}})
		return err
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("192.0.2.1\nnot an address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Reload() // now, rather than in a while
	if err := ask(); err == nil || !strings.Contains(err.Error(), "allowlist has a problem") {
		t.Errorf("a broken allowlist: %v", err)
	}
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "access.log"), []byte(`192.0.2.1 - - [15/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e = load(t, Options{Source: web})
	if r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}}); err == nil || !strings.Contains(err.Error(), "ALB") {
		t.Errorf("%+v %v", r, err)
	}
}

// TestRateLimitCDN: a load balancer behind CloudFront has CloudFront's
// addresses in its logs, not people's.
func TestRateLimitCDN(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aws.json"), []byte(`{"createDate":"2026-12-01-00-00-00","prefixes":[{"ip_prefix":"198.51.100.0/24","region":"GLOBAL","service":"AMAZON"},
	  {"ip_prefix":"198.51.100.0/24","region":"GLOBAL","service":"CLOUDFRONT"}],"ipv6_prefixes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := ipranges.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var reqs []rateReq
	for i := range 40 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i)
		if i%4 == 0 {
			ip = fmt.Sprintf("198.51.100.%d", 1+i)
		}
		reqs = append(reqs, rateReq{sec: i, ip: ip, url: "/search"})
	}
	e := load(t, Options{Source: rateLogsOf(t, reqs), IPRanges: set})
	r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}})
	if err != nil || r.CDN != 25 {
		t.Errorf("%v %+v", err, r)
	}
}

// TestRateLimitRoutes: a page that is one of the routes takes what they do.
func TestRateLimitRoutes(t *testing.T) {
	rs, err := routes.Parse([]byte("/users/{id}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var reqs []rateReq
	for i := range 30 {
		reqs = append(reqs, rateReq{sec: i, ip: "192.0.2.1", url: fmt.Sprintf("/users/u-%d", i) + strings.Repeat("/", i%2)}, rateReq{sec: i, ip: "192.0.2.2", url: fmt.Sprintf("/orders/%d", i)})
	}
	e := load(t, Options{Source: rateLogsOf(t, reqs), Routes: rs})
	for page, want := range map[string]string{"/users/{id}": "^/users/[^/]+/?$", "/orders/{n}": "^/orders/[0-9]+$"} {
		r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: page})
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(ruleOf(t, r).Statement.RateBasedStatement.ScopeDownStatement["RegexMatchStatement"]["RegexString"]); got != want || r.Page != page || r.Flagged.Requests+r.Normal.Requests != 30 {
			t.Errorf("%s: %s %+v", page, got, r)
		}
	}
}

const rateChrome, rateFirefox, rateStuffer = "t13d1516h2_aaaaaaaaaaaa_000000000001", "t13d1715h2_bbbbbbbbbbbb_000000000002", "t13d1713h1_cccccccccccc_000000000003"

// A bot that drives a real browser from an address a request: none of them
// asks for much, and its fingerprint does.
func TestRateLimitPrints(t *testing.T) {
	var reqs []wafReq
	for m := range 180 { // people sign in at any time
		reqs = append(reqs, wafReq{min: m, ip: fmt.Sprintf("192.0.2.%d", 1+m%60), fp: rateChrome, ua: uaChrome, path: "/login"},
			wafReq{min: m, ip: fmt.Sprintf("192.0.2.%d", 1+m%60), fp: rateChrome, ua: uaChrome, path: "/home"})
		if m%3 == 0 {
			reqs = append(reqs, wafReq{min: m, ip: fmt.Sprintf("192.0.3.%d", 1+m%20), fp: rateFirefox, ua: uaFirefox, path: "/login"})
		}
	}
	for i := range 600 { // 60 a minute from 100 to 109
		reqs = append(reqs, wafReq{min: 100 + i/60, ip: fmt.Sprintf("198.51.%d.%d", 100+i/250, 1+i%250), fp: rateChrome, ua: uaChrome, path: "/login"})
	}
	reqs = append(reqs, wafReq{min: 5, ip: "192.0.2.250", ua: "curl/8", path: "/login"}) // over plain HTTP
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	ctx := context.Background()
	ask := func(req RateLimitRequest) *RateLimit {
		t.Helper()
		req.Last = -1
		r, err := e.RateLimit(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := ask(RateLimitRequest{Page: "/login"}); r.By != "address" || fmt.Sprint(r.Bys) != "[address fingerprint]" || r.Flagged.Over+r.Apart.Over != 0 || r.Prints != nil {
		t.Errorf("by address it finds something: %+v", r)
	}
	r := ask(RateLimitRequest{By: "fingerprint"})
	// Five a stretch of 5 minutes is what people make with one browser, so
	// the limit is twice that, the lowest AWS takes.
	if r.Page != "/login" || r.Print != "JA4" || r.Suggested != 10 || r.Limit != 10 || r.Normal.Busiest != 5 || r.NormalPrints != 2 || r.NoPrint != 1 || len(r.Prints) != 2 {
		t.Fatalf("%+v", r)
	}
	p := r.Prints[0]
	if p.Fingerprint != rateChrome || p.Requests != 780 || p.Usual != 5 || p.Normal != 5 || p.Bursts != 2 || p.Busiest < 300 || p.OverRequests < 590 || p.OverOthers != p.OverRequests || p.Says != "Chrome" ||
		p.Minutes < 10 || p.Minutes > 15 || !strings.HasPrefix(p.OverFrom, "2026-12-15T11:40:") || p.OverTo < p.OverFrom {
		t.Errorf("%+v", p)
	}
	if q := r.Prints[1]; q.Fingerprint != rateFirefox || q.OverRequests != 0 || q.OverFrom != "" || q.Bursts != 0 || q.Normal != 2 {
		t.Errorf("%+v", q)
	}
	// Those of the burst are the bot's and people's, and about how many of
	// people's is known.
	if r.Apart.OverRequests != p.OverRequests || r.Normal.Over != 0 || r.Minutes != p.Minutes || r.People < 10 || r.People > 15 {
		t.Errorf("%+v", r)
	}
	st := ruleOf(t, r).Statement.RateBasedStatement
	if !strings.Contains(r.File.Text, `"AggregateKeyType": "CUSTOM_KEYS",
      "CustomKeys": [
        {
          "JA4Fingerprint": {
            "FallbackBehavior": "NO_MATCH"
          }
        }
      ],`) || st.Limit != 10 || st.ScopeDownStatement["ByteMatchStatement"]["SearchString"] != "/login" || r.Name != "local-athena-rate-login-tls-2026-12-15" {
		t.Errorf("%s %s", r.Name, r.File.Text)
	}
	if r = ask(RateLimitRequest{By: "fingerprint", Page: "/login", Limit: 5000}); r.Prints[0].OverRequests != 0 || r.Minutes != 0 || r.People != 0 || r.Apart.Over != 0 || ruleOf(t, r).Statement.RateBasedStatement.Limit != 5000 {
		t.Errorf("nothing goes over 5000: %+v", r)
	}
	if r = ask(RateLimitRequest{By: "fingerprint", Page: "/home"}); r.Page != "/home" || r.Prints[0].Bursts != 0 || r.Apart.Addresses != 0 {
		t.Errorf("another page: %+v", r)
	}
}

// A bot that has its own fingerprint, whose addresses are flagged, says
// nothing of what is normal, and neither does the allowlist's.
func TestRateLimitPrintsFlagged(t *testing.T) {
	reqs := people(rateChrome, uaChrome, 2, 60, 12, 0)
	for i := range 900 {
		do := ""
		if i%4 == 0 {
			do = "BLOCK"
		}
		reqs = append(reqs, wafReq{min: i % 50, ip: fmt.Sprintf("198.51.100.%d", 1+i%90), fp: rateStuffer, ua: uaChrome, path: "/p1", do: do})
	}
	for i := range 700 {
		reqs = append(reqs, wafReq{min: i % 50, ip: "203.0.113.9", fp: rateFirefox, ua: "monitor/1", path: "/p1"})
	}
	allow := filepath.Join(t.TempDir(), "allow.txt")
	if err := os.WriteFile(allow, []byte("203.0.113.9 # ours\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := allowlist.Open(allow, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: wafLogsOf(t, reqs), Allowlist: f})
	r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "fingerprint"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Page != "/p1" || r.Flagged.Addresses != 90 || r.Flagged.Requests != 900 || r.Known.Addresses != 1 || r.Known.OverRequests == 0 || r.Normal.Over != 0 || r.NormalPrints != 1 || r.People != 0 {
		t.Errorf("%+v", r)
	}
	byPrint := map[string]RatePrint{}
	for _, p := range r.Prints {
		byPrint[p.Fingerprint] = p
	}
	if p := byPrint[rateStuffer]; p.LooksLike != "changes address" || p.Flagged != 90 || p.Normal != 0 || p.OverOthers != 0 || p.OverRequests == 0 {
		t.Errorf("%+v", p)
	}
	if p := byPrint[rateChrome]; p.OverRequests != 0 || p.Normal == 0 || p.Normal*2 > r.Limit {
		t.Errorf("%+v", p)
	}
	if ruleOf(t, r).Statement.RateBasedStatement.Limit != r.Suggested {
		t.Errorf("%s", r.File.Text)
	}
}

// TestRateLimitPrintsCounts holds that counting against the plain way.
func TestRateLimitPrintsCounts(t *testing.T) {
	rnd := rand.New(rand.NewSource(11))
	var reqs []wafReq
	at := map[string]map[int]int{}
	for i := range 6 {
		fp := fmt.Sprintf("t13d1516h2_aaaaaaaaaaaa_%012x", i)
		at[fp] = map[int]int{}
		for range 40 + rnd.Intn(200) {
			m := rnd.Intn(20 + 30*i)
			at[fp][m*60+len(reqs)/1000]++ // a millisecond each
			reqs = append(reqs, wafReq{min: m, ip: fmt.Sprintf("192.0.%d.%d", i, 1+rnd.Intn(30)), fp: fp, ua: uaChrome, path: "/items/1"})
		}
	}
	e := load(t, Options{Source: wafLogsOf(t, reqs)})
	const limit = 14
	for _, w := range RateWindows {
		r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "fingerprint", Page: "/items/{n}", Window: w, Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Prints) != len(at) {
			t.Fatalf("%d s: %d fingerprints", w, len(r.Prints))
		}
		all := map[int]bool{}
		for _, p := range r.Prints {
			most, over, minutes := 0, 0, map[int]bool{}
			for s, n := range at[p.Fingerprint] {
				c := 0
				for q, k := range at[p.Fingerprint] {
					if q <= s && q > s-w {
						c += k
					}
				}
				if most = max(most, c); c > limit {
					over += n
					minutes[s/60], all[s/60] = true, true
				}
			}
			if p.Busiest != int64(most) || p.OverRequests != int64(over) || p.Minutes != int64(len(minutes)) {
				t.Errorf("%d s: %+v, want busiest %d, over %d in %d minutes", w, p, most, over, len(minutes))
			}
		}
		if r.Minutes != int64(len(all)) {
			t.Errorf("%d s: %d minutes, want %d", w, r.Minutes, len(all))
		}
	}
}

func TestRateLimitPrintsNone(t *testing.T) {
	ctx := context.Background()
	// Older logs have a JA3 alone, and some have neither.
	e := load(t, Options{Source: wafLogsOf(t, people("ja3:0149f47eabf9a20d0893e2a44e5a6323", uaFirefox, 2, 20, 12, 0))})
	r, err := e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "fingerprint"})
	if err != nil || r.Print != "JA3" || !strings.Contains(r.File.Text, `"JA3Fingerprint"`) {
		t.Errorf("%v %+v", err, r)
	}
	e = load(t, Options{Source: wafLogsOf(t, people("", uaFirefox, 2, 20, 12, 0))})
	if r, err = e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "fingerprint", Page: "/p1"}); err != nil || r.File != nil || r.Page != "/p1" || !strings.Contains(r.NoFile, "TLS fingerprint") {
		t.Errorf("%v %+v", err, r)
	}
	if _, err = e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "cookie"}); err == nil {
		t.Error("by cookie was taken")
	}
	e = load(t, Options{Source: rateLogsOf(t, []rateReq{{ip: "192.0.2.1", url: "/login"}})})
	if _, err = e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, By: "fingerprint"}); err == nil || !strings.Contains(err.Error(), "AWS WAF") {
		t.Errorf("ALB logs have no fingerprints: %v", err)
	}
	if r, err := e.RateLimit(ctx, RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}}); err != nil || fmt.Sprint(r.Bys) != "[address]" {
		t.Errorf("%v %+v", err, r)
	}
}
