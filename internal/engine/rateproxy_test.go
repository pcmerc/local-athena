package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// webLogs are an nginx's logs of 15 December 2026, from 10:00: 60 visitors
// who log in once or twice, and one who tries a password every second.
func webRates(t *testing.T, pages ...string) string {
	t.Helper()
	var lines []string
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	add := func(sec int, ip, verb, url string, status int) {
		lines = append(lines, fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %d 512 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"`,
			ip, at.Add(time.Duration(sec)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), verb, url, status))
	}
	for i := range 60 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i)
		add(i*40, ip, "GET", "/", 200)
		add(i*40+5, ip, "POST", "/login", 200)
		if i%6 == 0 {
			add(i*40+9, ip, "POST", "/login", 200)
		}
	}
	for i := range 300 {
		add(600+i, "203.0.113.9", "POST", "/login", 401)
	}
	for i, p := range pages {
		add(3000+i, "192.0.2.1", "GET", p, 200)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (r *RateLimit) told() string {
	var b strings.Builder
	for _, s := range r.Steps {
		b.WriteString(s.What + "\n" + strings.Join(s.Run, "\n") + "\n")
	}
	return b.String() + strings.Join(r.Notes, "\n")
}

// What wrote the logs gets the limit for itself; any of the others is made
// if it is asked for.
func TestRateLimitFor(t *testing.T) {
	e := load(t, Options{Source: webRates(t)})
	ask := func(req RateLimitRequest) (*RateLimit, error) {
		req.Last, req.Page = -1, "/login"
		return e.RateLimit(context.Background(), req)
	}
	for _, c := range []struct {
		to, counter, name string
		window            int
		counts            bool
		file, steps       []string
	}{
		{"", "nginx", "local-athena-rate-login-nginx.conf", 300, true,
			[]string{"# from one address, for this page:\n#   /login\n", "map $uri $local_athena_rate_login {\n    default \"\";\n    \"~^/login$\" $binary_remote_addr;\n}\n", "limit_req_zone $local_athena_rate_login zone=local-athena-rate-login:10m rate=2r/m;\n"},
			[]string{"limit_req zone=local-athena-rate-login burst=9 nodelay;\nlimit_req_status 429;\nlimit_req_dry_run on;\n", "sudo nginx -t && sudo nginx -s reload", "Behind a load balancer, nginx sees that one's address"}},
		{"haproxy", "HAProxy", "local-athena-rate-login-haproxy.cfg", 300, true,
			[]string{"backend local-athena-rate-login\n  stick-table type ipv6 size 100k expire 5m store http_req_rate(5m)\n", "  acl local-athena-rate-login path,url_dec,regsub(//+,/,g) -m reg '^/login$'\n", "{ sc_http_req_rate(2,local-athena-rate-login) gt 10 }\n", "\n  # http-request deny deny_status 429 if local-athena-rate-login {"},
			[]string{"FROM haproxy_logs WHERE contains(request_headers, 'local-athena-rate-login')", "These logs aren't HAProxy's own"}},
		{"envoy", "Envoy", "local-athena-rate-login-envoy.yaml", 300, true,
			[]string{"{exact: '/login'}", "{prefix: '/login?'}", "filter_enforced: {default_value: {numerator: 0,", "{max_tokens: 10, tokens_per_fill: 10, fill_interval: 300s}", "max_dynamic_descriptors: 100000\n"},
			[]string{"config_discovery:", "default_config: {", "version 1.34", "stats?filter=local_athena_rate_login'"}},
		{"traefik", "Traefik", "local-athena-rate-login-traefik.yml", 300, false,
			[]string{"    local-athena-rate-login:\n      rateLimit:\n        average: 10\n        period: 300s\n        burst: 10\n"},
			[]string{"&& Path(`/login`)'\nmiddlewares: [THE ONES IT HAS, local-athena-rate-login@file]", "with all its middlewares, such as the one that asks for a login"}},
		{"Cloudflare", "Cloudflare", "local-athena-rate-login-cloudflare.json", 60, false,
			[]string{`"expression": "(http.request.uri.path eq \"/login\")"`, `"action": "managed_challenge"`, `"cf.colo.id",`, `"period": 60,`, `"requests_per_period": 10,`, `"mitigation_timeout": 0`},
			[]string{"10 requests in 1 minute, the action Managed Challenge", "/rulesets/phases/http_ratelimit/entrypoint", "--data-binary @local-athena-rate-login-cloudflare.json", "These logs aren't Cloudflare's own"}},
	} {
		r, err := ask(RateLimitRequest{For: c.to})
		if err != nil {
			t.Fatal(err)
		}
		if r.Counter != c.counter || r.File == nil || r.File.Name != c.name || r.Window != c.window || r.Limit != 10 || r.Counts != c.counts || r.Terraform != nil || r.Name != "local-athena-rate-login" {
			t.Errorf("%s: %+v", c.to, r)
			continue
		}
		if r.Flagged.Over+r.Apart.Over != 1 || r.Normal.Over != 0 || r.Normal.Addresses != 60 {
			t.Errorf("%s: %+v, %+v, %+v", c.to, r.Flagged, r.Apart, r.Normal)
		}
		for _, s := range c.file {
			if !strings.Contains(r.File.Text, s) {
				t.Errorf("%s: no %q in\n%s", c.to, s, r.File.Text)
			}
		}
		for _, s := range c.steps {
			if !strings.Contains(r.told(), s) {
				t.Errorf("%s: no %q in\n%s", c.to, s, r.told())
			}
		}
	}
	// AWS's, for a web ACL in front of it.
	r, err := ask(RateLimitRequest{For: "aws"})
	if err != nil || r.File == nil || r.Terraform == nil || !strings.Contains(r.File.Text, "RateBasedStatement") || len(r.Steps) != 0 {
		t.Errorf("aws: %+v, %v", r, err)
	}
	// The shortest window is Cloudflare's Free plan's, which only blocks.
	if r, err = ask(RateLimitRequest{For: "cloudflare", Window: 10, Limit: 5}); err != nil || !json.Valid([]byte(r.File.Text)) || !strings.Contains(r.File.Text, `"action": "block"`) || !strings.Contains(r.File.Text, `"mitigation_timeout": 10`) {
		t.Errorf("10 seconds: %+v, %v", r, err)
	}
	// One request is a limit too: there is no burst then, as nginx takes no 0.
	if r, err = ask(RateLimitRequest{Limit: 1, Window: 120}); err != nil || !strings.Contains(r.File.Text, "rate=1r/m;") || !strings.Contains(r.told(), "\nlimit_req zone=local-athena-rate-login;\n") {
		t.Errorf("1 request: %+v, %v", r, err)
	}
	for _, c := range []struct {
		req  RateLimitRequest
		want string
	}{
		{RateLimitRequest{For: "apache"}, "the files are made for aws, nginx"},
		{RateLimitRequest{For: "aws", Window: 10}, "AWS WAF counts over 60, 120, 300 or 600 seconds"},
		{RateLimitRequest{For: "envoy", Window: 90}, "Envoy counts over 10, 60,"},
		{RateLimitRequest{For: "aws", Limit: 5}, "AWS WAF takes a limit of 10"},
		{RateLimitRequest{Limit: -1}, "nginx takes a limit of 1"},
		{RateLimitRequest{By: "fingerprint"}, "pick the WAF table"},
	} {
		if r, err := ask(c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %+v, %v; want %q", c.req, r, err, c.want)
		}
	}
}

// A page with all that means something to a program or a shell in its path
// can't end what it stands in, in any of their files; and the patterns still
// fit what they are for, and nothing else.
func TestRateLimitOddPages(t *testing.T) {
	const odd = `/a'b"c$d;e{f}#g(h)[i]|j\k*l+m?^.n` + "`o"
	path, _, _ := strings.Cut(odd, "?")
	for _, c := range []struct {
		page  string
		route bool
		fits  []string
		not   []string
	}{
		{path, false, []string{path}, []string{path + "x", strings.Replace(path, "*", "", 1)}},
		{"/items/{n}/it's", false, []string{"/items/7/it's", "/items/12/it's"}, []string{"/items/x/it's", "/items/7/its"}},
		{"/users/{id}", true, []string{"/users/ann", "/users/ann/"}, []string{"/users/", "/users/ann/x"}},
		{"/files/{hidden}", false, []string{"/files/a/b.pdf"}, []string{"/files/"}},
		{"/v1.2/list", false, []string{"/v1.2/list"}, []string{"/v1x2/list"}},
	} {
		m, why := rateMatch(c.page, c.route)
		if why != "" {
			t.Errorf("%s: %s", c.page, why)
			continue
		}
		pattern := m.pattern()
		if strings.ContainsAny(strings.ReplaceAll(pattern, "$", ""), "'\"`#; ") || strings.HasPrefix(c.page, "/a'") && strings.Count(pattern, "$") != 1 {
			t.Errorf("%s: %s", c.page, pattern)
		}
		re := regexp.MustCompile(pattern)
		for _, s := range c.fits {
			if !re.MatchString(s) {
				t.Errorf("%s: %s doesn't fit %s", c.page, pattern, s)
			}
		}
		for _, s := range c.not {
			if re.MatchString(s) {
				t.Errorf("%s: %s fits %s", c.page, pattern, s)
			}
		}
		for _, to := range BlockFors[1:] {
			r := &RateLimit{Page: c.page, Name: rateNames + rateSlug(c.page), Limit: 20, Window: 60, For: to, Where: []BotRuleACL{{Name: "a"}, {Name: "b"}}, WhereWhat: "host"}
			if err := proxyRate(r, m); err != nil || r.File == nil {
				t.Errorf("%s for %s: %v", c.page, to, err)
				continue
			}
			if to == blockCloudflare {
				var rule cloudflareRateRule
				if err := json.Unmarshal([]byte(r.File.Text), &rule); err != nil || m.exact != "" && !strings.Contains(rule.Expression, `eq "`) {
					t.Errorf("%s: %v\n%s", c.page, err, r.File.Text)
				}
				continue
			}
			// The path itself is in a comment, a line of its own, and nowhere else.
			var rest []string
			for _, l := range strings.Split(r.File.Text, "\n") {
				if !strings.HasPrefix(strings.TrimSpace(l), "#") || strings.Contains(l, "deny_status") {
					rest = append(rest, l)
				}
			}
			if s := strings.Join(rest, "\n"); strings.HasPrefix(c.page, "/a'") && strings.Contains(s+r.told(), "$d") {
				t.Errorf("%s:\n%s\n%s", to, s, r.told())
			}
		}
	}
	// A path that is written with codes looks different to what counts, and so
	// does one with characters that should have been.
	for _, page := range []string{"/a%20b", "/a|b"} {
		e := load(t, Options{Source: webRates(t, page)})
		for to, file := range map[string]bool{"nginx": false, "aws": true} {
			r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}, Page: page, For: to})
			if err != nil || (r.File != nil) != file || (r.NoFile == "") != file {
				t.Errorf("%s for %s: %+v, %v", page, to, r, err)
			}
		}
	}
}

// A page whose name is long doesn't make nginx ask for more room for its
// variables, and what is behind a load balancer hears of it.
func TestRateLimitBehind(t *testing.T) {
	long := "/" + strings.Repeat("a-long-name/", 8) + "end"
	m, _ := rateMatch(long, false)
	r := &RateLimit{Page: long, Name: rateNames + rateSlug(long), Limit: 20, Window: 60, For: blockNginx, Private: 97, own: true}
	if err := proxyRate(r, m); err != nil {
		t.Fatal(err)
	}
	if v := regexp.MustCompile(`(?m)^map \$uri \$(\w+) \{$`).FindStringSubmatch(r.File.Text); v == nil || len(v[1]) > rateVariable || strings.Count(r.File.Text, "$"+v[1]+" ") != 2 {
		t.Errorf("%v\n%s", v, r.File.Text)
	}
	if !strings.Contains(r.told(), "97% of the requests here came from private addresses") {
		t.Error(r.told())
	}
	// Nor does Envoy get a pattern that is too much for it, unless told to take it.
	for page, want := range map[string]bool{long: false, long + "/{n}": true, "/items/{n}": false} {
		m, _ := rateMatch(page, false)
		r := &RateLimit{Page: page, Name: rateNames + rateSlug(page), Limit: 20, Window: 60, For: blockEnvoy, own: true}
		if err := proxyRate(r, m); err != nil || strings.Contains(r.told(), "re2.max_program_size") != want {
			t.Errorf("%s: %v\n%s\n%s", page, err, r.File.Text, r.told())
		}
	}
	// From the logs: nine of ten requests from a load balancer's address.
	dir := t.TempDir()
	var lines []string
	for i := range 40 {
		ip := "10.0.3.7"
		if i%10 == 0 {
			ip = fmt.Sprintf("192.0.2.%d", i)
		}
		lines = append(lines, fmt.Sprintf(`%s - - [15/Dec/2026:10:%02d:00 +0000] "GET /news HTTP/1.1" 200 5 "-" "x"`, ip, i))
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir})
	if r, err := e.RateLimit(context.Background(), RateLimitRequest{DashboardRequest: DashboardRequest{Last: -1}}); err != nil || r.Private != 90 || !strings.Contains(r.told(), "90% of the requests here") {
		t.Errorf("%+v, %v", r, err)
	}
}
