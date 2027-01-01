package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// proxyLine is a request as each of these logs it. own says that it answered
// by itself, and didn't ask the server behind it.
var proxyLine = map[string]func(at time.Time, client, path string, status int, own bool) string{
	blockNginx: func(at time.Time, client, path string, status int, _ bool) string {
		return fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d 153 "-" "curl/8.4.0"`, client, at.Format("02/Jan/2006:15:04:05 -0700"), path, status)
	},
	blockHAProxy: func(at time.Time, client, path string, status int, own bool) string {
		to, ended := "app/web1 0/0/1/2/3", "----"
		if own {
			to, ended = "web/<NOSRV> 0/-1/-1/-1/0", "PR--"
		}
		return fmt.Sprintf(`%s:41000 [%s] web %s %d 190 - - %s 1/1/0/0/0 0/0 "GET %s HTTP/1.1"`, client, at.Format("02/Jan/2006:15:04:05.000"), to, status, ended, path)
	},
	blockEnvoy: func(at time.Time, client, path string, status int, own bool) string {
		details, host := "via_upstream", `"10.0.2.15:8080"`
		if own {
			details, host = "rbac_access_denied_matched_policy[local-athena-blocklist]", "null"
		}
		return fmt.Sprintf(`{"start_time":"%s","method":"GET","path":"%s","protocol":"HTTP/1.1","response_code":%d,"response_flags":"-","response_code_details":"%s","bytes_sent":19,"duration":1,"authority":"shop.example.com","upstream_host":%s,"upstream_cluster":"shop","downstream_remote_address":"%s"}`,
			at.Format(time.RFC3339), path, status, details, host, netip.AddrPortFrom(netip.MustParseAddr(client), 41000))
	},
	blockTraefik: func(at time.Time, client, path string, status int, own bool) string {
		from, router := status, "shop@file"
		if own {
			from, router = 0, "local-athena-blocklist@file"
		}
		return fmt.Sprintf(`{"ClientHost":"%s","DownstreamContentSize":9,"DownstreamStatus":%d,"Duration":50433,"OriginContentSize":0,"OriginDuration":0,"OriginStatus":%d,"RequestHost":"shop.example.com","RequestMethod":"GET","RequestPath":"%s","RequestProtocol":"HTTP/1.1","RequestScheme":"http","RouterName":"%s","StartUTC":"%s","entryPointName":"web","level":"info","msg":"","time":"%[6]s"}`,
			client, status, from, path, router, at.Format(time.RFC3339))
	},
	blockCloudflare: func(at time.Time, client, path string, status int, own bool) string {
		from, did := status, "unknown"
		if own {
			from, did = 0, "block"
		}
		return fmt.Sprintf(`{"CacheCacheStatus":"dynamic","ClientIP":"%s","ClientRequestHost":"www.example.com","ClientRequestMethod":"GET","ClientRequestURI":"%s","ClientRequestProtocol":"HTTP/2","EdgeColoCode":"FRA","EdgeEndTimestamp":"%s","EdgeResponseBytes":300,"EdgeResponseStatus":%d,"EdgeStartTimestamp":"%[3]s","OriginResponseStatus":%[5]d,"RayID":"8a1b2c3d4e5f%04x","SecurityAction":"%s"}`,
			client, path, at.Format(time.RFC3339), status, from, at.Unix()%0x10000, did)
	},
}

// writeProxyLog writes lines as what wrote them would name the file.
func writeProxyLog(t *testing.T, dir, by string, lines ...string) {
	t.Helper()
	writePlain(t, filepath.Join(dir, by, "access.log"), lines...)
}

// probes are requests no visitor makes.
func probes(by string, at time.Time, clients ...string) (lines []string) {
	for i, c := range clients {
		for j, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
			lines = append(lines, proxyLine[by](at.Add(time.Duration(i*10+j)*time.Second), c, p, 404, false))
		}
	}
	return lines
}

const headOf = `from NAME, 2026-12-10 10:00Z to 2026-12-10 10:00Z:
# suspicious clients' addresses.
#
# Look at the evidence (local-athena-suspects.csv) first: these clients are leads,
# not verdicts. Blocking a shared address (a corporate proxy, a NAT, a mobile
# carrier) blocks everyone behind it.
#
`

// What each list is, to the letter: a server reads these. They were tried
// with nginx 1.24, HAProxy 2.8, Envoy 1.40, and Traefik 2.11 and 3.8.
var proxyLists = map[string]string{
	blockNginx: "# Block list for nginx, made by local-athena " + headOf + `# nginx answers these with 403 where this file is included. To let one in
# again, take its line out and reload nginx.
deny 203.0.113.7;
deny 203.0.113.9;
deny 2001:db8::7;
`,
	blockHAProxy: "# Block list for HAProxy, made by local-athena " + headOf + `# HAProxy reads an address or a network from each line. To let one in again,
# take its line out and reload HAProxy.
203.0.113.7
203.0.113.9
2001:db8::7
`,
	blockEnvoy: "# Block list for Envoy, made by local-athena " + headOf + `# An HTTP filter that answers these with 403. To let one in again, take its
# line out of a copy, and move that here: Envoy takes in a file that is moved
# into its place, without a restart, and not one that is written over.
resources:
- "@type": type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig
  name: local-athena-blocklist
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
    rules:
      action: DENY
      policies:
        local-athena-blocklist:
          permissions:
          - any: true
          principals:
          # Nobody's, as Envoy takes no empty list.
          - remote_ip: {address_prefix: "255.255.255.255", prefix_len: 32}
          - remote_ip: {address_prefix: "203.0.113.7", prefix_len: 32}
          - remote_ip: {address_prefix: "203.0.113.9", prefix_len: 32}
          - remote_ip: {address_prefix: "2001:db8::7", prefix_len: 128}
`,
	blockTraefik: "# Block list for Traefik, made by local-athena " + headOf + "# Two routers that go before all others, for HTTP and for TLS, with a\n" +
		"# middleware that answers these with 403. To let one in again, take its line\n# out of both: Traefik takes that in by itself.\n" + `http:
  routers:
    local-athena-blocklist:
      rule: >-
        ClientIP('255.255.255.255')
        || ClientIP('203.0.113.7')
        || ClientIP('203.0.113.9')
        || ClientIP('2001:db8::7')
      priority: 1000000
      middlewares: [local-athena-blocklist]
      service: local-athena-blocklist
    local-athena-blocklist-tls:
      rule: >-
        ClientIP('255.255.255.255')
        || ClientIP('203.0.113.7')
        || ClientIP('203.0.113.9')
        || ClientIP('2001:db8::7')
      priority: 1000000
      middlewares: [local-athena-blocklist]
      service: local-athena-blocklist
      tls: {}
  middlewares:
    local-athena-blocklist:
      ipAllowList:
        sourceRange: ["255.255.255.255/32"]
  services:
    local-athena-blocklist:
      loadBalancer:
        servers: []
`,
	blockCloudflare: `203.0.113.7,"local-athena: suspicious clients' addresses, from NAME, 2026-12-10 10:00Z to 2026-12-10 10:00Z"
203.0.113.9,"local-athena: suspicious clients' addresses, from NAME, 2026-12-10 10:00Z to 2026-12-10 10:00Z"
2001:db8::7,"local-athena: suspicious clients' addresses, from NAME, 2026-12-10 10:00Z to 2026-12-10 10:00Z"
`,
}

var proxyTables = map[string]string{blockNginx: "web_logs", blockHAProxy: "haproxy_logs", blockEnvoy: "envoy_logs", blockTraefik: "traefik_logs", blockCloudflare: "cloudflare_logs"}

// The logs of a server that can block by itself get a list for that, which
// reads back as what was put in.
func TestProxyBlocklist(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	for by := range proxyLine {
		t.Run(by, func(t *testing.T) {
			dir := t.TempDir()
			writeProxyLog(t, dir, by, probes(by, at, "203.0.113.7", "203.0.113.9", "2001:db8::7", "10.9.9.9")...)
			e := load(t, Options{Source: dir})
			b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Last: -1}})
			if err != nil {
				t.Fatal(err)
			}
			if b.For != by || b.Scope != "" || b.Table != proxyTables[by] || len(b.Skipped) != 1 || !strings.Contains(b.Skipped[0].Why, "such as a load balancer's") {
				t.Errorf("for %q, scope %q, from %s, left out %v", b.For, b.Scope, b.Table, b.Skipped)
			}
			want := strings.ReplaceAll(strings.ReplaceAll(proxyLists[by], "NAME", b.Table), "'255", "`255")
			for _, s := range []string{"('203.0.113.7')", "('203.0.113.9')", "('2001:db8::7')", "`255.255.255.255')"} {
				want = strings.ReplaceAll(want, s, strings.ReplaceAll(s, "'", "`"))
			}
			name, n := proxyFiles[by], 2
			if by == blockCloudflare {
				name, n = cloudflareCSV, 3
			}
			files := blockFiles(b)
			if files[name] != want || len(files) != n || !slices.Contains(BlockFiles(), name) {
				t.Errorf("%d files; got\n%s\nwant\n%s", len(files), files[name], want)
			}
			if len(b.Steps) < 2 || len(b.Notes) < 2 || !strings.Contains(fmt.Sprint(b.Steps), name) {
				t.Errorf("steps %v, notes %q", b.Steps, b.Notes)
			}
			for name, text := range files {
				if name == "local-athena-suspects.csv" {
					continue
				}
				l, err := parseBlocked(text)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got := fmt.Sprint(l.addrs); got != "[203.0.113.7/32 203.0.113.9/32 2001:db8::7/128]" || l.kind != by || l.unread != 0 {
					t.Errorf("%s reads back as %s of %q, %d unread", name, got, l.kind, l.unread)
				}
			}

			// A network of theirs, and AWS's files for those who ask.
			yes := true
			b, err = e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Last: -1}, Network: "203.0.113.0/24", Whole: &yes})
			if err != nil {
				t.Fatal(err)
			}
			text := blockFiles(b)[name]
			if l, err := parseBlocked(text); err != nil || fmt.Sprint(l.addrs) != "[203.0.113.0/24]" || l.kind != by {
				t.Errorf("the network: %+v %v\n%s", l, err, text)
			}
			b, err = e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Last: -1}, For: "AWS"})
			if err != nil || b.For != blockAWS || b.Scope != wafRegional || blockFiles(b)["local-athena-blocklist-ipv4.json"] == "" || blockFiles(b)[name] != "" {
				t.Errorf("for AWS: %+v %v", b, err)
			}
		})
	}
}

// A load balancer's logs get AWS's files unless another is asked for, and who
// scans for open ports has no others.
func TestBlocklistFor(t *testing.T) {
	ctx := context.Background()
	e := suspectsFixture(t, true)
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	for _, to := range BlockFors {
		b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: hour, For: to})
		if err != nil || b.For != to || len(b.IPv4) != 6 || (b.Scope == "") != (to != blockAWS) {
			t.Errorf("%s: %+v %v", to, b, err)
		}
		if to != blockAWS && strings.Contains(fmt.Sprint(b.Steps), "aws ") {
			t.Errorf("%s: %v", to, b.Steps)
		}
	}
	if _, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: hour, For: "iptables"}); err == nil || !strings.Contains(err.Error(), "aws, nginx, haproxy, envoy, traefik or cloudflare") {
		t.Errorf("for what there is none of: %v", err)
	}
	// Nobody to block: nothing to put anywhere.
	hour.Filter.ClientIP = "198.51.100.1"
	if b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: hour, For: blockNginx}); err != nil || len(b.Files) != 1 || len(b.Steps) != 0 {
		t.Errorf("nobody: %+v %v", b, err)
	}
}

func TestParseProxy(t *testing.T) {
	for _, c := range []struct{ name, in, kind, want string }{
		{"nginx, by hand", "http {\n  # deny 192.0.2.1;\n  allow 198.51.100.0/24;\n  deny 203.0.113.7; deny 2001:db8::/32;\n  deny all;\n}", blockNginx, "203.0.113.7/32 2001:db8::/32"},
		{"Envoy, by hand", "rules:\n  action: DENY\n  policies:\n    bad:\n      principals:\n      - remote_ip:\n          address_prefix: 203.0.113.0\n          prefix_len: 24\n      - direct_remote_ip: {address_prefix: '198.51.100.7', prefix_len: 32}", blockEnvoy, "203.0.113.0/24 198.51.100.7/32"},
		{"Traefik, by hand", "rule: \"ClientIP(`203.0.113.7`, `198.51.100.0/24`) || ClientIP(`2001:db8::7`)\"\nipAllowList: {sourceRange: [\"127.0.0.1/32\"]}", blockTraefik, "203.0.113.7/32 198.51.100.0/24 2001:db8::7/128"},
		{"HAProxy, as made here", "# Block list for HAProxy, made by local-athena from x, 2026-12-10 10:00Z:\n#\n203.0.113.7\n\n198.51.100.0/24\n", blockHAProxy, "203.0.113.7/32 198.51.100.0/24"},
		{"HAProxy, by hand", "# bad ones\n203.0.113.7\n198.51.100.0/24\n", "", "203.0.113.7/32 198.51.100.0/24"},
		{"Cloudflare, as its API prints it", `{"result": [{"id": "34b12448945f11eaa1b71c4d701ab86e", "ip": "203.0.113.7", "comment": "198.51.100.7", "created_on": "2026-12-01T10:00:00Z"},
  {"id": "34b12448945f11eaa1b71c4d701ab86f", "ip": "2001:db8::/48"}, {"id": "x", "asn": 64500}], "success": true, "errors": [], "messages": [], "result_info": {"cursors": {}}}`, blockCloudflare, "203.0.113.7/32 2001:db8::/48"},
	} {
		l, err := parseBlocked(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := strings.Trim(fmt.Sprint(l.addrs), "[]"); l.kind != c.kind || got != c.want || l.unread != 0 || l.part {
			t.Errorf("%s: %q %s, %d unread", c.name, l.kind, got, l.unread)
		}
	}
	if l, err := parseBlocked(`{"result": [{"id": "a1", "ip": "203.0.113.7"}], "result_info": {"cursors": {"after": "yyy"}}}`); err != nil || !l.part || l.ids[netip.MustParsePrefix("203.0.113.7/32")] != "a1" {
		t.Errorf("a part: %+v %v", l, err)
	}
	for _, none := range []string{"http { allow 203.0.113.7; }\ndeny all;\n# Block list for nginx, made by local-athena", "# Block list for Traefik, made by local-athena\nrule: ClientIP(`255.255.255.255`)"} {
		if l, err := parseBlocked(none); err == nil {
			t.Errorf("nobody is on it: %+v", l)
		}
	}
}

// Those that went quiet come off as lines; one that shares its line, or is
// there twice, is left to whoever has the file.
func TestWithoutLines(t *testing.T) {
	off := map[netip.Prefix]bool{netip.MustParsePrefix("203.0.113.7/32"): true, netip.MustParsePrefix("2001:db8::7/128"): true}
	for by, text := range proxyLists {
		if by == blockCloudflare {
			continue
		}
		text = strings.ReplaceAll(text, "('", "(`")
		text = strings.ReplaceAll(text, "')", "`)")
		got, n := withoutLines(text, by, off)
		var want []string
		for _, line := range strings.SplitAfter(text, "\n") {
			if !strings.Contains(line, "203.0.113.7") && !strings.Contains(line, "2001:db8::7") {
				want = append(want, line)
			}
		}
		if n != 2 || got != strings.Join(want, "") || !strings.Contains(got, "203.0.113.9") {
			t.Errorf("%s: %d\n%s", by, n, got)
		}
		// All of them: what is left is a list of nobody.
		if got, n := withoutLines(got, by, map[netip.Prefix]bool{netip.MustParsePrefix("203.0.113.9/32"): true}); n != 1 || strings.Contains(got, "203.0") {
			t.Errorf("%s, the last: %d\n%s", by, n, got)
		}
	}
	in := "deny 203.0.113.7; # bot\r\ndeny 198.51.100.7; deny 2001:db8::7;\r\n"
	if got, n := withoutLines(in, blockNginx, off); n != 1 || got != "deny 198.51.100.7; deny 2001:db8::7;\r\n" {
		t.Errorf("sharing a line: %d %q", n, got)
	}
	in = "deny 203.0.113.7;\nlocation / { deny 203.0.113.7; }\n"
	if got, n := withoutLines(in, blockNginx, off); n != 0 || got != "location / { deny 203.0.113.7; }\n" {
		t.Errorf("there twice: %d %q", n, got)
	}
}

// Of each kind of list, a log that goes back far enough says who went quiet,
// and the file comes back without them.
func TestUnblockProxy(t *testing.T) {
	ctx := context.Background()
	end := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for by := range proxyLine {
		dir := t.TempDir()
		writeProxyLog(t, dir, by, proxyLine[by](end.AddDate(0, 0, -40), "203.0.113.7", "/", 200, false),
			proxyLine[by](end, "203.0.113.9", "/", 403, true))
		e := load(t, Options{Source: dir})
		list := strings.ReplaceAll(strings.ReplaceAll(proxyLists[by], "('", "(`"), "')", "`)")
		u, err := e.Unblock(ctx, UnblockRequest{List: list})
		if err != nil {
			t.Fatalf("%s: %v", by, err)
		}
		if u.Kind != by || u.Quiet != 2 {
			t.Errorf("%s: %+v", by, u)
		}
		if by == blockCloudflare { // whose own file has no IDs
			if len(u.Files) != 1 || !strings.Contains(strings.Join(u.Notes, " "), "asks for their IDs") || !strings.Contains(fmt.Sprint(u.Steps), "curl -sS -X GET") {
				t.Errorf("%s: %v %q %v", by, u.Files, u.Notes, u.Steps)
			}
			continue
		}
		name := unblockFiles[by]
		l, err := parseBlocked(blockFiles(&Blocklist{Files: u.Files})[name])
		if err != nil || fmt.Sprint(l.addrs) != "[203.0.113.9/32]" || l.kind != by || !slices.Contains(UnblockFiles(), name) || len(u.Steps) != 1 || !strings.Contains(u.Steps[0].Run[0], name) {
			t.Errorf("%s: %+v %v, %v", by, l, err, u.Steps)
		}
	}

	// Cloudflare deletes by ID.
	dir := t.TempDir()
	writeProxyLog(t, dir, blockCloudflare, proxyLine[blockCloudflare](end.AddDate(0, 0, -40), "203.0.113.7", "/", 200, false), proxyLine[blockCloudflare](end, "203.0.113.9", "/", 403, true))
	e := load(t, Options{Source: dir})
	u, err := e.Unblock(ctx, UnblockRequest{List: `{"result": [{"id": "a1", "ip": "203.0.113.7"}, {"id": "a2", "ip": "203.0.113.9"}, {"id": "a3'; rm", "ip": "203.0.113.11"}], "result_info": {"cursors": {"after": "x"}}}`})
	if err != nil {
		t.Fatal(err)
	}
	var body struct{ Items []map[string]string }
	if err := json.Unmarshal([]byte(blockFiles(&Blocklist{Files: u.Files})[unblockCloudflare]), &body); err != nil || fmt.Sprint(body.Items) != "[map[id:a1]]" {
		t.Errorf("%+v %v", body, err)
	}
	if notes := strings.Join(u.Notes, "\n"); u.Quiet != 2 || !strings.Contains(notes, "only a part of the list") || !strings.Contains(notes, "asks for their IDs") || !strings.Contains(u.Steps[0].Run[1], "-X DELETE") {
		t.Errorf("%+v", u)
	}
}

// Each of these says in its own logs who it turned away. What is in front of
// one says so by its answer, and what is behind Cloudflare is past it.
func TestBlockCheckProxies(t *testing.T) {
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for by := range proxyLine {
		list := strings.ReplaceAll(strings.ReplaceAll(proxyLists[by], "('", "(`"), "')", "`)")
		dir := t.TempDir()
		writeProxyLog(t, dir, by, proxyLine[by](at, "203.0.113.7", "/", 403, true), proxyLine[by](at.Add(time.Second), "203.0.113.9", "/", 200, false))
		b := checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: list})
		got := checked(b)
		if b.Kind != by || b.Through != 1 || b.Stopped != 1 || b.Unseen != 1 || !strings.HasPrefix(got, "203.0.113.9/32 through") || fmt.Sprint(b.Fixes) != "["+proxyFix[by]+"]" {
			t.Errorf("%s: %+v\n%s", by, b, got)
		}
		if strings.Contains(strings.Join(b.Notes, " "), "an answer of 403") != (by != blockCloudflare) {
			t.Errorf("%s: %q", by, b.Notes)
		}
		// A list that doesn't say what it is for goes by the log.
		if b := checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: "203.0.113.7 203.0.113.9"}); b.Through != 1 || b.Stopped != 1 {
			t.Errorf("%s, just addresses: %s", by, checked(b))
		}
		// AWS's WAF is in front of a server, so all of it got past that.
		if by != blockCloudflare {
			if b := checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: `{"IPSet": {"Addresses": ["203.0.113.7/32", "203.0.113.9/32"]}}`}); b.Through != 2 {
				t.Errorf("%s, an IP set: %s", by, checked(b))
			}
		}
	}

	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"),
		actionLine(at, "web", "203.0.113.7", "10.0.0.1:80", "403", "forward"),
		actionLine(at, "web", "203.0.113.9", "10.0.0.1:80", "200", "forward"),
		actionLine(at, "web", "2001:db8::7", "-", "301", "redirect"))
	e := load(t, Options{Source: dir})
	if got, want := checked(checkOf(t, e, BlockCheckRequest{List: proxyLists[blockNginx]})), `203.0.113.9/32 through
  alb_logs (app/web/1) through: 1 let in, 0 stopped, 1 of 1: a server behind this answered it, and not with 403
203.0.113.7/32 stopped
  alb_logs (app/web/1) stopped: 0 let in, 1 stopped, 0 of 1: `+`
2001:db8::7/128 unseen`; got != want {
		t.Errorf("nginx behind a load balancer: got\n%s\nwant\n%s", got, want)
	}
	b := checkOf(t, e, BlockCheckRequest{List: proxyLists[blockCloudflare]})
	if b.Through != 3 || !strings.Contains(checked(b), "its requests get here past Cloudflare") || b.Fixes[0] != fixPastCloudflare {
		t.Errorf("behind Cloudflare: %s %q", checked(b), b.Fixes)
	}
}
