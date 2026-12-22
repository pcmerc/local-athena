package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// Proxy and CDN logs: lines as each writes them, as a container runtime
// keeps them, and ones that are something else.
var (
	haproxyLines = []string{
		// option httplog, from syslog, as HAProxy's manual shows it.
		`Feb  6 12:14:14 localhost haproxy[14389]: 10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {1wt.eu|Mozilla/5.0 (X11; Linux x86_64)|https://1wt.eu/} {} "GET /index.html?a=1 HTTP/1.1"`,
		// No server: HAProxy answered itself, over TLS.
		`Feb  6 12:14:15 localhost haproxy[14389]: 10.0.1.3:33318 [06/Feb/2009:12:14:15.001] http-in~ static/<NOSRV> -1/-1/-1/-1/+50001 408 +212 - - cR-- 2/2/2/0/+2 0/0 "<BADREQ>"`,
		// httpslog to stdout, in Kubernetes: SNI, version and cipher after the request.
		`2009-02-06T12:14:16.123456789Z stdout F 192.0.2.9:51000 [06/Feb/2009:12:14:16.200] https-in~ app/web2 0/0/1/2000/2001 503 120 - - sH-- 3/3/1/1/0 0/0 "POST /api/orders HTTP/2.0" 0/0/0/0/0 shop.example.com/TLSv1.3/TLS_AES_256_GCM_SHA384`,
		// The server's own 504.
		`2001:db8::7:51001 [06/Feb/2009:12:14:17.000] http-in app/web1 0/0/0/12/13 504 90 - - ---- 1/1/0/0/0 0/0 "GET /slow HTTP/1.1"`,
		// A TCP log line: not an HTTP request.
		`Feb  6 12:12:56 localhost haproxy[14387]: 10.0.1.2:33313 [06/Feb/2009:12:12:51.443] fnt bck/srv1 0/0/5007 212 -- 0/0/0/0/3 0/0`,
	}
	envoyLines = []string{
		// Envoy's default format.
		`[2026-12-01T10:00:00.123Z] "GET /api/items?page=2 HTTP/1.1" 200 - 0 512 25 20 "203.0.113.5,10.0.0.9" "curl/8.4.0" "4d1e2f3a-0000-4000-8000-000000000001" "shop.example.com" "10.0.2.15:8080"`,
		// Istio's: details, termination and failure, then cluster, addresses, SNI and route.
		`[2026-12-01T10:00:01.000Z] "POST /checkout HTTP/2" 503 UH no_healthy_upstream - "-" 120 91 2 - "-" "Mozilla/5.0" "4d1e2f3a-0000-4000-8000-000000000002" "shop.example.com" "-" outbound|8080||checkout.shop.svc.cluster.local - 10.0.0.9:8080 198.51.100.20:40000 shop.example.com default`,
		// JSON, from Docker's json-file.
		`{"log":"{\"start_time\":\"2026-12-01T10:00:02.500Z\",\"method\":\"GET\",\"path\":\"/health\",\"protocol\":\"HTTP/1.1\",\"response_code\":200,\"response_flags\":\"-\",\"response_code_details\":\"via_upstream\",\"bytes_received\":0,\"bytes_sent\":2,\"duration\":3,\"upstream_service_time\":\"2\",\"x_forwarded_for\":null,\"user_agent\":\"kube-probe/1.31\",\"request_id\":\"rid-3\",\"authority\":\"10.0.0.9:8080\",\"upstream_host\":\"127.0.0.1:8080\",\"upstream_cluster\":\"inbound|8080||\",\"downstream_remote_address\":\"10.0.0.1:52000\",\"downstream_tls_version\":\"TLSv1.3\",\"downstream_tls_cipher\":\"TLS_AES_128_GCM_SHA256\"}\n","stream":"stdout","time":"2026-12-01T10:00:02.501Z"}`,
		`{"start_time":"2026-12-01T10:00:03Z","method":"GET","path":"/x","response_code":0,"response_flags":"DC","bytes_sent":0,"duration":7,"upstream_host":null,"downstream_remote_address":"[2001:db8::5]:443"}`,
		// Behind an Istio ingress gateway: the connection is the gateway's, the client is what it added to X-Forwarded-For.
		`[2026-12-01T10:00:05.000Z] "GET /gw HTTP/1.1" 200 - via_upstream - "-" 0 10 4 3 "1.2.3.4, 198.51.100.77" "Mozilla/5.0" "rid-5" "shop.example.com" "10.0.2.15:8080" inbound|8080|| 127.0.0.6:40000 10.0.2.15:8080 10.0.8.2:41000 - default`,
		`[2026-12-01T10:00:04.000Z] something else entirely`,
	}
	traefikLines = []string{
		// The common format: Traefik's own example.
		`192.168.1.10 - - [01/Dec/2026:10:00:00 +0000] "GET /whoami?x=1 HTTP/1.1" 200 412 "-" "curl/8.4.0" 1 "whoami@docker" "http://172.18.0.3:80" 3ms`,
		`203.0.113.9 - alice [01/Dec/2026:11:00:01 +0100] "POST /api HTTP/2.0" 502 11 "https://ex.com/" "Mozilla/5.0 \"x\"" 2 "api@file" "http://10.0.0.5:8080" 30012ms`,
		// JSON, with headers kept.
		`{"ClientAddr":"198.51.100.4:41000","ClientHost":"198.51.100.4","ClientPort":"41000","ClientUsername":"-","DownstreamContentSize":21,"DownstreamStatus":404,"Duration":1500000,"OriginContentSize":21,"OriginDuration":1000000,"OriginStatus":404,"Overhead":500000,"RequestAddr":"shop.example.com","RequestContentSize":0,"RequestCount":3,"RequestHost":"shop.example.com","RequestMethod":"GET","RequestPath":"/nope","RequestPort":"-","RequestProtocol":"HTTP/2.0","RequestScheme":"https","RetryAttempts":0,"RouterName":"shop@docker","ServiceAddr":"172.18.0.4:80","ServiceName":"shop@docker","ServiceURL":"http://172.18.0.4:80","StartLocal":"2026-12-01T10:00:02.000000001Z","StartUTC":"2026-12-01T10:00:02.000000001Z","TLSCipher":"TLS_AES_128_GCM_SHA256","TLSVersion":"1.3","entryPointName":"websecure","level":"info","msg":"","request_User-Agent":"Mozilla/5.0","request_X-Request-Id":"rq-9","time":"2026-12-01T10:00:02Z"}`,
		// JSON: Traefik answered itself, over plain HTTP.
		`{"ClientHost":"198.51.100.5","DownstreamContentSize":19,"DownstreamStatus":404,"Duration":100000,"RequestHost":"nothing.example.com","RequestMethod":"GET","RequestPath":"/","RequestProtocol":"HTTP/1.1","RequestScheme":"http","RouterName":"","StartUTC":"2026-12-01T10:00:03Z","entryPointName":"web","level":"info","msg":"","time":"2026-12-01T10:00:03Z"}`,
		`time="2026-12-01T10:00:04Z" level=info msg="Configuration loaded"`,
	}
	cloudflareLines = []string{
		`{"CacheCacheStatus":"hit","ClientASN":13335,"ClientCountry":"us","ClientDeviceType":"desktop","ClientIP":"203.0.113.50","ClientRequestBytes":890,"ClientRequestHost":"www.example.com","ClientRequestMethod":"GET","ClientRequestPath":"/img/logo.png","ClientRequestProtocol":"HTTP/2","ClientRequestReferer":"https://www.example.com/","ClientRequestScheme":"https","ClientRequestURI":"/img/logo.png?v=3","ClientRequestUserAgent":"Mozilla/5.0","ClientSSLCipher":"AEAD-AES128-GCM-SHA256","ClientSSLProtocol":"TLSv1.3","EdgeColoCode":"SJC","EdgeEndTimestamp":"2026-12-01T10:00:00.250Z","EdgeResponseBodyBytes":4096,"EdgeResponseBytes":4500,"EdgeResponseStatus":200,"EdgeStartTimestamp":"2026-12-01T10:00:00.200Z","EdgeTimeToFirstByteMs":12,"OriginIP":"","OriginResponseDurationMs":0,"OriginResponseStatus":0,"RayID":"8a1b2c3d4e5f6a7b","SecurityAction":"unknown","ZoneName":"example.com"}`,
		// Unix nanoseconds; the origin's 502; plain HTTP.
		`{"CacheCacheStatus":"dynamic","ClientIP":"2001:db8::50","ClientRequestHost":"api.example.com","ClientRequestMethod":"POST","ClientRequestURI":"/v1/orders","ClientRequestProtocol":"HTTP/1.1","ClientRequestScheme":"http","ClientSSLProtocol":"none","EdgeColoCode":"FRA","EdgeEndTimestamp":1796119201900000000,"EdgeResponseBytes":300,"EdgeResponseStatus":502,"EdgeStartTimestamp":1796119201000000000,"EdgeTimeToFirstByteMs":880,"OriginIP":"198.51.100.80","OriginResponseDurationMs":850,"OriginResponseStatus":502,"RayID":"8a1b2c3d4e5f6a7c","WAFAction":"unknown"}`,
		// Blocked by a rule: Cloudflare's own 403. Times to the second.
		`{"ClientIP":"192.0.2.66","ClientRequestHost":"www.example.com","ClientRequestMethod":"GET","ClientRequestURI":"/wp-login.php","EdgeColoCode":"SJC","EdgeEndTimestamp":1796119202,"EdgeResponseStatus":403,"EdgeStartTimestamp":1796119202,"EdgeTimeToFirstByteMs":1,"OriginResponseStatus":0,"RayID":"8a1b2c3d4e5f6a7d","SecurityAction":"block","SecurityRuleID":"r-wp","CacheCacheStatus":"unknown"}`,
		`{"RayID":"x"}`,
	}
)

func writeProxyFormats(t *testing.T, dir string) {
	writePlain(t, filepath.Join(dir, "haproxy/haproxy.log"), haproxyLines...)
	writeGz(t, filepath.Join(dir, "envoy/access.log.gz"), envoyLines...)
	writePlain(t, filepath.Join(dir, "traefik/access.log"), traefikLines...)
	writeGz(t, filepath.Join(dir, "cloudflare/20261201/20261201T100000Z_20261201T100100Z_a1b2c3d4.log.gz"), cloudflareLines...)
	// nginx's combined is still the web table's.
	writePlain(t, filepath.Join(dir, "nginx/access.log"), webLines[0])
}

func TestProxyFormats(t *testing.T) {
	dir := t.TempDir()
	writeProxyFormats(t, dir)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]string{}
	for _, ts := range st.Tables {
		counts[ts.Table] = fmt.Sprintf("%d/%d", ts.Rows, ts.UnparsedRows)
	}
	want := map[string]string{"haproxy_logs": "4/1", "envoy_logs": "5/1", "traefik_logs": "4/1", "cloudflare_logs": "3/1", "web_logs": "1/0"}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
	}
	if st.FilesUnknown != 0 {
		t.Errorf("unknown files: %v", st.Unknown)
	}
	for _, c := range []struct{ q, want string }{
		// HAProxy: syslog, captured headers.
		{`SELECT time, client_ip, client_port, frontend, tls, backend, server, method, url, path, query, protocol, status, bytes_sent,
		         host, user_agent, referrer, request_time, upstream_time, upstream_addr, upstream_status, termination_state, time_connect_ms, actconn, day
		  FROM haproxy_logs WHERE status = 200`,
			"2009-02-06 12:14:14.655|10.0.1.2|33317|http-in|false|static|srv1|GET|/index.html?a=1|/index.html|a=1|HTTP/1.1|200|2750|" +
				"1wt.eu|Mozilla/5.0 (X11; Linux x86_64)|https://1wt.eu/|0.109|0.069|static/srv1|200|----|30|1|2009-02-06"},
		// HAProxy's own 408, no server, over TLS without httpslog.
		{`SELECT server, upstream_addr, upstream_status, tls, method, url, bytes_sent, request_time, upstream_time, time_total_ms, retries, termination_state
		  FROM haproxy_logs WHERE status = 408`,
			"NULL|NULL|NULL|true|<BADREQ>|NULL|212|50.001|NULL|50001|2|cR--"},
		// httpslog in Kubernetes: a server's 503 that HAProxy itself ended (sH: server timeout).
		{`SELECT time, client_ip, frontend, sni, ssl_protocol, ssl_cipher, host, upstream_status, extra FROM haproxy_logs WHERE status = 503`,
			"2009-02-06 12:14:16.2|192.0.2.9|https-in|shop.example.com|TLSv1.3|TLS_AES_256_GCM_SHA384|shop.example.com|NULL|0/0/0/0/0 shop.example.com/TLSv1.3/TLS_AES_256_GCM_SHA384"},
		{`SELECT client_ip, client_port, upstream_status FROM haproxy_logs WHERE status = 504`, "2001:db8::7|51001|504"},

		// Envoy: the default format.
		{`SELECT time, client_ip, method, url, path, query, protocol, status, response_flags, bytes_received, bytes_sent, request_time, upstream_time,
		         x_forwarded_for, user_agent, request_id, host, upstream_addr, upstream_status, upstream_cluster, record, day
		  FROM envoy_logs WHERE status = 200 AND path NOT IN ('/health', '/gw')`,
			"2026-12-01 10:00:00.123|10.0.0.9|GET|/api/items?page=2|/api/items|page=2|HTTP/1.1|200|NULL|0|512|0.025|0.02|" +
				"203.0.113.5,10.0.0.9|curl/8.4.0|4d1e2f3a-0000-4000-8000-000000000001|shop.example.com|10.0.2.15:8080|200|NULL|NULL|2026-12-01"},
		// Istio's: Envoy's own 503.
		{`SELECT client_ip, response_flags, response_code_details, upstream_addr, upstream_status, upstream_cluster, downstream_local_address, sni, route_name, request_time, upstream_time
		  FROM envoy_logs WHERE status = 503`,
			"198.51.100.20|UH|no_healthy_upstream|NULL|NULL|outbound|8080||checkout.shop.svc.cluster.local|10.0.0.9:8080|shop.example.com|default|0.002|NULL"},
		// JSON inside Docker's wrapping.
		{`SELECT time, client_ip, path, status, upstream_addr, upstream_status, ssl_protocol, ssl_cipher, upstream_time, record->>'upstream_cluster'
		  FROM envoy_logs WHERE path = '/health'`,
			"2026-12-01 10:00:02.5|10.0.0.1|/health|200|127.0.0.1:8080|200|TLSv1.3|TLS_AES_128_GCM_SHA256|0.002|inbound|8080||"},
		{`SELECT client_ip, status, response_flags, upstream_status FROM envoy_logs WHERE path = '/x'`, "2001:db8::5|0|DC|NULL"},
		{`SELECT client_ip, downstream_remote_address, x_forwarded_for FROM envoy_logs WHERE path = '/gw'`, "198.51.100.77|10.0.8.2:41000|1.2.3.4, 198.51.100.77"},

		// Traefik: the common format.
		{`SELECT time, client_ip, remote_user, method, url, path, query, protocol, status, bytes_sent, referrer, user_agent, request_count, router,
		         service_url, upstream_addr, upstream_status, request_time, upstream_time, record, day
		  FROM traefik_logs WHERE status = 200`,
			"2026-12-01 10:00:00|192.168.1.10|NULL|GET|/whoami?x=1|/whoami|x=1|HTTP/1.1|200|412|NULL|curl/8.4.0|1|whoami@docker|" +
				"http://172.18.0.3:80|172.18.0.3:80|200|0.003|NULL|NULL|2026-12-01"},
		{`SELECT time, remote_user, referrer, user_agent, upstream_status, request_time FROM traefik_logs WHERE status = 502`,
			`2026-12-01 10:00:01|alice|https://ex.com/|Mozilla/5.0 "x"|NULL|30.012`},
		// JSON.
		{`SELECT time, client_ip, client_port, host, scheme, status, upstream_status, upstream_addr, service, entrypoint, ssl_protocol, ssl_cipher,
		         request_time, upstream_time, user_agent, request_id, request_count
		  FROM traefik_logs WHERE path = '/nope'`,
			"2026-12-01 10:00:02|198.51.100.4|41000|shop.example.com|https|404|404|172.18.0.4:80|shop@docker|websecure|TLSv1.3|TLS_AES_128_GCM_SHA256|" +
				"0.0015|0.001|Mozilla/5.0|rq-9|3"},
		{`SELECT status, upstream_status, upstream_addr, router, ssl_protocol FROM traefik_logs WHERE host = 'nothing.example.com'`, "404|NULL|NULL|NULL|NULL"},

		// Cloudflare: a cache hit.
		{`SELECT time, client_ip, method, url, path, query, protocol, scheme, host, status, bytes_sent, response_bytes, referrer, user_agent,
		         request_time, upstream_time, upstream_addr, upstream_status, ssl_protocol, ssl_cipher, request_id, country, asn, colo, cache_status,
		         security_action, ttfb_ms, zone, day
		  FROM cloudflare_logs WHERE status = 200`,
			"2026-12-01 10:00:00.2|203.0.113.50|GET|/img/logo.png?v=3|/img/logo.png|v=3|HTTP/2|https|www.example.com|200|4096|4500|https://www.example.com/|Mozilla/5.0|" +
				"0.05|NULL|NULL|NULL|TLSv1.3|AEAD-AES128-GCM-SHA256|8a1b2c3d4e5f6a7b|US|13335|SJC|hit|unknown|12|example.com|2026-12-01"},
		// Unix nanoseconds, the origin's 502, plain HTTP.
		{`SELECT time, client_ip, path, bytes_sent, request_time, upstream_time, upstream_addr, upstream_status, ssl_protocol, security_action
		  FROM cloudflare_logs WHERE status = 502`,
			"2026-12-01 10:00:01|2001:db8::50|/v1/orders|300|0.9|0.85|198.51.100.80|502|NULL|unknown"},
		// Seconds only: the time to the first byte.
		{`SELECT time, request_time, upstream_status, security_action, security_rule_id FROM cloudflare_logs WHERE status = 403`,
			"2026-12-01 10:00:02|0.001|NULL|block|r-wp"},
	} {
		if got := rowString(t, e, c.q); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", strings.Join(strings.Fields(c.q), " "), got, c.want)
		}
	}
}

func TestDetectProxyFormats(t *testing.T) {
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{haproxyLines[:1], "haproxy"},
		{haproxyLines[2:3], "haproxy"},
		{envoyLines[:1], "envoy"},
		{envoyLines[2:3], "envoy"},
		{envoyLines[3:4], "envoy"},
		{traefikLines[:1], "traefik"},
		{traefikLines[2:3], "traefik"},
		{cloudflareLines[:1], "cloudflare"},
		// nginx and Apache stay web logs.
		{webLines[:3], "web"},
		{webLines[4:5], "web"},
		{[]string{`{"log":"hello\n","stream":"stdout","time":"2026-12-01T10:00:00Z"}`}, ""},
	} {
		got := ""
		if f := logformat.FromLines(c.lines); f != nil {
			got = f.Name
		}
		if got != c.want {
			t.Errorf("%.60s: got %q, want %q", c.lines[0], got, c.want)
		}
	}
	for name, want := range map[string]string{"hap": "haproxy", "istio": "envoy", "traefik": "traefik", "logpush": "cloudflare", "cloudflare": "cloudflare"} {
		if f := logformat.ByName(name); f == nil || f.Name != want {
			t.Errorf("ByName(%q) = %v, want %s", name, f, want)
		}
	}
}

func TestDashboardProxyFormats(t *testing.T) {
	dir := t.TempDir()
	writeProxyFormats(t, dir)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		table, totals, groups, target string
		tls                           string
	}{
		// requests|s5xx|s4xx|own_5xx; TLS versions
		{"haproxy_logs", "4|2|1|1", "http-in https-in", "target", "TLS (version not logged) TLSv1.3 none"},
		{"envoy_logs", "5|1|0|1", "shop.example.com 10.0.0.9:8080", "target", "TLSv1.3"},
		{"traefik_logs", "4|1|2|1", "nothing.example.com shop.example.com", "target", "TLSv1.3 none"},
		{"cloudflare_logs", "3|1|1|0", "www.example.com api.example.com", "target", "TLSv1.3 none"},
	} {
		d, err := e.Dashboard(ctx, DashboardRequest{Table: c.table, Last: -1})
		if err != nil {
			t.Fatalf("%s: %v", c.table, err)
		}
		tot := d.Panels["totals"].Result
		got := fmt.Sprintf("%v|%v|%v|%v", col(t, tot, 0, "requests"), col(t, tot, 0, "s5xx"), col(t, tot, 0, "s4xx"), col(t, tot, 0, "own_5xx"))
		if got != c.totals {
			t.Errorf("%s: totals %s, want %s", c.table, got, c.totals)
		}
		if strings.Join(d.Groups, " ") != c.groups {
			t.Errorf("%s: groups %v", c.table, d.Groups)
		}
		if d.Kind != "http" || d.Labels.Group == "" {
			t.Errorf("%s: kind %s labels %+v", c.table, d.Kind, d.Labels)
		}
		var versions []string
		if p, ok := d.Panels["tls"]; ok && p.Result != nil {
			for i := range p.Result.Rows {
				versions = append(versions, col(t, p.Result, i, "tls_version"))
			}
		}
		slices.Sort(versions)
		versions = slices.Compact(versions)
		if strings.Join(versions, " ") != c.tls {
			t.Errorf("%s: TLS versions %v, want %s", c.table, versions, c.tls)
		}
	}
	// Plain HTTP: only the lines that say so. Traefik's common format
	// doesn't, so its two lines are left out.
	for table, want := range map[string]string{"traefik_logs": "1", "haproxy_logs": "2", "envoy_logs": "0", "cloudflare_logs": "1"} {
		d, err := e.Dashboard(ctx, DashboardRequest{Table: table, Last: -1, Filter: DashboardFilter{TLS: "none"}})
		if err != nil {
			t.Fatal(err)
		}
		if got := col(t, d.Panels["totals"].Result, 0, "requests"); got != want {
			t.Errorf("%s: plain HTTP requests %s, want %s", table, got, want)
		}
	}
}

func TestTraceProxyFormats(t *testing.T) {
	dir := t.TempDir()
	writeProxyFormats(t, dir)
	e := open(t, Options{Source: dir})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		req         TraceRequest
		table, curl string
	}{
		{TraceRequest{Table: "haproxy_logs", Time: "2009-02-06 12:14:14.655", Client: "10.0.1.2"}, "haproxy_logs",
			"curl -sS -i -g -A 'Mozilla/5.0 (X11; Linux x86_64)' 'http://1wt.eu/index.html?a=1'"},
		{TraceRequest{ID: "4d1e2f3a-0000-4000-8000-000000000001"}, "envoy_logs",
			"curl -sS -i -g -A 'curl/8.4.0' 'https://shop.example.com/api/items?page=2'"},
		{TraceRequest{Table: "traefik_logs", Time: "2026-12-01 10:00:02", Client: "198.51.100.4"}, "traefik_logs",
			"curl -sS -i -g -A 'Mozilla/5.0' 'https://shop.example.com/nope'"},
		{TraceRequest{ID: "8a1b2c3d4e5f6a7b"}, "cloudflare_logs",
			"curl -sS -i -g -A 'Mozilla/5.0' 'https://www.example.com/img/logo.png?v=3'"},
	} {
		tr, err := e.Trace(ctx, c.req)
		if err != nil {
			t.Fatalf("%+v: %v", c.req, err)
		}
		if tr.Table != c.table || tr.Curl == nil || tr.Curl.Command != c.curl {
			t.Errorf("%+v: table %s, curl %+v", c.req, tr.Table, tr.Curl)
		}
	}
	// Every new table is searched for a client.
	cv, err := e.ClientView(ctx, ClientRequest{Client: "10.0.1.2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range []string{"haproxy_logs", "envoy_logs", "traefik_logs", "cloudflare_logs"} {
		if !slices.Contains(cv.Searched, tb) {
			t.Errorf("client view searched %v, not %s", cv.Searched, tb)
		}
	}
	if len(cv.Sources) != 1 || cv.Sources[0].Table != "haproxy_logs" {
		t.Errorf("client view sources %+v", cv.Sources)
	}
}
