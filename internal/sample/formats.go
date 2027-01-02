package sample

import (
	"compress/gzip"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Formats lists the kinds of log Write can produce.
// The newer ones come last, so the logs drawn before them stay as they were.
var Formats = []string{"alb", "nlb", "elb", "cloudfront", "s3", "vpc", "waf", "cloudtrail", "web", "apigw"}

// request is one HTTP request, for the formats that log them.
type request struct {
	ts       time.Time
	client   string
	verb     string
	path     string
	status   int     // what the client got
	backend  int     // what the back end said; 0 if none answered
	latency  float64 // back-end seconds, -1 if none answered
	target   string
	agent    string
	bytes    int
	incident bool
	tls      tlsPrint // its own, where it isn't its user agent's
	visitor  bool     // one of those Write adds (visitors.go)
	rule     *cfRule  // of Cloudflare's, that turned it away
}

// newRequest draws a request the way line does for ALB: on the last day's
// incident one back end fails and the rest slow down.
func newRequest(r *rand.Rand, ts time.Time, incident bool) request {
	p := pick(r, paths)
	q := request{ts: ts, verb: p.verb, path: p.path, target: pick(r, targetsAt(ts)), agent: pick(r, agents),
		client: fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254)),
		bytes:  200 + r.Intn(49800), incident: incident, latency: -1}
	slow := 1.0
	if incident {
		slow = 4
	}
	switch x := r.Float64(); {
	case incident && q.target == targetsAt(ts)[2] && x < 0.75:
		q.status = 502
		if x < 0.25 {
			q.status = 504
		}
	case x < 0.02:
		q.status = 503
	default:
		w := r.Intn(100)
		switch {
		case w < 80:
			q.status = 200
		case w < 85:
			q.status = 201
		case w < 93:
			q.status = 304
		case w < 98:
			q.status = 404
		default:
			q.status = 500
		}
		q.backend = q.status
		q.latency = math.Max(0.001, math.Exp(r.NormFloat64()*0.6)*p.base*slow)
	}
	return q
}

// layout says where a format's files go and how each line looks.
type layout struct {
	gzip   bool
	header []string
	path   func(r *rand.Rand, day, start time.Time, i int) string
	line   func(r *rand.Rand, ts time.Time, incident bool) string
	// lineAt, if set, is line for logs of several kinds, each in files of
	// their own: every span of time gets a file of each of the kinds, k
	// from 0, made by lineAt(k) and named by path(r, day, start, k).
	lineAt func(k int) func(r *rand.Rand, ts time.Time, incident bool) string
	kinds  int
}

func dayDirs(prefix string, day time.Time) string {
	return filepath.Join(prefix, day.Format("2006"), day.Format("01"), day.Format("02"))
}

const (
	cfFields = "date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len sc-range-start sc-range-end"
	bucket   = "demo-shop-assets"
	webACL   = "demo-acl"
)

var edges = []string{"IAD89-C1", "FRA56-P2", "NRT57-P3", "SFO53-C1", "LHR61-C2"}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

var layouts = map[string]layout{
	"alb": {gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "elasticloadbalancing", region), day),
				fmt.Sprintf("%s_elasticloadbalancing_%s_%s_%s_10.0.0.%d_%08x.log.gz",
					account, region, strings.ReplaceAll(lb, "/", "."), start.Format("20060102T1504Z"), i+10, r.Uint32()))
		},
		line: line,
	},
	"elb": {
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "elasticloadbalancing", region), day),
				fmt.Sprintf("%s_elasticloadbalancing_%s_demo-clb_%s_10.0.0.%d_%08x.log", account, region, start.Format("20060102T1504Z"), i+10, r.Uint32()))
		},
		line: func(r *rand.Rand, ts time.Time, incident bool) string {
			q := newRequest(r, ts, incident)
			backend, code, lat := "-", "-", "-1"
			if q.backend != 0 || q.status == 502 {
				backend = q.target + ":8080"
			}
			if q.backend != 0 {
				code, lat = fmt.Sprint(q.backend), fmt.Sprintf("%.6f", q.latency)
			}
			cipher, proto := tlsFor(q.client)
			return fmt.Sprintf(`%s demo-clb %s:%d %s 0.000041 %s 0.000035 %d %s %d %d "%s https://shop.example.com:443%s HTTP/1.1" "%s" %s %s`,
				q.ts.UTC().Format(tsLayout), q.client, 1024+r.Intn(64512), backend, lat, q.status, code,
				100+r.Intn(900), q.bytes, q.verb, q.path, q.agent, cipher, proto)
		},
	},
	"nlb": {gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "elasticloadbalancing", region), day),
				fmt.Sprintf("%s_elasticloadbalancing_%s_net.demo-nlb.c6e77e28c25b2234_%s_%08x.log.gz", account, region, start.Format("20060102T1504Z"), r.Uint32()))
		},
		// MQTT and an API over TLS. In the incident the MQTT name's
		// certificate has expired: handshakes are slow, and a quarter of
		// them fail with the client's certificate_expired alert. A few old
		// clients still speak TLS 1.0. The choices beyond the shared random
		// numbers come from the line's time, so the logs after these come
		// out as they did before.
		line: func(r *rand.Rand, ts time.Time, incident bool) string {
			hs := 2 + r.Intn(20)
			if incident {
				hs *= 10
			}
			proto := pick(r, []string{"tlsv12", "tlsv13", "tlsv13"})
			h := mix64(uint64(ts.UnixNano()))
			cipher, domain, alert := "ECDHE-RSA-AES128-GCM-SHA256", "mqtt.example.com", "-"
			if proto == "tlsv13" {
				cipher = "TLS_AES_128_GCM_SHA256"
			}
			if h%10 < 3 {
				domain = "api.example.com"
			}
			if h>>8%100 < 2 {
				proto, cipher = "tlsv1", "ECDHE-RSA-AES128-SHA"
			}
			line := fmt.Sprintf(`tls 2.0 %s net/demo-nlb/c6e77e28c25b2234 g3d4b5e8bb8464cd %d.%d.%d.%d:%d %s:443 %d %d %d %d %%s %s - %%s %%s x25519 %%s - - - %s`,
				ts.UTC().Format("2006-01-02T15:04:05"), 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254), 1024+r.Intn(64512),
				pick(r, targetsAt(ts)), 1000+r.Intn(600000), hs, 100+r.Intn(5000), 100+r.Intn(50000), cert,
				ts.Add(-time.Duration(r.Intn(600))*time.Second).UTC().Format("2006-01-02T15:04:05"))
			if incident && domain == "mqtt.example.com" && h>>16%4 == 0 {
				// The handshake stops at the certificate: no version, no
				// cipher, nothing sent.
				f := strings.Fields(fmt.Sprintf(line, "0x2d", "-", "-", domain))
				f[7], f[8], f[9], f[10] = "40", "-1", "0", "0" // connection ms, handshake ms, bytes in, out
				return strings.Join(f, " ")
			}
			return fmt.Sprintf(line, alert, cipher, proto, domain)
		},
	},
	"cloudfront": {gzip: true, header: []string{"#Version: 1.0", "#Fields: " + cfFields},
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("cloudfront", fmt.Sprintf("E2DEMO1234ABCD.%s.%08x.gz", start.Format("2006-01-02-15"), r.Uint32()))
		},
		line: func(r *rand.Rand, ts time.Time, incident bool) string {
			q := newRequest(r, ts, incident)
			result, detail, taken := "Miss", "Miss", 0.0
			switch {
			case q.backend == 0:
				result, detail, taken = "Error", "OriginCommError", 1+r.Float64()
				if q.status == 504 {
					detail, taken = "OriginReadTimeout", 30
				}
			case strings.HasPrefix(q.path, "/static") || r.Float64() < 0.4:
				result, detail, taken = "Hit", "Hit", 0.001+r.Float64()*0.004
			default:
				taken = q.latency + 0.005
			}
			uri, query, _ := strings.Cut(q.path, "?")
			cipher, proto := tlsFor(q.client)
			return strings.Join([]string{
				q.ts.UTC().Format("2006-01-02"), q.ts.UTC().Format("15:04:05"), pick(r, edges), fmt.Sprint(q.bytes), q.client, q.verb,
				"d111111abcdef8.cloudfront.net", uri, fmt.Sprint(q.status), "-", url.PathEscape(q.agent), dash(query), "-",
				result, fmt.Sprintf("%016x%016x==", r.Uint64(), r.Uint64()), "shop.example.com", "https", fmt.Sprint(100 + r.Intn(900)),
				fmt.Sprintf("%.3f", taken), "-", proto, cipher, result, "HTTP/2.0", "-", "-",
				fmt.Sprint(1024 + r.Intn(64512)), fmt.Sprintf("%.3f", taken*0.9), detail, "application/json", fmt.Sprint(q.bytes - 150), "-", "-",
			}, "\t")
		},
	},
	"s3": {
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("s3-access-logs", fmt.Sprintf("%s-%02d-%016X", start.Format("2006-01-02-15-04"), r.Intn(60), r.Uint64()))
		},
		line: func(r *rand.Rand, ts time.Time, incident bool) string {
			q := newRequest(r, ts, incident)
			op, key := "REST.GET.OBJECT", strings.TrimPrefix(strings.ReplaceAll(strings.SplitN(q.path, "?", 2)[0], "/", "_"), "_")
			if key == "" {
				key = "index.html"
			}
			key = "assets/" + key
			if q.verb != "GET" {
				op = "REST.PUT.OBJECT"
			}
			status, errCode := q.status, "-"
			switch {
			case status == 404:
				errCode = "NoSuchKey"
			case status >= 500:
				status, errCode = 503, "SlowDown"
			case status == 201 || status == 304:
				status = 200
			}
			total := int(math.Max(1, q.latency*1000))
			cipher, proto := tlsFor(q.client)
			return fmt.Sprintf(`79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be %s [%s] %s arn:aws:iam::%s:role/web %016X %s %s "%s /%s/%s HTTP/1.1" %d %s %d %d %d %d "-" "%s" - %x= SigV4 %s AuthHeader %s.s3.%s.amazonaws.com %s - -`,
				bucket, q.ts.UTC().Format("02/Jan/2006:15:04:05 +0000"), q.client, account, r.Uint64(), op, key,
				q.verb, bucket, key, status, errCode, q.bytes, q.bytes, total, max(1, total-2), q.agent, r.Uint64(), cipher, bucket, region, proto)
		},
	},
	"vpc": {gzip: true, header: []string{vpcHeader},
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "vpcflowlogs", region), day),
				fmt.Sprintf("%s_vpcflowlogs_%s_fl-0123456789abcdef0_%s_%08x.log.gz", account, region, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: vpcLine,
	},
	"waf": {gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "WAFLogs", region, webACL), day), start.Format("15"), start.Format("04"),
				fmt.Sprintf("%s_waflogs_%s_%s_%s_%08x.log.gz", account, region, webACL, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: func(r *rand.Rand, ts time.Time, incident bool) string {
			q := newRequest(r, ts, incident)
			action, rule, ruleType, labels, groups := "ALLOW", "Default_Action", "REGULAR", "", ""
			country := pick(r, countries)
			switch x := r.Float64(); {
			case incident && x < 0.6: // a botnet hammering the login page
				q.client = fmt.Sprintf("203.0.113.%d", 1+r.Intn(20))
				q.verb, q.path, q.agent, country = "POST", "/login", "python-requests/2.32.3", "ZZ"
				action, rule, ruleType = "BLOCK", "RateLimitLogin", "RATE_BASED"
			case x < 0.03:
				action, rule, ruleType = "BLOCK", "AWS-AWSManagedRulesSQLiRuleSet", "MANAGED_RULE_GROUP"
				labels = `,"labels":[{"name":"awswaf:managed:aws:sql-database:SQLi_QueryArguments"}]`
				groups = `{"ruleGroupId":"AWS#AWSManagedRulesSQLiRuleSet","terminatingRule":{"ruleId":"SQLi_QUERYARGUMENTS","action":"BLOCK"},"nonTerminatingMatchingRules":[],"excludedRules":null}`
			case x < 0.05:
				// Bot Control in COUNT: it labels HTTP libraries, and would
				// block them.
				labels = `,"labels":[{"name":"awswaf:managed:aws:bot-control:bot:category:http_library"}]`
				groups = `{"ruleGroupId":"AWS#AWSManagedRulesBotControlRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[{"ruleId":"CategoryHttpLibrary","action":"COUNT"}],"excludedRules":null}`
			}
			return wafJSON(r, ts, q, country, action, rule, ruleType, labels, groups, fmt.Sprintf("1-%08x-%024x", ts.Unix(), r.Uint64()))
		},
	},
}

func init() {
	layouts["web"] = layout{gzip: true,
		// nginx on two hosts, rotated by logrotate with dateext.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("nginx", fmt.Sprintf("web-%d", 1+i%2), "access.log-"+hourly(start)+".gz")
		},
		line: webLine,
	}
	layouts["apigw"] = layout{gzip: true,
		// API Gateway straight to Firehose, a JSON entry a line.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("apigw", start.Format("2006/01/02/15"),
				fmt.Sprintf("amazon-apigateway-demo-1-%s-%08x-%04x-%04x", start.Format("2006-01-02-15-04-05"), r.Uint32(), r.Intn(1<<16), r.Intn(1<<16))+".gz")
		},
		line: apigwLine,
	}
}

// hourly is a rotated file's date: one that starts within an hour says so, and
// doesn't take the name of another.
func hourly(start time.Time) string {
	if !start.Equal(start.Truncate(time.Hour)) {
		return start.Format("200601021504")
	}
	return start.Format("2006010215")
}

// webLine is nginx's combined format with the timings people add to it:
// rt=$request_time urt=$upstream_response_time us=$upstream_status
// ua=$upstream_addr, behind Debian's vhost:port.
func webLine(r *rand.Rand, ts time.Time, incident bool) string {
	return webEntry(r, newRequest(r, ts, incident))
}

func webEntry(_ *rand.Rand, q request) string {
	rt, urt, us, ua := 0.0, "-", "-", "-"
	switch {
	case q.backend != 0:
		rt = q.latency + 0.0005
		urt, us, ua = fmt.Sprintf("%.3f", q.latency), fmt.Sprint(q.backend), q.target+":8080"
	case q.status == 504:
		rt, urt, us, ua = 60, "60.001", "504", q.target+":8080"
	case q.status == 502:
		rt, urt, us, ua = 0.002, "0.001", "502", q.target+":8080"
	default: // 503: nginx's own rate limit, no upstream asked
		rt = 0
	}
	ref := "-"
	if strings.HasPrefix(q.agent, "Mozilla") && !q.visitor {
		ref = "https://shop.example.com/"
	}
	return fmt.Sprintf(`shop.example.com:443 %s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s" rt=%.3f urt="%s" us="%s" ua="%s"`,
		q.client, q.ts.UTC().Format("02/Jan/2006:15:04:05 -0700"), q.verb, q.path, q.status, q.bytes, ref, q.agent, rt, urt, us, ua)
}

// apigwRoutes maps the sample's paths to API Gateway resources.
var apigwRoutes = map[string]string{"/api/items/42": "/items/{id}", "/api/search": "/search", "/api/profile": "/profile"}

// apigwLine is an entry in the JSON layout AWS's console offers, with the
// latencies and integration status added. The incident's failing back end
// is the integration timing out or erroring.
func apigwLine(r *rand.Rand, ts time.Time, incident bool) string {
	s, _ := apigwEntry(r, ts, incident)
	return s
}

// apiCall is a request to the API as the Lambda function behind it saw it.
type apiCall struct {
	at          time.Time
	id, integID string // the API's request ID, and the invocation's
	xray        string
	verb, route string
	status      int
	ms          float64 // what the function took
}

func apigwEntry(r *rand.Rand, ts time.Time, incident bool) (string, apiCall) {
	q := newRequest(r, ts, incident)
	path, _, _ := strings.Cut(strings.TrimPrefix(q.path, "/api"), "?")
	if path == "" {
		path = "/"
	}
	route, ok := apigwRoutes[strings.SplitN(q.path, "?", 2)[0]]
	if !ok {
		route = path
	}
	status, integ, lat, ilat, errMsg := q.status, fmt.Sprint(q.backend), "-", "-", "-"
	switch {
	case q.backend != 0:
		il := int(q.latency * 1000)
		ilat, lat = fmt.Sprint(il), fmt.Sprint(il+2+r.Intn(8))
	case q.status == 504:
		integ, ilat, lat, errMsg = "-", "29000", "29010", "Endpoint request timed out"
	case q.status == 502:
		integ, ilat, lat, errMsg = "502", "3", "6", "Internal server error"
	default: // 503 as API Gateway's throttling, which answers 429
		status, integ, lat, errMsg = 429, "-", "1", "Too Many Requests"
	}
	id := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<16), r.Intn(1<<16), r.Int63n(1<<48))
	// Its other IDs come from this one, not from draws: the rest of the
	// logs stay as they were.
	h := fnv.New128a()
	h.Write([]byte(id))
	x := h.Sum(nil)
	c := apiCall{at: q.ts, id: id, integID: "-", verb: q.verb, route: route, status: status, ms: q.latency * 1000,
		xray: fmt.Sprintf("1-%08x-%x", q.ts.Unix(), x[4:])}
	switch {
	case status == 504:
		c.ms = 30000 // the function goes on after the API gave up
		fallthrough
	case q.backend != 0:
		c.integID = fmt.Sprintf("%x-%x-4%03x-8%03x-%x", x[:4], x[4:6], (int(x[6])<<8|int(x[7]))&0xfff, (int(x[8])<<8|int(x[9]))&0xfff, x[10:])
	}
	return fmt.Sprintf(`{"requestId":"%s","ip":"%s","caller":"-","user":"-","requestTime":"%s","requestTimeEpoch":"%d","httpMethod":"%s","resourcePath":"%s","path":"%s","status":"%d","protocol":"HTTP/1.1","responseLength":"%d","responseLatency":"%s","integrationLatency":"%s","integrationStatus":"%s","integrationRequestId":"%s","xrayTraceId":"%s","errorMessage":"%s","userAgent":"%s","domainName":"api.example.com","apiId":"a1b2c3d4e5","stage":"prod"}`,
		id, q.client, q.ts.UTC().Format("02/Jan/2006:15:04:05 -0700"), q.ts.UnixMilli(), q.verb, route, path, status, q.bytes, lat, ilat, integ, c.integID, c.xray, errMsg, q.agent), c
}

// writeFile writes a format's header and a line per stamp; those inside
// inc are part of the incident.
func writeFile(path string, lay layout, r *rand.Rand, stamps []time.Time, inc [2]time.Time) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	var w io.Writer = f
	var zw *gzip.Writer
	if lay.gzip {
		zw = gzip.NewWriter(f)
		w = zw
	}
	for _, h := range lay.header {
		fmt.Fprintln(w, h)
	}
	for _, ts := range stamps {
		in := !ts.Before(inc[0]) && ts.Before(inc[1])
		if _, err := fmt.Fprintln(w, lay.line(r, ts, in)); err != nil {
			f.Close()
			return err
		}
	}
	if zw != nil {
		if err := zw.Close(); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

func sortTimes(ts []time.Time) {
	sort.Slice(ts, func(a, b int) bool { return ts[a].Before(ts[b]) })
}

var countries = []string{"US", "DE", "JP", "GB", "BR"}

// wafJSON is one WAF log entry for q, which WAF knows as requestID; groups
// is what ruleGroupList holds.
func wafJSON(r *rand.Rand, ts time.Time, q request, country, action, rule, ruleType, labels, groups, requestID string) string {
	uri, args, _ := strings.Cut(q.path, "?")
	prints := ""
	if tls := tlsOf(q, r.Uint64()); tls.ja4 != "" {
		prints = fmt.Sprintf(`,"ja3Fingerprint":"%s","ja4Fingerprint":"%s"`, tls.ja3, tls.ja4)
	}
	rates := "" // the rate-based rules that did something about it
	if ruleType == "RATE_BASED" {
		rates = fmt.Sprintf(`{"rateBasedRuleId":"arn:aws:wafv2:%s:%s:regional/webacl/%s/1a2b3c4d/%s","rateBasedRuleName":"%s","limitKey":"IP","maxRateAllowed":10,"evaluationWindowSec":"60","limitValue":"%s"}`, region, account, webACL, rule, rule, q.client)
	}
	return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:%s:%s:regional/webacl/%s/1a2b3c4d","terminatingRuleId":"%s","terminatingRuleType":"%s","action":"%s","terminatingRuleMatchDetails":[],"httpSourceName":"ALB","httpSourceId":"%s-%s","ruleGroupList":[%s],"rateBasedRuleList":[%s],"nonTerminatingMatchingRules":[],"requestHeadersInserted":null,"responseCodeSent":null,"httpRequest":{"clientIp":"%s","country":"%s","headers":[{"name":"Host","value":"shop.example.com"},{"name":"User-Agent","value":"%s"}],"uri":"%s","args":"%s","httpVersion":"HTTP/1.1","httpMethod":"%s","requestId":"%s"}%s%s}`,
		ts.UnixMilli(), region, account, webACL, rule, ruleType, action, account, lb, groups, rates, q.client, country, q.agent, uri, args, q.verb,
		requestID, labels, prints)
}

// tlsPrint is the TLS fingerprint of a client, as AWS WAF and Cloudflare log
// it.
type tlsPrint struct{ ja4, ja3 string }

// tlsOf is how q's client opened its connection: none for a health check, over
// plain HTTP. Chrome offers what it can do in another order each time, so
// that its JA3 is random.
func tlsOf(q request, random uint64) tlsPrint {
	tls, ok := agentTLS[q.agent]
	if q.tls != (tlsPrint{}) {
		tls, ok = q.tls, true
	}
	if ok && tls.ja3 == "" {
		tls.ja3 = fmt.Sprintf("%032x", random)
	}
	return tls
}

// agentTLS are the sample's clients', by user agent.
var agentTLS = map[string]tlsPrint{
	agents[0]: {"t13d2014h2_a09f3c656075_14788d8d241b", "773906b0efdefa24a7f2b8eb6985bf37"},
	agents[1]: {"t13d1516h2_8daaf6152771_02713d6af862", ""},
	agents[2]: {"t13d2014h2_a09f3c656075_e42f34c56612", "773906b0efdefa24a7f2b8eb6985bf37"},
	agents[3]: {"t13d3112h2_e8f1e7e78f70_6bebaf5329ac", "0149f47eabf9a20d0893e2a44e5a6323"},
	agents[5]: {"t13d1812h1_85036bcba153_375ca2c5e164", "8d9f7747675e24454cd9b7ed35c58707"},
}

// mix64 scrambles x (splitmix64's finalizer): a number for choices that
// must not draw on a log's shared random numbers.
func mix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}
