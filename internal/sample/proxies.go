package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"time"
)

// Proxies' and a CDN's logs, of the same shop's requests: HAProxy's
// httpslog in syslog, Istio's Envoy sidecar as Kubernetes keeps it,
// Traefik's JSON from Docker, and Cloudflare's Logpush.

func init() {
	Formats = append(Formats, "haproxy", "envoy", "traefik", "cloudflare")
	layouts["haproxy"] = layout{gzip: true,
		// rsyslog's file, rotated hourly.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("haproxy", fmt.Sprintf("lb-%d", 1+i%2), "haproxy.log-"+hourly(start)+".gz")
		},
		line: haproxyLine,
	}
	layouts["envoy"] = layout{gzip: true,
		// The sidecar's container log, as the node rotates it.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("envoy", "shop-7d9f8b6c5-x2k4p", "istio-proxy", start.Format("0.log.20060102-150405")+".gz")
		},
		line: envoyLine,
	}
	layouts["traefik"] = layout{gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("traefik", "access.log-"+hourly(start)+".gz")
		},
		line: traefikLine,
	}
	layouts["cloudflare"] = layout{gzip: true,
		// Logpush to a bucket: a folder a day, a file a batch.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("cloudflare", "http_requests", start.Format("20060102"),
				fmt.Sprintf("%s_%s_%08x.log.gz", start.Format("20060102T150405Z"), start.Add(time.Hour).Format("20060102T150405Z"), r.Uint32()))
		},
		line: cloudflareLine,
	}
}

func jsonString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// haproxyLine: on the incident the failing server refuses connections
// (HAProxy's own 503 after its retries, SC) or times out (504, sH).
func haproxyLine(r *rand.Rand, ts time.Time, incident bool) string {
	return haproxyEntry(r, newRequest(r, ts, incident))
}

func haproxyEntry(r *rand.Rand, q request) string {
	tr, tw, tc, tres, server, term, status := r.Intn(3), 0, 1+r.Intn(2), 0, "web-"+q.target[strings.LastIndex(q.target, ".")+1:], "----", q.status
	retries := 0
	switch {
	case q.backend != 0:
		tres = int(q.latency * 1000)
	case q.status == 504:
		tres, term = -1, "sH--"
	case q.status == 502:
		tc, tres, term, status, retries = -1, -1, "SC--", 503, 3
	default: // HAProxy's own 503: no server free in time
		tw, tc, tres, server, term = 5000, -1, -1, "<NOSRV>", "sQ--"
	}
	ta := tr + max(tw, 0) + max(tc, 0) + max(tres, 0) + 1
	if q.status == 504 {
		ta = 30000 + tr + tc
	}
	cipher, proto := tlsFor(q.client)
	return fmt.Sprintf(`%s lb-1 haproxy[812]: %s:%d [%s] https-in~ shop/%s %d/%d/%d/%d/%d %d %d - - %s %d/%d/%d/%d/%d 0/0 {shop.example.com|%s} "%s %s HTTP/1.1" 0/0/0/0/0 shop.example.com/%s/%s`,
		q.ts.UTC().Format(time.Stamp), q.client, 1024+r.Intn(64512), q.ts.UTC().Format("02/Jan/2006:15:04:05.000"), server,
		tr, tw, tc, tres, ta, status, q.bytes, term, 40+r.Intn(20), 40+r.Intn(20), 30+r.Intn(10), 10+r.Intn(5), retries,
		haproxyHeader.Replace(q.agent), q.verb, q.path, proto, cipher)
}

// haproxyHeader writes what parts the headers in HAProxy's log as it does.
var haproxyHeader = strings.NewReplacer("{", "#7B", "|", "#7C", "}", "#7D")

// envoyLine: Istio's text format behind Kubernetes' CRI prefix. On the
// incident the failing pod resets connections (UF) or times out (UT).
func envoyLine(r *rand.Rand, ts time.Time, incident bool) string {
	return envoyEntry(r, newRequest(r, ts, incident))
}

func envoyEntry(r *rand.Rand, q request) string {
	flags, details, uhost, ust, duration := "-", "via_upstream", q.target+":8080", "-", 1
	failure := "-"
	switch {
	case q.backend != 0:
		ust = fmt.Sprint(int(q.latency * 1000))
		duration = int(q.latency*1000) + 1
	case q.status == 504:
		flags, details, duration = "UT", "response_timeout", 15000
	case q.status == 502:
		flags, details, failure = "UF,URX", "upstream_reset_before_response_started{connection_failure}", "delayed_connect_error:_111"
		q.status = 503
	default: // Envoy's own: the circuit breaker is open
		flags, details, uhost = "UO", "upstream_reset_before_response_started{overflow}", "-"
	}
	id := fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x", r.Uint32(), r.Intn(1<<16), r.Intn(1<<12), r.Intn(1<<12), r.Int63n(1<<48))
	return fmt.Sprintf(`%s stdout F [%s] "%s %s HTTP/1.1" %d %s %s - "%s" 0 %d %d %s "%s" "%s" "%s" "shop.example.com" "%s" outbound|8080||shop.shop.svc.cluster.local 10.0.9.4:40112 10.0.9.4:8080 %s:%d - default`,
		q.ts.UTC().Add(time.Duration(duration)*time.Millisecond).Format(time.RFC3339Nano), q.ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		q.verb, q.path, q.status, flags, details, failure, q.bytes, duration, ust, q.client, q.agent, id, uhost, "10.0.8.2", 30000+r.Intn(30000))
}

// traefikLine: Traefik's JSON with the user agent kept. On the incident
// the failing server's 502s and 504s are Traefik's own.
func traefikLine(r *rand.Rand, ts time.Time, incident bool) string {
	return traefikEntry(r, newRequest(r, ts, incident))
}

func traefikEntry(r *rand.Rand, q request) string {
	origin, originNS, duration := fmt.Sprintf(`"OriginStatus":%d,`, q.backend), int64(q.latency*1e9), int64(q.latency*1e9)+300000
	switch {
	case q.backend != 0:
	case q.status == 504:
		origin, originNS, duration = "", 0, 30e9
	case q.status == 502:
		origin, originNS, duration = "", 0, 2e6
	default: // the rate limit middleware
		origin, originNS, duration = "", 0, 100000
	}
	cipher, proto := tlsFor(q.client)
	tls := ""
	if proto == "TLSv1.2" || proto == "TLSv1.3" {
		tls = fmt.Sprintf(`"TLSCipher":"%s","TLSVersion":"%s",`, cipher, strings.TrimPrefix(proto, "TLSv"))
	}
	start := q.ts.UTC().Add(-time.Duration(duration))
	return fmt.Sprintf(`{"ClientAddr":"%s:%d","ClientHost":"%s","ClientUsername":"-","DownstreamContentSize":%d,"DownstreamStatus":%d,"Duration":%d,"OriginDuration":%d,%s"RequestHost":"shop.example.com","RequestMethod":"%s","RequestPath":"%s","RequestProtocol":"HTTP/2.0","RequestScheme":"https","RetryAttempts":0,"RouterName":"shop@docker","ServiceAddr":"%s:80","ServiceName":"shop@docker","ServiceURL":"http://%s:80",%s"StartUTC":"%s","entryPointName":"websecure","level":"info","msg":"","request_User-Agent":%s,"time":"%s"}`,
		q.client, 1024+r.Intn(64512), q.client, q.bytes, q.status, duration, originNS, origin, q.verb, q.path, q.target, q.target, tls,
		start.Format(time.RFC3339Nano), jsonString(q.agent), q.ts.UTC().Format(time.RFC3339))
}

var (
	colos = []string{"IAD", "FRA", "NRT", "SJC", "LHR"}
	asns  = []int{7922, 3320, 16509, 4134}
)

// A cfRule is a rule of Cloudflare's that turned a request away.
type cfRule struct{ id, name, source string }

// cloudflareLine: a Logpush http_requests entry. Static files are mostly
// cache hits; on the incident the failing origin refuses connections
// (Cloudflare's 521) or doesn't answer in 100 seconds (524).
func cloudflareLine(r *rand.Rand, ts time.Time, incident bool) string {
	return cloudflareEntry(r, newRequest(r, ts, incident))
}

func cloudflareEntry(r *rand.Rand, q request) string {
	cache, originStatus, originMS, edgeMS := "dynamic", q.backend, int(q.latency*1000), int(q.latency*1000)+8
	action, sec := "unknown", ""
	switch {
	case q.rule != nil:
		q.status, cache, originStatus, originMS, edgeMS, action = 403, "unknown", 0, 0, 1, "block"
		if q.rule.source == "rateLimit" {
			q.status = 429
		}
		sec = fmt.Sprintf(`"SecurityActions":["block"],"SecurityRuleDescription":"%s","SecurityRuleID":"%s","SecurityRuleIDs":["%s"],"SecuritySources":["%s"],`, q.rule.name, q.rule.id, q.rule.id, q.rule.source)
	case q.visitor:
	case q.backend == 0 && q.status == 504: // Cloudflare's 100 seconds ran out
		q.status, originStatus, originMS, edgeMS = 524, 0, 100000, 100005
	case q.backend == 0 && q.status == 502: // the origin refused the connection
		q.status, originStatus, originMS, edgeMS = 521, 0, 0, 40
	case q.backend == 0: // a rate limiting rule
		q.status, cache, originStatus, originMS, edgeMS, action = 429, "unknown", 0, 0, 1, "block"
		sec = `"SecurityActions":["block"],"SecurityRuleDescription":"Everything, per address","SecurityRuleID":"5d2c8a7be01f4c3f9b6e7a0d1c4f8e93","SecurityRuleIDs":["5d2c8a7be01f4c3f9b6e7a0d1c4f8e93"],"SecuritySources":["rateLimit"],`
	case q.status < 500 && (strings.HasPrefix(q.path, "/static") || r.Float64() < 0.3):
		cache, originStatus, originMS, edgeMS = "hit", 0, 0, 2
	}
	cipher, proto := tlsFor(q.client)
	start := q.ts.UTC().Add(-time.Duration(edgeMS) * time.Millisecond)
	asn, country, uri := 0, "", q.path
	if q.visitor { // who comes from one place each
		n := 0
		for _, c := range []byte(q.client) {
			n += int(c)
		}
		asn, country = asns[n%len(asns)], countries[n%len(countries)]
	} else {
		asn, country = pick(r, asns), pick(r, countries)
	}
	p, _, _ := strings.Cut(uri, "?")
	origin := `"OriginIP":"",`
	if originStatus != 0 || q.status == 521 || q.status == 524 {
		origin = fmt.Sprintf(`"OriginIP":"%s",`, "198.51.100."+q.target[strings.LastIndex(q.target, ".")+1:])
	}
	tls := tlsOf(q, mix64(uint64(q.ts.UnixNano())))
	return fmt.Sprintf(`{"CacheCacheStatus":"%s","ClientASN":%d,"ClientCountry":"%s","ClientDeviceType":"desktop","ClientIP":"%s","ClientRequestHost":"shop.example.com","ClientRequestMethod":"%s","ClientRequestPath":%s,"ClientRequestProtocol":"HTTP/2","ClientRequestScheme":"https","ClientRequestURI":%s,"ClientRequestUserAgent":%s,"ClientSSLCipher":"%s","ClientSSLProtocol":"%s","EdgeColoCode":"%s","EdgeEndTimestamp":"%s","EdgeResponseBodyBytes":%d,"EdgeResponseBytes":%d,"EdgeResponseStatus":%d,"EdgeStartTimestamp":"%s","EdgeTimeToFirstByteMs":%d,"JA3Hash":"%s","JA4":"%s",%s"OriginResponseDurationMs":%d,"OriginResponseStatus":%d,"RayID":"%016x","SecurityAction":"%s",%s"ZoneName":"example.com"}`,
		cache, asn, strings.ToLower(country), q.client, q.verb, jsonString(p), jsonString(uri), jsonString(q.agent),
		cipher, proto, pick(r, colos), q.ts.UTC().Format("2006-01-02T15:04:05.000Z"), q.bytes, q.bytes+350, q.status,
		start.Format("2006-01-02T15:04:05.000Z"), max(1, edgeMS-1), tls.ja3, tls.ja4, origin, originMS, originStatus, r.Uint64()>>1, action, sec)
}
