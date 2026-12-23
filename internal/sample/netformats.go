package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"time"
)

// CloudFront real-time logs, Route 53 Resolver query logs and AWS Network
// Firewall logs. On the incident, the real-time logs show it as the
// standard ones do, an instance starts sending data out over DNS (long
// names under one domain, most of them NXDOMAIN) and the firewall blocks
// the same instance's calls home.

const (
	vpcID     = "vpc-0a1b2c3d4e5f6a7b8"
	tunnel    = "exfil.example.net" // the domain the incident's instance tunnels through
	leakyHost = "10.0.3.99"         // and that instance's address
)

var lookups = []struct{ name, kind, answer string }{
	{"api.example.com", "A", "203.0.113.10"}, {"db.internal.example.com", "A", "10.0.4.12"},
	{"s3.us-east-1.amazonaws.com", "A", "52.216.0.10"}, {"sqs.us-east-1.amazonaws.com", "A", "52.94.0.20"},
	{"example.com", "MX", "10 mail.example.com."}, {"auth.example.com", "CNAME", "auth.example.com.cdn.example.net."},
	{"metrics.internal.example.com", "AAAA", "fd00::12"},
}

var instances = []string{"i-0a1b2c3d4e5f6a7b1", "i-0a1b2c3d4e5f6a7b2", "i-0a1b2c3d4e5f6a7b3"}

func init() {
	Formats = append(Formats, "cloudfront-realtime", "resolver", "netfw")
	layouts["cloudfront-realtime"] = layout{gzip: true,
		// What Firehose writes to S3 from the real-time logs' stream.
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join("cloudfront-realtime", start.Format("2006/01/02/15"),
				fmt.Sprintf("cf-realtime-1-%s-%08x-%04x-%04x-%04x-%012x.gz", start.Format("2006-01-02-15-04-05"),
					r.Uint32(), r.Intn(1<<16), r.Intn(1<<16), r.Intn(1<<16), r.Int63n(1<<48)))
		},
		line: cfRealtimeLine,
	}
	layouts["resolver"] = layout{gzip: true,
		path: func(r *rand.Rand, day, start time.Time, i int) string {
			return filepath.Join(dayDirs(filepath.Join("AWSLogs", account, "vpcdnsquerylogs", vpcID), day),
				fmt.Sprintf("%s_vpcdnsquerylogs_%s_%s_%08x.log.gz", account, vpcID, start.Format("20060102T1504Z"), r.Uint32()))
		},
		line: resolverLine,
	}
	// Flow logs and alert logs, in files of their own as AWS writes them.
	layouts["netfw"] = layout{gzip: true, kinds: 2,
		path: func(r *rand.Rand, day, start time.Time, k int) string {
			kind := []string{"flow", "alert"}[k]
			return filepath.Join("AWSLogs", account, "network-firewall", kind, start.Format("2006/01/02/15"),
				fmt.Sprintf("%s_network-firewall_%s_%s_%08x.log.gz", account, kind, start.Format("200601021504"), r.Uint32()))
		},
		lineAt: func(k int) func(r *rand.Rand, ts time.Time, incident bool) string {
			if k == 1 {
				return netfwAlertLine
			}
			return netfwFlowLine
		},
	}
}

// cfRealtimeLine is a request with every field, in AWS's order.
func cfRealtimeLine(r *rand.Rand, ts time.Time, incident bool) string {
	q := newRequest(r, ts, incident)
	result, detail, taken, fbl, lbl := "Miss", "Miss", 0.0, "-", "-"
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
		fbl, lbl = fmt.Sprintf("%.3f", q.latency*0.8), fmt.Sprintf("%.3f", q.latency)
	}
	_, query, _ := strings.Cut(q.path, "?")
	cipher, proto := tlsFor(q.client)
	behavior := "*"
	if strings.HasPrefix(q.path, "/api/") {
		behavior = "/api/*"
	}
	return strings.Join([]string{
		fmt.Sprintf("%d.%03d", q.ts.Unix(), q.ts.Nanosecond()/1e6), q.client, fmt.Sprintf("%.3f", taken*0.9), fmt.Sprint(q.status),
		fmt.Sprint(q.bytes), q.verb, "https", "shop.example.com", q.path, fmt.Sprint(100 + r.Intn(900)), pick(r, edges),
		fmt.Sprintf("%016x%016x==", r.Uint64(), r.Uint64()), "d111111abcdef8.cloudfront.net", fmt.Sprintf("%.3f", taken),
		"HTTP/2.0", "IPv4", strings.ReplaceAll(q.agent, " ", "%20"), "-", "-", dash(query), result, "-", proto, cipher, result,
		"-", "-", "application/json", fmt.Sprint(q.bytes - 150), "-", "-", fmt.Sprint(1024 + r.Intn(64512)), detail,
		pick(r, countries), "gzip", "*/*", behavior, "-", "-", fmt.Sprint(6 + r.Intn(8)), fbl, lbl, pick(r, []string{"16509", "7922", "3320"}),
	}, "\t")
}

func resolverLine(r *rand.Rand, ts time.Time, incident bool) string {
	l := pick(r, lookups)
	name, kind, rcode, answers := l.name, l.kind, "NOERROR", fmt.Sprintf(`[{"Rdata":%q,"Type":%q,"Class":"IN"}]`, l.answer, l.kind)
	src := fmt.Sprintf("10.0.%d.%d", 1+r.Intn(3), 10+r.Intn(60))
	inst := pick(r, instances)
	firewall, through := "", ""
	switch x := r.Float64(); {
	case incident && x < 0.5:
		// Data out over DNS: a new, long name a query, under one domain.
		name, kind, rcode, answers = fmt.Sprintf("%016x%016x.%s", r.Uint64(), r.Uint64(), tunnel), "TXT", "NXDOMAIN", "[]"
		src, inst = leakyHost, "i-0badc0ffee0000001"
	case incident && x < 0.55:
		name, kind, rcode, answers = "c2."+tunnel, "A", "NOERROR", "[]"
		src, inst = leakyHost, "i-0badc0ffee0000001"
		firewall = `,"firewall_rule_group_id":"rslvr-frg-0123456789abcdef","firewall_rule_action":"BLOCK","firewall_domain_list_id":"rslvr-fdl-0123456789abcdef"`
	case x < 0.03:
		name, rcode, answers = "old-service.internal.example.com", "NXDOMAIN", "[]"
	case x < 0.04:
		rcode, answers = "SERVFAIL", "[]"
	case x < 0.1: // the office's names, asked of its own DNS through an endpoint
		name, kind, answers = "erp.corp.example.net", "A", `[{"Rdata":"192.168.8.20","Type":"A","Class":"IN"}]`
		through = fmt.Sprintf(`,"resolver_endpoint":"rslvr-out-0123456789abcdef0","resolver_network_interface":"rni-0123456789abcdef%d"`, int(x*1000)%2)
	}
	return fmt.Sprintf(`{"version":"1.100000","account_id":"%s","region":"%s","vpc_id":"%s","query_timestamp":"%s","query_name":"%s.","query_type":"%s","query_class":"IN","rcode":"%s","answers":%s,"srcaddr":"%s","srcport":"%d","transport":"UDP","srcids":{"instance":"%s"%s}%s}`,
		account, region, vpcID, ts.UTC().Format("2006-01-02T15:04:05.000Z"), name, kind, rcode, answers, src, 1024+r.Intn(64512), inst, through, firewall)
}

func netfwEvent(r *rand.Rand, ts time.Time, body string) string {
	return fmt.Sprintf(`{"firewall_name":"demo-firewall","availability_zone":"%sa","event_timestamp":"%d","event":{"timestamp":"%s","flow_id":%d,%s}}`,
		region, ts.Unix(), ts.UTC().Format("2006-01-02T15:04:05.000000+0000"), r.Int63n(1<<52), body)
}

func netfwFlowLine(r *rand.Rand, ts time.Time, incident bool) string {
	src, dst, port, app := pick(r, targetsAt(ts)), fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254)), 443, "tls"
	switch x := r.Float64(); {
	case x < 0.1:
		dst, port, app = "10.0.4.12", 5432, "failed"
	case x < 0.15:
		port, app = 80, "http"
	}
	pkts := 2 + r.Intn(400)
	return netfwEvent(r, ts, fmt.Sprintf(`"event_type":"netflow","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":%d,"proto":"TCP","app_proto":"%s","netflow":{"pkts":%d,"bytes":%d,"start":"%s","end":"%s","age":%d,"min_ttl":63,"max_ttl":64}`,
		src, 1024+r.Intn(64512), dst, port, app, pkts, pkts*(60+r.Intn(1400)),
		ts.Add(-time.Minute).UTC().Format("2006-01-02T15:04:05.000000+0000"), ts.UTC().Format("2006-01-02T15:04:05.000000+0000"), 60))
}

func netfwAlertLine(r *rand.Rand, ts time.Time, incident bool) string {
	src, dst, sni := pick(r, targetsAt(ts)), fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(223), r.Intn(256), r.Intn(256), 1+r.Intn(254)), "updates.example.org"
	sid, sig, action, sev := 1000001, "allow updates.example.org", "allowed", 3
	switch x := r.Float64(); {
	case incident && x < 0.6:
		src, sni, sid, sig, action, sev = leakyHost, "c2."+tunnel, 1000100, "block known command and control", "blocked", 1
	case x < 0.2:
		sni, sid, sig, action, sev = "pastebin.example", 1000050, "block paste sites", "blocked", 2
	}
	return netfwEvent(r, ts, fmt.Sprintf(`"event_type":"alert","src_ip":"%s","src_port":%d,"dest_ip":"%s","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"action":"%s","signature_id":%d,"rev":1,"signature":"%s","category":"","severity":%d},"tls":{"sni":"%s"}`,
		src, 1024+r.Intn(64512), dst, action, sid, sig, sev, sni))
}
