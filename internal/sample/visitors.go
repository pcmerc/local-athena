package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What Write adds with Scanners to the logs of nginx, of the proxies and of
// Cloudflare: the same suspicious clients that it adds to the ALB's, as all of
// them are in front of the same shop.

// visitors are the formats that have them, and how each writes a request.
var visitors = map[string]func(r *rand.Rand, q request) string{
	"web": webEntry, "haproxy": haproxyEntry, "envoy": envoyEntry, "traefik": traefikEntry, "cloudflare": cloudflareEntry,
}

// Of what the clients send, Cloudflare's managed rules stop some, and the
// first also what the senders of wafIntruders send, who did nothing wrong.
var (
	cfLarge   = &cfRule{"2b5d06e34a814a889bee9a0699702280", "Anomaly:Body - Large", "firewallManaged"}
	cfLogins  = &cfRule{"c91b2f6de0a7480d8a35b41f7e6a2d90", "Logins, per address", "rateLimit"}
	cfManaged = map[string]*cfRule{
		"union+all+select": {"8166da327a614849bfa29317e7907480", "SQLi - UNION", "firewallManaged"},
		"%3Cscript%3E":     {"882b37d6bd5f4bf2a3cdb374d503ded0", "XSS - Script Tag", "firewallManaged"},
		"etc%2Fpasswd":     {"5ac1ea5e4e0e42e4a1e2b9a5f0a8f6bb", "Common Payloads for Path Traversal", "firewallManaged"},
	}
)

// A visit is a request, and for Cloudflare's logs how its client opened the
// connection, where not as its user agent's would, and the rule that stopped
// it.
type visit struct {
	req
	tls  tlsPrint
	rule *cfRule
}

// writeVisitors writes them as one more file of a format's logs for day: all
// of them on the last day, and those that came by earlier on the others.
func writeVisitors(dir, format string, r *rand.Rand, day time.Time, files int, last bool) (string, error) {
	var plain []req
	var reqs []visit
	if last {
		plain = suspicious(r, day)
		if format == "cloudflare" {
			plain, reqs = append(plain, senders(day)...), movers(day)
		}
	} else {
		plain = earlier(r, day)
	}
	for _, q := range plain {
		if q.class == "" { // how a request was written is only in the ALB's logs
			reqs = append(reqs, visit{req: q})
		}
	}
	slices.SortStableFunc(reqs, func(a, b visit) int { return a.at.Compare(b.at) })
	stamps := make([]time.Time, len(reqs))
	for i, q := range reqs {
		stamps[i] = q.at
	}
	lay, entry, i := layouts[format], visitors[format], 0
	path := filepath.Join(dir, lay.path(r, day, stamps[0], files))
	lay.line = func(r *rand.Rand, ts time.Time, _ bool) string {
		x := reqs[i]
		i++
		status, _ := strconv.Atoi(x.status)
		q := request{ts: ts, client: x.client, verb: x.verb, path: x.path, agent: x.agent, status: status, backend: status,
			latency: 0.002 + r.Float64()*0.02, target: pick(r, targetsAt(ts)), bytes: 200 + r.Intn(2000), visitor: true, tls: x.tls, rule: x.rule}
		if x.sent > 0 {
			q.bytes = x.sent
		}
		if x.path == senderPhoto {
			q.rule = cfLarge
		}
		for part, rule := range cfManaged {
			if strings.Contains(x.path, part) {
				q.rule = rule
			}
		}
		return entry(r, q)
	}
	return path, writeFile(path, lay, r, stamps, [2]time.Time{})
}

// movers are the two bots of wafIntruders that change address, which only
// the logs with TLS fingerprints can tell of.
func movers(day time.Time) (reqs []visit) {
	for i := range rotatorIPs * (rotatorLet + rotatorStop) {
		n, k := i/(rotatorLet+rotatorStop), i%(rotatorLet+rotatorStop)
		q := visit{req: req{at: day.Add(rotatorAt + time.Duration(i)*5*time.Second), client: manyIP(n), verb: "POST", path: "/api/login", agent: agents[1], status: "401"}, tls: rotatorTLS}
		if k >= rotatorLet {
			q.rule = cfLogins
		}
		reqs = append(reqs, q)
	}
	for n := range readerIPs * 3 / 2 {
		reqs = append(reqs, visit{req: req{at: day.Add(readerAt + time.Duration(n)*20*time.Second), client: manyIP(100 + n%readerIPs), verb: "GET", path: fmt.Sprintf("/api/search?q=shoes&page=%d", n+1),
			agent: []string{agents[1], agents[0], firefoxAgent}[n%3], status: "200"}, tls: readerTLS})
	}
	return reqs
}

// senderPhoto is where the senders send the photo that is too large.
const senderPhoto = "/returns/photo"

// senders are the requests of the people of wafIntruders a rule is wrong about.
func senders(day time.Time) (reqs []req) {
	for i := range senderIPs * senderAsks {
		n, k := i/senderAsks, i%senderAsks
		q := req{at: day.Add(senderAt + time.Duration(i)*13*time.Second), client: manyIP(500 + n), verb: "GET", path: senderPages[k%len(senderPages)], agent: agents[n%2], status: "200"}
		if k == senderFirst || k == senderFirst+1 && n%2 == 0 {
			q.verb, q.path = "POST", senderPhoto
		}
		reqs = append(reqs, q)
	}
	return reqs
}
