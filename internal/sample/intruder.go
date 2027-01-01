package sample

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"time"
)

// What Write adds with Scanners to the logs of the network: in the small
// hours of the last day one of the shop's own servers looks for open ports
// around it, and later sends what it found out in the names it looks up.
const (
	intruderIP   = "10.0.3.99" // leakyHost
	scanAt       = 4*time.Hour + 6*time.Minute
	scanPorts    = 60
	tunnelAt     = 5*time.Hour + 8*time.Minute
	tunnelled    = 80
	intruderInst = "i-0badc0ffee0000001"
)

// And to the WAF's: a bot that tries logins from one address after another,
// each until it is blocked, one that reads the search from many more, a
// request or two each, as three different browsers, and one that does so
// for ten minutes with a real Chrome, so that nothing but how much is asked
// for tells it from people. An office whose people all start work at nine, and
// share an address, so that the limit for a login turns some of them away. And
// a few people a rule is wrong about: they look around, and the photo they send
// of what they return is larger than it lets in.
const (
	rotatorAt    = 2*time.Hour + 20*time.Minute
	rotatorIPs   = 36
	rotatorLet   = 8 // requests of each let through, and
	rotatorStop  = 4 // ...then blocked
	readerAt     = 3*time.Hour + 10*time.Minute
	readerIPs    = 90
	driverAt     = 15*time.Hour + 25*time.Minute
	driverIPs    = 230
	driverAsks   = 460
	officeAt     = 9*time.Hour + 1*time.Minute
	officeAsks   = 72
	officeStop   = 36 // from there on, every second login is over the limit
	senderAt     = 17*time.Hour + 5*time.Minute
	senderIPs    = 7
	senderAsks   = 12 // of each, of which
	senderFirst  = 9  // ...this one, from 0, is the photo, and the next in turn it again
	firefoxAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
)

var (
	rotatorTLS = tlsPrint{"t13d1713h1_5b57614c22b0_eca864cca44a", "b32309a26951912be7dba376398abc3b"}
	readerTLS  = tlsPrint{"t13d1311h1_f57a46bbacb6_ab7e3b40a677", "3fed133de60c35724739b913924b6c24"}
)

var senderPages = []string{"/", "/account/orders", "/returns", "/returns/new", "/help/returns"}

func wafIntruders(r *rand.Rand, day time.Time) ([]time.Time, func(int) string) {
	const each = rotatorLet + rotatorStop
	const reads, drives = rotatorIPs * each, rotatorIPs*each + readerIPs*3/2 // where theirs start
	const opens = drives + driverAsks
	const sends = opens + officeAsks
	at := make([]time.Time, sends+senderIPs*senderAsks)
	for i := range at {
		switch {
		case i < reads:
			at[i] = day.Add(rotatorAt + time.Duration(i)*5*time.Second)
		case i < drives:
			at[i] = day.Add(readerAt + time.Duration(i-reads)*20*time.Second)
		case i < opens:
			at[i] = day.Add(driverAt + time.Duration(i-drives)*10*time.Minute/driverAsks)
		case i < sends:
			at[i] = day.Add(officeAt + time.Duration(i-opens)*1250*time.Millisecond)
		default:
			at[i] = day.Add(senderAt + time.Duration(i-sends)*13*time.Second)
		}
	}
	return at, func(i int) string {
		who, action, rule, ruleType := i/each, "ALLOW", "Default_Action", "REGULAR"
		labels, groups := "", ""
		q := request{verb: "POST", path: "/api/login", agent: agents[1], tls: rotatorTLS}
		if i%each >= rotatorLet {
			action, rule, ruleType = "BLOCK", "RateLimitLogin", "RATE_BASED"
		}
		switch {
		case i >= sends:
			n, k := (i-sends)/senderAsks, (i-sends)%senderAsks
			who, action, rule, ruleType = 500+n, "ALLOW", "Default_Action", "REGULAR"
			q = request{verb: "GET", path: senderPages[k%len(senderPages)], agent: agents[n%2]}
			if k == senderFirst || k == senderFirst+1 && n%2 == 0 {
				q.verb, q.path = "POST", senderPhoto
				action, rule, ruleType = "BLOCK", "AWS-AWSManagedRulesCommonRuleSet", "MANAGED_RULE_GROUP"
				labels = `,"labels":[{"name":"awswaf:managed:aws:core-rule-set:SizeRestrictions_Body"}]`
				groups = `{"ruleGroupId":"AWS#AWSManagedRulesCommonRuleSet","terminatingRule":{"ruleId":"SizeRestrictions_BODY","action":"BLOCK"},"nonTerminatingMatchingRules":[],"excludedRules":null}`
			}
		case i >= opens:
			n := i - opens
			who, action, rule, ruleType = 510, "ALLOW", "Default_Action", "REGULAR"
			agent := agents[n%5%3]
			q = request{verb: "GET", path: senderPages[n%len(senderPages)], agent: agent, tls: agentTLS[agent]}
			if n%5 > 2 { // two more Chromes, not updated yet
				q.agent, q.tls = strings.Replace(agents[1], "126.0", []string{"124.0", "125.0"}[n%5-3], 1), agentTLS[agents[1]]
			}
			if n%3 == 0 {
				q.verb, q.path = "POST", "/api/login"
				if n >= officeStop && n%2 == 0 {
					action, rule, ruleType = "BLOCK", "RateLimitLogin", "RATE_BASED"
				}
			}
		case i >= drives:
			n := i - drives
			who, action, rule, ruleType = 200+n%driverIPs, "ALLOW", "Default_Action", "REGULAR"
			q = request{verb: "GET", path: fmt.Sprintf("/api/search?q=boots&page=%d", n+1), agent: agents[1]}
		case i >= reads:
			n := i - reads
			who, action, rule, ruleType = 100+n%readerIPs, "ALLOW", "Default_Action", "REGULAR"
			q = request{verb: "GET", path: fmt.Sprintf("/api/search?q=shoes&page=%d", n+1), agent: []string{agents[1], agents[0], firefoxAgent}[n%3], tls: readerTLS}
		}
		q.client = manyIP(who)
		return wafJSON(r, at[i], q, countries[who%len(countries)], action, rule, ruleType, labels, groups, fmt.Sprintf("1-%08x-%024x", at[i].Unix(), r.Uint64()))
	}
}

// manyIP is the address of one of many, by number.
func manyIP(who int) string {
	return fmt.Sprintf("198.%d.%d.%d", 18+who/256, who%256, 1+who*37%250)
}

// intruders are the formats that have it, and the lines: when each is of,
// and what it says.
var intruders = map[string]func(r *rand.Rand, day time.Time) (stamps []time.Time, line func(i int) string){
	"waf": wafIntruders,
	"vpc": func(r *rand.Rand, day time.Time) ([]time.Time, func(int) string) {
		at := make([]time.Time, 3*scanPorts) // three servers' first ports and some more, in nine minutes
		for i := range at {
			at[i] = day.Add(scanAt + time.Duration(i)*3*time.Second)
		}
		return at, func(i int) string {
			port, action := 1+i/3*17, "REJECT"
			if i/3 == 0 {
				port, action = 443, "ACCEPT"
			}
			start := at[i].Unix() / 60 * 60
			return fmt.Sprintf("12 %s eni-0badc0ffee000000a %s 10.0.9.%d %d %d 6 1 40 %d %d %s OK %s use1-az2 %s egress - - - - - worker production - - - - - -",
				account, intruderIP, 21+i%3, 40000+r.Intn(20000), port, start, start+60, action, vpcID, intruderInst)
		}
	},
	"resolver": func(r *rand.Rand, day time.Time) ([]time.Time, func(int) string) {
		at := make([]time.Time, tunnelled)
		for i := range at {
			at[i] = day.Add(tunnelAt + time.Duration(i*15+r.Intn(10))*time.Second)
		}
		return at, func(i int) string {
			return fmt.Sprintf(`{"version":"1.100000","account_id":"%s","region":"%s","vpc_id":"%s","query_timestamp":"%s","query_name":"%016x%016x.%s.","query_type":"TXT","query_class":"IN","rcode":"NXDOMAIN","answers":[],"srcaddr":"%s","srcport":"%d","transport":"UDP","srcids":{"instance":"%s"}}`,
				account, region, vpcID, at[i].UTC().Format("2006-01-02T15:04:05.000Z"), r.Uint64(), r.Uint64(), tunnel, intruderIP, 1024+r.Intn(64512), intruderInst)
		}
	},
}

// writeIntruder writes it as one more file of a format's logs for day; ""
// for a format without.
func writeIntruder(dir, format string, r *rand.Rand, day time.Time, files int) (string, error) {
	logs := intruders[format]
	if logs == nil {
		return "", nil
	}
	stamps, line := logs(r, day)
	lay := layouts[format]
	path := filepath.Join(dir, lay.path(r, day, stamps[0], files))
	i := 0
	lay.line = func(*rand.Rand, time.Time, bool) string { i++; return line(i - 1) }
	return path, writeFile(path, lay, r, stamps, [2]time.Time{})
}
