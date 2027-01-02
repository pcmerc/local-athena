package sample

import (
	"fmt"
	"hash/fnv"
	"math/rand"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The shop's customer portal, which writes who is signed in from where to a
// log group of its own, as text: no ID of the request, only the user, their
// address and their browser. So a request can be told whose it may be.

const (
	portalGroup  = "/app/portal"
	portalStream = "portal-1"
)

var portalUsers = []string{"ana.lopez", "ben.ward", "chloe.martin", "dev.patel", "emma.stone", "farid.haddad", "grace.kim", "hugo.silva",
	"ines.moreau", "jonas.berg", "kofi.mensah", "lena.fischer", "marta.rossi", "noor.aziz", "oscar.nilsson", "priya.nair"}

func portalLine(at time.Time, user, client, agent, more string) cwLine {
	return cwLine{at: at, group: portalGroup, stream: portalStream,
		msg: strings.TrimSuffix(fmt.Sprintf("%s\t%d:%d\t\tUser:%s\tIP Address: %s\t%s\t%s", at.Format("2006-01-02T15:04:05.000Z"), 5608, at.Second()%8+30, user, client, agent, more), "\t")}
}

// homes are the users by the address they are at, each at one of their own:
// the addresses are from all over, and nobody is in two countries an hour.
type homes map[string]string

// of is who is at client: someone new, unless it is known.
func (p homes) of(client string) string {
	if _, ok := p[client]; !ok {
		// The portalUsers' first names with each other's last ones.
		n := len(p) + len(portalUsers)
		first, _, _ := strings.Cut(portalUsers[n%len(portalUsers)], ".")
		_, last, _ := strings.Cut(portalUsers[(n+n/len(portalUsers))%len(portalUsers)], ".")
		p[client] = first + "." + last
		if n >= len(portalUsers)*len(portalUsers) {
			p[client] += fmt.Sprint(n / (len(portalUsers) * len(portalUsers)))
		}
	}
	return p[client]
}

// signedIn is what the portal logged of the user of h, a request that only
// someone who is signed in sends: that they signed in, up to half an hour
// before it, and no earlier than from. Nothing when h is no such request, or a
// program's. It draws nothing, so that the other logs stay as they were.
func signedIn(h albHit, from time.Time, people homes) []cwLine {
	if h.verb != "PUT" || h.took < 0 || !strings.HasPrefix(h.agent, "Mozilla/") {
		return nil
	}
	f := fnv.New32a()
	f.Write([]byte(h.root))
	n := f.Sum32()
	at := h.at.Add(-time.Duration(20+n%1800) * time.Second)
	if at.Before(from) {
		at = from.Add(h.at.Sub(from) / 2)
	}
	return []cwLine{portalLine(at, people.of(h.client), h.client, h.agent, "")}
}

// What the portal logs on the last day of who tries its users' passwords, and
// of a user who is in two places: at work on a computer of AWS's in Virginia,
// and minutes later at abroadIP (cloudwatch travel; with GeoIP data).
const (
	guessedUser = "hugo.silva" // guesserIP finds their password
	stuffedUser = "priya.nair" // the stuffers do, of the many they try
	awayUser    = "ana.lopez"
	awayHomeIP  = "3.88.14.77"
	awayHomeAt  = 22*time.Hour + 14*time.Minute
	wrong       = "Login failed: wrong password"
	unknown     = "Login failed: no such user"
	worked      = "Login succeeded"
)

// Two more users, whom no other log names, sign in from home every day. On the
// last one, one of them does from Sydney with another browser, hours later
// than anyone would take to fly there, and the other with a new phone
// (cloudwatch newlogins; the phone takes a week of logs to be new).
const (
	tripUser   = "sofia.lind"
	tripHomeIP = "3.88.14.90"
	tripIP     = "13.236.8.21"
	tripAgent  = "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0"
	tripAt     = 20*time.Hour + 31*time.Minute
	phoneUser  = "tom.okafor"
	phoneIP    = "3.88.14.91"
	phoneAt    = 8*time.Hour + 5*time.Minute
	usualAt    = 14*time.Hour + 5*time.Minute
)

// A third, in logs of manyFrom days or more, opens a few customers' records
// a day from home, and on the last one manyOpened within two hours
// (cloudwatch manyrecords, which takes as many days to know what is usual).
const (
	manyUser   = "rita.valdez"
	manyHomeIP = "3.88.14.92"
	manyAt     = 13*time.Hour + 10*time.Minute
	manyFrom   = 6
	manyOpened = 64
)

// manyReads are the records manyUser opens on the day: customers picked
// anywhere, and never the same one twice on a day.
func manyReads(day time.Time, last bool) (reqs []req) {
	n, pause := 4+day.YearDay()*5%4, 9*time.Minute
	if last {
		n, pause = manyOpened, 110*time.Second
	}
	for i := range n {
		reqs = append(reqs, req{at: day.Add(manyAt + time.Duration(i+1)*pause), client: manyHomeIP, verb: "GET", path: fmt.Sprintf("/customers/%d", 20500+(day.YearDay()*61+i*137)%4000), agent: agents[0], status: "200"})
	}
	return reqs
}

// signIn is a user who signs in and goes on for a while: n lines.
func signIn(at time.Time, user, client, agent string, n int) (evs []cwLine) {
	more := worked
	for i := range n {
		evs = append(evs, portalLine(at.Add(time.Duration(i)*6*time.Minute), user, client, agent, more))
		more = ""
	}
	return evs
}

// recordPath is a customer's record in the shop's portal, and recordReads are
// who opens it on a day (the opened command, and Who opened a record): the
// two users at home; and on the last day three of the office, one of them
// with a browser of their own there, the one in Sydney, the one with the new
// phone, whom it is refused, and someone who isn't signed in.
const recordPath = "/customers/20418"

func recordReads(day time.Time, last bool) (reqs []req) {
	open := func(at time.Duration, client, verb, path, agent, status string) {
		reqs = append(reqs, req{at: day.Add(at), client: client, verb: verb, path: path, agent: agent, status: status})
	}
	if !last {
		open(usualAt+7*time.Minute, tripHomeIP, "GET", recordPath, agents[1], "200")
		open(usualAt+9*time.Minute, tripHomeIP, "GET", recordPath+"/invoices", agents[1], "200")
		open(usualAt+25*time.Minute, phoneIP, "GET", recordPath, agents[1], "200")
		return reqs
	}
	for _, r := range []struct {
		after time.Duration
		n     int
		verb  string
	}{{19 * time.Minute, 0, "GET"}, {23 * time.Minute, 0, "PUT"}, {23*time.Minute + 2*time.Second, 0, "GET"}, {48 * time.Minute, 2, "GET"}, {71 * time.Minute, 3, "GET"}} {
		open(officeAt+r.after, manyIP(510), r.verb, recordPath, officeAgent(r.n), "200")
	}
	open(phoneAt+4*time.Minute, phoneIP, "GET", recordPath, agents[2], "403")
	open(11*time.Hour+52*time.Minute, "192.0.2.61", "GET", recordPath, agents[1], "302")
	for i, path := range []string{"", "/invoices", "/export.csv", "", ""} {
		open(tripAt+time.Duration(7+2*i)*time.Minute, tripIP, "GET", recordPath+path, tripAgent, "200")
	}
	return reqs
}

// writePortal writes who signed in to the portal on a day that the other logs
// say nothing of; and on the last day who tried to: an office, and the logins
// among the requests of suspicious, which are the same ones here as in the
// load balancer's log.
func writePortal(dir string, day time.Time, seq int, seed int64, days int, last bool) (string, error) {
	var evs []cwLine
	if last {
		evs = append(officeLogins(day), triedLogins(suspicious(rand.New(rand.NewSource(seed+2)), day))...)
		evs = append(evs, signIn(day.Add(awayHomeAt), awayUser, awayHomeIP, agents[0], 5)...)
		evs = append(evs, signIn(day.Add(tripAt), tripUser, tripIP, tripAgent, 4)...)
		evs = append(evs, signIn(day.Add(phoneAt), phoneUser, phoneIP, agents[2], 2)...)
	} else {
		evs = append(signIn(day.Add(usualAt), tripUser, tripHomeIP, agents[1], 4), signIn(day.Add(usualAt+17*time.Minute), phoneUser, phoneIP, agents[1], 3)...)
	}
	if days >= manyFrom {
		evs = append(evs, signIn(day.Add(manyAt), manyUser, manyHomeIP, agents[0], 3)...)
	}
	sort.SliceStable(evs, func(a, b int) bool { return evs[a].at.Before(evs[b].at) })
	start := evs[0].at.Truncate(time.Hour)
	p := filepath.Join(dir, "cloudwatch", start.Format("2006/01/02"), logformat.ChunkName(start, "portal", seq, logformat.CloudWatch))
	return p, writeCWFile(p, evs)
}

// triedLogins is what the portal says of the logins in reqs: whose each was,
// which the load balancer doesn't know, and whether it worked.
func triedLogins(reqs []req) []cwLine {
	sort.SliceStable(reqs, func(a, b int) bool { return reqs[a].at.Before(reqs[b].at) })
	var evs []cwLine
	nth := map[string]int{} // logins so far, by address
	for _, q := range reqs {
		if q.verb != "POST" || q.path != "/api/login" {
			continue
		}
		n := nth[q.client]
		nth[q.client]++
		user, more := "", worked
		if q.status != "200" {
			more = wrong
		}
		var last int
		fmt.Sscanf(q.client[strings.LastIndexByte(q.client, '.')+1:], "%d", &last)
		switch {
		case q.client == abroadIP:
			user = awayUser
		case q.client == guesserIP && q.status == "200":
			user = guessedUser
		case q.client == guesserIP:
			user = portalUsers[n%len(portalUsers)]
			if n%3 == 2 {
				user, more = []string{"admin", "test", "info", "support"}[n/3%4], unknown
			}
		case strings.HasPrefix(q.client, "203.0.113."): // the stuffers: from a list of another site's users, and one of this
			user = stuffedUser
			if n < 2 {
				user, more = fmt.Sprintf("member%d@example.com", 1000+(last*2+n)*37%9000), unknown
			}
		default:
			user = portalUsers[last%len(portalUsers)]
		}
		evs = append(evs, portalLine(q.at.Add(40*time.Millisecond), user, q.client, q.agent, more))
	}
	return evs
}

// officeLogins are those of the people of wafIntruders' office: five of them,
// from one address, each with a browser of their own. One had forgotten their
// password.
func officeLogins(day time.Time) (evs []cwLine) {
	for n := 0; n < officeAsks; n += 3 {
		if n >= officeStop && n%2 == 0 {
			continue // the limit turned it away
		}
		more := ""
		if n == 9 {
			more = wrong
		}
		evs = append(evs, portalLine(day.Add(officeAt+time.Duration(n)*1250*time.Millisecond+300*time.Millisecond), portalUsers[n%5], manyIP(510), officeAgent(n), more))
	}
	return evs
}

// officeAgent is the browser of the n-th request of the office: two of its
// people have a Chrome that isn't updated yet.
func officeAgent(n int) string {
	if n%5 > 2 {
		return strings.Replace(agents[1], "126.0", []string{"124.0", "125.0"}[n%5-3], 1)
	}
	return agents[n%5]
}
