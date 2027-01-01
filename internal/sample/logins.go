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

// writePortal writes who signed in to the portal, and tried to, on the last
// day: an office, and the logins among the requests of suspicious, which are
// the same ones here as in the load balancer's log.
func writePortal(dir string, day time.Time, seq int, seed int64) (string, error) {
	evs := append(officeLogins(day), triedLogins(suspicious(rand.New(rand.NewSource(seed+2)), day))...)
	for i := range 5 {
		more := ""
		if i == 0 {
			more = worked
		}
		evs = append(evs, portalLine(day.Add(awayHomeAt+time.Duration(i)*6*time.Minute), awayUser, awayHomeIP, agents[0], more))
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
