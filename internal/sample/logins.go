package sample

import (
	"fmt"
	"hash/fnv"
	"path/filepath"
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

// signedIn is what the portal logged of the user of h, a request that only
// someone who is signed in sends: that they signed in, up to half an hour
// before it, and no earlier than from. Nothing when h is no such request, or a
// program's. It draws nothing, so that the other logs stay as they were.
func signedIn(h albHit, from time.Time) []cwLine {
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
	return []cwLine{portalLine(at, portalUsers[n/1800%uint32(len(portalUsers))], h.client, h.agent, "")}
}

// writeOfficeLogins writes that the people of wafIntruders' office signed in:
// five of them, from one address, each with a browser of their own. One had
// forgotten their password.
func writeOfficeLogins(dir string, day time.Time, seq int) (string, error) {
	var evs []cwLine
	for n := 0; n < officeAsks; n += 3 {
		if n >= officeStop && n%2 == 0 {
			continue // the limit turned it away
		}
		more := ""
		if n == 9 {
			more = "Login failed: wrong password"
		}
		evs = append(evs, portalLine(day.Add(officeAt+time.Duration(n)*1250*time.Millisecond+300*time.Millisecond), portalUsers[n%5], manyIP(510), officeAgent(n), more))
	}
	start := day.Add(officeAt).Truncate(time.Hour)
	p := filepath.Join(dir, "cloudwatch", start.Format("2006/01/02"), logformat.ChunkName(start, "portal", seq, logformat.CloudWatch))
	return p, writeCWFile(p, evs)
}

// officeAgent is the browser of the n-th request of the office: two of its
// people have a Chrome that isn't updated yet.
func officeAgent(n int) string {
	if n%5 > 2 {
		return strings.Replace(agents[1], "126.0", []string{"124.0", "125.0"}[n%5-3], 1)
	}
	return agents[n%5]
}
