package engine

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/abusemail"
)

// The others of a network that did what an address did, for a report on all
// of them at once, and what became of the addresses that were reported.

// AbuseNearRequest asks for the others of an address's network.
type AbuseNearRequest struct {
	Client string `json:"client"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// AbuseNeighbor is an address of a network that there is something to report
// of.
type AbuseNeighbor struct {
	Client string `json:"client"`
	// What it did, in a few words, and how much of it.
	What  string    `json:"what"`
	Count int64     `json:"count"`
	Last  time.Time `json:"last"`
	// Together: it did little alone, but the others did the same.
	Together bool `json:"together,omitempty"`
}

// AbuseOthers are the others of a network.
type AbuseOthers struct {
	// Near are those a report could be about too, and Total how many of
	// them there are.
	Near  []AbuseNeighbor `json:"near"`
	Total int             `json:"total"`
	// GotIn are those that failed to log in a few times as the others did,
	// and then got in: one of them whose guess worked, or a person who
	// mistyped. A report isn't offered on them, but they are to be looked at.
	GotIn []string `json:"got_in,omitempty"`
}

// maxNear and maxGotIn are how many of them are told of.
const maxNear, maxGotIn = 100, 20

// AbuseNet is the network an address counts as part of where nobody is asked
// who holds it: its /24, or for IPv6 its /48.
func AbuseNet(client string) (netip.Prefix, bool) { return parseNetwork(clientNetwork(client)) }

// AbuseNear finds the other addresses in nets that a report could be about,
// those that did most first: not those on the allowlist, nor a search
// engine's own crawlers.
func (e *Engine) AbuseNear(ctx context.Context, req AbuseNearRequest, nets []netip.Prefix) (*AbuseOthers, error) {
	addr, err := e.abuseClient(req.Client)
	if err != nil {
		return nil, err
	}
	rng, err := abuseRange(req.From, req.To)
	if err != nil {
		return nil, err
	}
	out := &AbuseOthers{Near: []AbuseNeighbor{}}
	if len(nets) == 0 {
		return out, nil
	}
	g, err := e.abuseGather(ctx, abuseScope{nets: nets, rng: rng})
	if err != nil {
		return nil, err
	}
	for _, a := range g.by {
		a.settle()
	}
	abuseTogether(g.by)
	list, listErr := e.allowList()
	look, ranges := e.allowLookup(), e.ranges()
	for _, a := range g.by {
		if len(a.kinds) == 0 && !a.luck || listErr == nil && list != nil && list.Covers(a.client, look) > 0 || ranges != nil && ranges.Crawler(a.client) != "" {
			continue
		}
		if a.luck {
			out.GotIn = append(out.GotIn, a.client)
		}
		if a.client == addr || len(a.kinds) == 0 {
			continue
		}
		what, n, last := briefly(a.kinds)
		out.Near = append(out.Near, AbuseNeighbor{Client: a.client, What: what, Count: n, Last: last, Together: a.together})
	}
	order := func(x, y string) int {
		a, _ := netip.ParseAddr(x)
		b, _ := netip.ParseAddr(y)
		return a.Compare(b)
	}
	slices.SortFunc(out.Near, func(x, y AbuseNeighbor) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), order(x.Client, y.Client))
	})
	slices.SortFunc(out.GotIn, order)
	out.Total = len(out.Near)
	out.Near, out.GotIn = out.Near[:min(out.Total, maxNear)], out.GotIn[:min(len(out.GotIn), maxGotIn)]
	return out, nil
}

// Look says what to do about those that got in, or "".
func (o *AbuseOthers) Look() string {
	switch n := len(o.GotIn); {
	case n == 0:
		return ""
	case n == 1:
		return "Look into " + o.GotIn[0] + " yourself: it failed to log in as others of the network did, and then got in. It can be one of them whose guess worked, or a person who mistyped, so a report on it isn't offered."
	default:
		return "Look into these yourself: " + strings.Join(o.GotIn, ", ") + ". They failed to log in as others of the network did, and then got in. Each can be one of them whose guess worked, or a person who mistyped, so a report on them isn't offered."
	}
}

// briefly is what kinds are in a few words, how many there are in all, and
// when the last was.
func briefly(kinds map[string]*abusemail.Kind) (what string, n int64, last time.Time) {
	var all []abusemail.Kind
	for _, k := range kinds {
		x := *k
		if strings.HasPrefix(x.Key, "finding") {
			x.Key = "finding"
		}
		all = append(all, x)
		n += x.Count
		if x.Last.After(last) {
			last = x.Last
		}
	}
	return abusemail.Brief(all), n, last
}

// AbuseSent is a report that was sent, as the timeline has it.
type AbuseSent struct {
	ID    string    `json:"id"`
	At    time.Time `json:"at"`
	By    string    `json:"by,omitempty"`
	To    string    `json:"to,omitempty"`
	Label string    `json:"label"`
	// Clients are what it was about.
	Clients []AbuseAfter `json:"clients"`
}

// AbuseAfter is what an address did since it was reported.
type AbuseAfter struct {
	Client string `json:"client"`
	// State is "back" if it did more of what it was reported for, or the
	// like; "seen" if it only sent other requests; "quiet" if it sent
	// nothing; and "unknown" if the logs end before the report.
	State    string     `json:"state"`
	What     string     `json:"what,omitempty"`
	Requests int64      `json:"requests,omitempty"`
	Last     *time.Time `json:"last,omitempty"`
}

// The states of AbuseAfter.
const (
	AbuseBack    = "back"
	AbuseSeen    = "seen"
	AbuseQuiet   = "quiet"
	AbuseUnknown = "unknown"
)

// maxAbuseSent is how many reports are listed, the newest ones.
const maxAbuseSent = 200

// AbuseSentList lists the reports that were noted, the newest first, with
// what each address did since, and says up to when there are logs.
func (e *Engine) AbuseSentList(ctx context.Context) ([]AbuseSent, time.Time, error) {
	var evs []Event
	e.evMu.RLock()
	for _, ev := range e.uiEvents {
		if ev.Reported != "" {
			evs = append(evs, ev)
		}
	}
	e.evMu.RUnlock()
	slices.SortStableFunc(evs, func(x, y Event) int { return y.t.Compare(x.t) })
	out := []AbuseSent{}
	var newest time.Time
	var s abuseScope
	hidden := e.hide.Load().Addresses()
	if len(evs) > 0 && !hidden {
		for _, t := range e.abuseTables() {
			var last *time.Time
			if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&last); err != nil {
				if ctx.Err() != nil {
					return nil, newest, ErrCancelled
				}
				return nil, newest, err
			}
			if last != nil && last.After(newest) {
				newest = last.UTC()
			}
		}
	}
	for _, ev := range evs[:min(len(evs), maxAbuseSent)] {
		r := AbuseSent{ID: ev.ID, At: ev.t, By: ev.Author, To: ev.ReportedTo, Label: ev.Label}
		for _, addr := range strings.Fields(ev.Reported) {
			a := AbuseAfter{Client: addr, State: AbuseUnknown}
			if newest.After(ev.t) {
				a.State = AbuseQuiet
				s.since = append(s.since, abuseSince{id: ev.ID + " " + addr, addr: addr, at: ev.t})
			}
			r.Clients = append(r.Clients, a)
		}
		out = append(out, r)
	}
	if len(s.since) == 0 {
		return out, newest, nil
	}
	g, err := e.abuseGather(ctx, s)
	if err != nil {
		return nil, newest, err
	}
	for i := range out {
		for j := range out[i].Clients {
			c := &out[i].Clients[j]
			a := g.by[out[i].ID+" "+c.Client]
			if a == nil {
				continue
			}
			// Whatever it does now counts, however little.
			for key := range a.low {
				if k := a.little(key); k != nil {
					addKind(a.kinds, k)
				}
			}
			last := a.last
			if len(a.kinds) > 0 {
				var at time.Time
				if c.What, _, at = briefly(a.kinds); at.After(last) {
					last = at
				}
				c.State = AbuseBack
			} else if a.all > 0 {
				c.State = AbuseSeen
			}
			if c.Requests = a.all; !last.IsZero() {
				c.Last = &last
			}
		}
	}
	return out, newest, nil
}
