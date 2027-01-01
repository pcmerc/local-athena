package engine

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Blocking a network: addresses that act together (groups.go) each do too
// little to be on a block list, and once those are blocked the next ones of
// the network take over. So the files can be for all of it. It can be an
// office or a clinic too, or a mobile carrier's, so who else in it visits is
// told first, over all of the logs, and one that has an address on the
// allowlist or a search engine's crawler in it is never blocked whole.

const (
	// maxNetworkClients is how many of its addresses are listed; the
	// evidence has all of them.
	maxNetworkClients = 200
	// A network with more addresses than one of these is no group.
	netBits4, netBits6 = 16, 32
	suspectAlone       = "suspicious alone"
)

// BlockedNetwork is who is in a network that is to be blocked.
type BlockedNetwork struct {
	Network string `json:"network"`
	// Whole says that the files are for all of it, and WhyNot why they
	// can't be; without it, they are for those that acted together.
	Whole  bool   `json:"whole"`
	WhyNot string `json:"why_not,omitempty"`
	// Acting is how many acted together or are suspicious alone, Others how
	// many others of it were seen, from Since on, and Requests of those.
	Acting   int    `json:"acting"`
	Others   int    `json:"others"`
	Requests int64  `json:"requests"`
	Since    string `json:"since"`
	// Clients are the first of them, those that acted first.
	Clients []NetworkClient `json:"clients"`
}

// NetworkClient is an address of the network.
type NetworkClient struct {
	Client string `json:"client"`
	// What it did in the range, in fixed words; "" for one that did
	// nothing of that kind there: elsewhere it may have.
	What string `json:"what"`
	// Why is what the suspicious clients' panel says of it, paths and all.
	Why string `json:"why,omitempty"`
	// Requests are all it sent in all of the logs, and Answered those that
	// got a 2xx or a 3xx.
	Requests int64     `json:"requests"`
	Answered int64     `json:"answered"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

// networkToBlock reads the network that is asked for.
func networkToBlock(s string) (netip.Prefix, error) {
	p, ok := parseNetwork(s)
	if !ok {
		return p, errors.New("give a network such as 198.51.100.0/24")
	}
	least := netBits4
	if p.Addr().Is6() {
		least = netBits6
	}
	if _, why := blockAddress(p.Addr().String(), "your own, so find out who it is rather than block it"); why != "" {
		return p, fmt.Errorf("%s can't be blocked: %s", p, why)
	}
	if p.Bits() < least {
		return p, fmt.Errorf("%s is more than a network that acts together: give one of /%d or smaller", p, least)
	}
	return p, nil
}

// blockNetwork makes the files to block a network with, or those in it that
// acted together, and says who else there is.
func (e *Engine) blockNetwork(ctx context.Context, sc *dashScope, req BlocklistRequest, to, scope string) (*Blocklist, error) {
	if sc.spec == nil {
		return nil, errors.New("a network is blocked for what its addresses did in HTTP logs: pick one of those tables")
	}
	if e.hide.Load().Addresses() {
		return nil, errors.New("the addresses in these logs are hidden (--hide-paths), so who is in a network can't be told")
	}
	network, err := networkToBlock(req.Network)
	if err != nil {
		return nil, err
	}
	allow, err := e.blockAllow()
	if err != nil {
		return nil, err
	}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}
	inIt := func(client string) (netip.Addr, bool) {
		a, err := netip.ParseAddr(client)
		return a.Unmap(), err == nil && network.Contains(a.Unmap())
	}

	// What they did: together, and alone.
	did, whys := map[netip.Addr][]string{}, map[netip.Addr]string{}
	tell := func(client, what string) {
		if a, ok := inIt(client); ok && !slices.Contains(did[a], what) {
			did[a] = append(did[a], what)
		}
	}
	if err := e.eachRow(ctx, e.inScope(sc, groupMembersSQL(e.loginSQL(sc.tbl), e.takingOpts(sc.tbl, allow))), nil, func(text func(string) string, _ func(string) int64) {
		tell(text("client_ip"), text("what"))
	}); err != nil {
		return nil, fail(err)
	}
	res, clientCol, err := e.allSuspects(ctx, sc, allow)
	if err != nil {
		return nil, fail(err)
	}
	whyCol := slices.Index(res.Columns, "why")
	for _, r := range res.Rows {
		client := TextValue(r[clientCol], res.Types[clientCol])
		tell(client, suspectAlone)
		if a, ok := inIt(client); ok && whyCol >= 0 {
			whys[a] = TextValue(r[whyCol], res.Types[whyCol])
		}
	}

	seen, since, err := e.networkClients(ctx, network)
	if err != nil {
		return nil, fail(err)
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("nobody from %s is in the logs", network)
	}
	n := &BlockedNetwork{Network: network.String(), Since: since.Format(time.RFC3339), Clients: []NetworkClient{}}
	var all []NetworkClient
	for a, c := range seen {
		c.Why = whys[a]
		if c.What = strings.Join(did[a], ", "); c.What != "" {
			n.Acting++
		} else {
			n.Others++
			n.Requests += c.Requests
		}
		all = append(all, *c)
	}
	slices.SortFunc(all, func(x, y NetworkClient) int {
		a, _ := netip.ParseAddr(x.Client)
		b, _ := netip.ParseAddr(y.Client)
		return cmp.Or(cmp.Compare(b2i(x.What == ""), b2i(y.What == "")), cmp.Compare(y.Requests, x.Requests), a.Compare(b))
	})
	n.Clients = append(n.Clients, all[:min(len(all), maxNetworkClients)]...)

	b := newBlocklist(to)
	b.Table, b.From, b.To, b.Network, b.Suspects = sc.tbl.name, sc.from.Format(time.RFC3339), sc.to.Format(time.RFC3339), n, n.Acting
	m := e.blockMaker(b, allow, ownOf(to))
	n.WhyNot = e.knownIn(network, all, m)
	n.Whole = n.WhyNot == "" && (req.Whole == nil && n.Others == 0 || req.Whole != nil && *req.Whole)
	if req.Whole != nil && *req.Whole && n.WhyNot != "" {
		return nil, fmt.Errorf("%s can't be blocked whole: %s", network, n.WhyNot)
	}
	if err := m.head("client_ip", "acted_together", "what", "why", "requests", "answered", "first_seen", "last_seen"); err != nil {
		return nil, err
	}
	if n.Whole {
		m.addNetwork(network)
	}
	for _, c := range all {
		row := []string{c.Client, map[bool]string{true: "yes", false: "no"}[c.What != ""], c.What, c.Why, strconv.FormatInt(c.Requests, 10), strconv.FormatInt(c.Answered, 10),
			c.First.Format(time.RFC3339), c.Last.Format(time.RFC3339)}
		switch {
		case n.Whole:
			err = m.write(append([]string{network.String(), "yes"}, row...))
		case c.What != "" && len(b.IPv4)+len(b.IPv6) == MaxBlocklist:
			b.More = true
			err = m.write(append([]string{"", "no: more than a block list holds"}, row...))
		case c.What != "":
			_, err = m.add(c.Client, true, row...)
		default:
			err = m.write(append([]string{"", "no: it did nothing of that kind in this table and range"}, row...))
		}
		if err != nil {
			return nil, err
		}
	}
	w := blockWords{
		evidence: "local-athena-network.csv",
		what:     "Evidence: every address of the network in the logs, what those that acted together did, and how often the others came",
		scope:    scope,
		desc:     blockDescription("Those of "+network.String()+" that acted together", b.Table, sc.from, sc.to),
		who:      "the addresses of " + network.String() + " that acted together",
		from:     "from " + blockRange(b.Table, sc.from, sc.to),
		warn: `an address can be
# somebody else's after a while, and a shared one (a NAT, a mobile carrier)
# has others behind it.`,
	}
	if n.Whole {
		w.desc, w.who = blockDescription("Network "+network.String()+", some of which acted together,", b.Table, sc.from, sc.to), "the network "+network.String()
		w.warn = fmt.Sprintf(`this blocks everybody in the
# network, %s that did nothing here among them.`, counted(int64(n.Others), "address", "addresses"))
	}
	return b, m.files(w)
}

// addNetwork puts all of a network on the list.
func (m *blockMaker) addNetwork(p netip.Prefix) {
	if p.Addr().Is6() {
		m.b.IPv6 = append(m.b.IPv6, p.String())
	} else {
		m.b.IPv4 = append(m.b.IPv4, p.String())
	}
}

// knownIn says why a network can't be blocked whole: somebody on the
// allowlist is in it, or a known crawler. "" if nobody is.
func (e *Engine) knownIn(network netip.Prefix, seen []NetworkClient, m *blockMaker) string {
	if m.allow != nil {
		for _, x := range m.allow.Entries {
			if x.Prefix.IsValid() && x.Prefix.Overlaps(network) {
				return fmt.Sprintf("the allowlist has %s (line %d)", x.Prefix, x.Line)
			}
		}
	}
	// By the owner of its network, say.
	for _, c := range append([]NetworkClient{{Client: network.Addr().String()}}, seen...) {
		if line := m.allow.Covers(c.Client, m.lookup); line > 0 {
			return fmt.Sprintf("the allowlist covers %s (line %d)", c.Client, line)
		}
	}
	if who := e.ranges().CrawlerIn(network); who != "" {
		return who + "'s crawler has addresses in it"
	}
	return ""
}

// networkClients are the addresses of a network in all of the logs of
// requests, and when those start. A request that is in the logs of AWS WAF
// too counts once.
func (e *Engine) networkClients(ctx context.Context, network netip.Prefix) (map[netip.Addr]*NetworkClient, time.Time, error) {
	seen := map[netip.Addr]*NetworkClient{}
	var since time.Time
	for _, t := range e.tablesNow() {
		d := t.format.Dash
		if d == nil {
			continue
		}
		var from sql.NullTime
		if err := e.db.QueryRowContext(ctx, "SELECT min(time) FROM "+t.name).Scan(&from); err != nil {
			return nil, since, err
		}
		if from.Valid && (since.IsZero() || from.Time.Before(since)) {
			since = from.Time.UTC()
		}
		q := "SELECT CAST(" + d.Client + " AS VARCHAR), count(*), count(*) FILTER (WHERE " + d.Status + " BETWEEN 200 AND 399), min(time), max(time)\nFROM " + t.name +
			"\nWHERE time IS NOT NULL AND " + clientWhere(t.name, d.Client, network.String(), quote) + "\nGROUP BY 1"
		if err := e.eachWho(ctx, q, func(rows *sql.Rows) error {
			var c NetworkClient
			if err := rows.Scan(&c.Client, &c.Requests, &c.Answered, &c.First, &c.Last); err != nil {
				return err
			}
			a, err := netip.ParseAddr(c.Client)
			if err != nil {
				return nil
			}
			a, c.First, c.Last = a.Unmap(), c.First.UTC(), c.Last.UTC()
			c.Client = a.String()
			if o := seen[a]; o != nil {
				c.Requests, c.Answered, c.Last = c.Requests+o.Requests, c.Answered+o.Answered, later(c.Last, o.Last)
				if o.First.Before(c.First) {
					c.First = o.First
				}
			}
			seen[a] = &c
			return nil
		}); err != nil {
			return nil, since, err
		}
	}
	return seen, since, nil
}
