package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Taking addresses off a block list. One changes hands: what attacked last
// year can be somebody's home now. So, of the addresses on a list in AWS,
// those that these logs haven't seen for some days can come off it.
//
// AWS doesn't say when an address was put on a list, and local-athena never
// asks it: whoever runs this gives the list as the AWS CLI prints it. What
// is blocked is still in the logs of whatever blocks it, and in no log
// behind that, so the logs that count here must see it knock, and go back
// far enough to say that it didn't.

// The scopes of an AWS WAF IP set: for load balancers, API Gateway and the
// like, in their region, or for CloudFront, in us-east-1.
const (
	wafRegional   = "REGIONAL"
	wafCloudFront = "CLOUDFRONT"
)

const (
	// UnblockDays is how many days without a trace make an address quiet,
	// if nothing else is asked for, and maxUnblockDays the most.
	UnblockDays    = 30
	maxUnblockDays = 3650

	unblockWAFFile      = "local-athena-unblock.sh"
	unblockFirewallFile = "local-athena-unblock-firewall.sh"
	unblockACLFile      = "local-athena-unblock-acl.sh"
)

// UnblockRequest is a block list, and how long an address on it must have
// been quiet.
type UnblockRequest struct {
	// List is what aws wafv2 get-ip-set, aws network-firewall
	// describe-rule-group or aws ec2 describe-network-acls prints, or just
	// addresses and networks.
	List string `json:"list"`
	Days int    `json:"days"` // UnblockDays if 0
}

// Unblock is what the logs say of a block list.
type Unblock struct {
	Days int `json:"days"`
	// Since is the time those that are quiet weren't seen after, and
	// Through up to when there are logs.
	Since   string `json:"since"`
	Through string `json:"through"`
	// Kind is what the list is of, if it says: waf, firewall or acl, or one
	// of BlockFors that isn't AWS's.
	Kind string `json:"kind,omitempty"`
	// Addresses are what is on it, those that are quiet first, and Quiet
	// how many of them are.
	Addresses []BlockedAddress `json:"addresses"`
	Quiet     int              `json:"quiet"`
	// Unread is how much of the list looks like an address and isn't one.
	Unread int `json:"unread,omitempty"`
	// Logs are where they were looked for.
	Logs  []UnblockLog    `json:"logs"`
	Files []BlocklistFile `json:"files"`
	Steps []BlockStep     `json:"steps"`
	Notes []string        `json:"notes"`
}

// BlockedAddress is an address, or a network, on a block list.
type BlockedAddress struct {
	Address string `json:"address"`
	// Last is when it was last seen, and Table where; none: never.
	Last  *time.Time `json:"last,omitempty"`
	Table string     `json:"table,omitempty"`
	Quiet bool       `json:"quiet"`
}

// UnblockLog is a log they were looked for in.
type UnblockLog struct {
	Table string    `json:"table"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	// Far: it goes back far enough to say that somebody was quiet.
	Far bool `json:"far"`
	// sees is what blocks it can tell of: requests for the WAF's, and the
	// network for those of all three.
	sees string
}

var (
	errNoList        = errors.New("give the block list: what aws wafv2 get-ip-set prints, the file made here for nginx or the like, or its addresses")
	errUnblockHidden = errors.New("the addresses in these logs are hidden (--hide-paths), so whether one was seen can't be told")
)

// UnblockFiles are the names of the scripts that take addresses off a list.
func UnblockFiles() []string {
	names := []string{unblockWAFFile, unblockFirewallFile, unblockACLFile, unblockTerraform}
	for _, to := range BlockFors {
		if name := unblockFiles[to]; name != "" {
			names = append(names, name)
		}
	}
	return append(names, unblockCloudflare)
}

// CheckBlocked says what is wrong with a block list, before any logs are
// looked through for it: ErrCountryList for a rule on countries, which only a
// check takes.
func CheckBlocked(list string) error {
	_, err := parseBlocked(list)
	return err
}

// A blockedList is a block list as it was given.
type blockedList struct {
	kind   string         // what it is of, if it says (BlockCheck.Kind)
	addrs  []netip.Prefix // its addresses and networks, each once
	unread int            // how much of it looks like an address and isn't one
	// name, id and scope are the IP set's, for the commands on it: "" for
	// what the list doesn't say, or what isn't written as AWS writes it.
	name, id, scope string
	tf              *tfList // if it is a Terraform file
	text            string  // all of it
	// ids are the items' of a list of Cloudflare's, and part is that it goes
	// on after what was given.
	ids  map[netip.Prefix]string
	part bool
}

var (
	ipSetName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`)
	ipSetID   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,35}$`)
	ipSetARN  = regexp.MustCompile(`^arn:[a-z-]+:wafv2:[a-z0-9-]+:[0-9]*:(global|regional)/ipset/`)
)

// about takes in what a JSON list says of its IP set.
func (l *blockedList) about(m map[string]any) {
	for key, k := range map[string]string{"IPSet": "waf", "Addresses": "waf", "RuleGroup": "firewall", "NetworkAcls": "acl"} {
		if _, ok := m[key]; ok {
			l.kind = k
		}
	}
	set, ok := m["IPSet"].(map[string]any)
	if !ok {
		if l.kind == "waf" && (m["Scope"] == wafRegional || m["Scope"] == wafCloudFront) {
			l.scope = m["Scope"].(string)
		}
		return
	}
	str := func(key string, like *regexp.Regexp) string {
		if s, _ := set[key].(string); like.MatchString(s) {
			return s
		}
		return ""
	}
	l.name, l.id = str("Name", ipSetName), str("Id", ipSetID)
	if arn := ipSetARN.FindStringSubmatch(str("ARN", ipSetARN)); arn != nil {
		l.scope = map[string]string{"global": wafCloudFront, "regional": wafRegional}[arn[1]]
	}
}

// blockedPrefix reads an address or a network as it is on a list.
func blockedPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

// looksLike says that a word is written like an address, or meant to be.
func looksLike(s string) bool { return strings.Count(s, ".") == 3 || strings.Count(s, ":") > 2 }

// parseBlocked reads a block list.
func parseBlocked(s string) (*blockedList, error) {
	// The known-good addresses that a rule on countries leaves alone are no
	// list of blocked ones, in the rule or beside it.
	if c, _ := parseCountryRule(s); c != nil && c.spares {
		return nil, ErrCountryList
	} else if spareNamed.MatchString(s) {
		return nil, ErrSpareList
	}
	l := &blockedList{text: s}
	seen := map[netip.Prefix]bool{}
	add := func(s string) bool {
		p, ok := blockedPrefix(s)
		// Everybody is no address to look for: a network ACL ends in a rule
		// for all others.
		if ok && p.Bits() > 0 && !seen[p] {
			seen[p] = true
			l.addrs = append(l.addrs, p)
		}
		return ok
	}
	words := func(s string) {
		for _, line := range strings.Split(s, "\n") {
			line, _, _ = strings.Cut(line, "#")
			for _, w := range strings.FieldsFunc(line, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF.:/", r) }) {
				if !add(w) && looksLike(w) {
					l.unread++
				}
			}
		}
	}
	if j := strings.TrimSpace(s); strings.HasPrefix(j, "{") || strings.HasPrefix(j, "[") {
		var v any
		if err := json.Unmarshal([]byte(j), &v); err != nil {
			return nil, errors.New("that isn't all of what was printed of the list: it is JSON that ends too early, or has something else in it")
		}
		if m, ok := v.(map[string]any); ok {
			l.about(m)
		}
		items, more := parseCloudflare(v)
		if items != nil {
			l.kind, l.part, l.ids = blockCloudflare, more, map[netip.Prefix]string{}
		}
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				if !add(v) && looksLike(v) && !strings.ContainsFunc(v, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF.:/", r) }) {
					l.unread++
				}
			case []any:
				for _, x := range v {
					walk(x)
				}
			case map[string]any:
				// A network ACL's rules that let somebody in, or are for the way out.
				if v["RuleAction"] == "allow" || v["Egress"] == true {
					return
				}
				if ip, ok := v["ip"].(string); ok && items != nil { // not what its comment says
					walk(ip)
					if p, ok := blockedPrefix(ip); ok && items[ip] != "" {
						l.ids[p] = items[ip]
					}
					return
				}
				for _, x := range v {
					walk(x)
				}
			}
		}
		walk(v)
	} else if l.tf = parseTerraform(s); l.tf != nil {
		l.kind, l.scope = l.tf.kind, l.tf.scope
		for _, w := range l.tf.lists() {
			if !add(w) && looksLike(w) {
				l.unread++
			}
		}
		if len(l.addrs) == 0 { // they are elsewhere in it, in a variable
			l.tf, l.unread = nil, 0
			words(s)
		}
	} else if kind, addrs := parseProxy(s); kind != "" {
		l.kind = kind
		for _, w := range addrs {
			if !add(w) && looksLike(w) {
				l.unread++
			}
		}
	} else {
		words(s)
	}
	switch {
	case len(l.addrs) == 0:
		switch c, err := parseCountryRule(s); {
		case err != nil:
			return nil, err
		case c != nil:
			return nil, ErrCountryList
		}
		return nil, errNoList
	case len(l.addrs) > MaxBlocklist:
		return nil, fmt.Errorf("the list has more than %s addresses, as many as one holds here: give it in parts", commas(MaxBlocklist))
	}
	return l, nil
}

// A blockedSet finds which entries of a block list an address is in.
type blockedSet struct {
	at   map[netip.Prefix]int
	bits []int // the lengths of its networks
}

func newBlockedSet(list []netip.Prefix) blockedSet {
	s := blockedSet{at: map[netip.Prefix]int{}}
	for i, p := range list {
		s.at[p] = i
		if n := p.Bits(); !slices.Contains(s.bits, n) {
			s.bits = append(s.bits, n)
		}
	}
	return s
}

func (s blockedSet) each(client string, f func(i int)) {
	a, err := netip.ParseAddr(client)
	if err != nil {
		ap, err := netip.ParseAddrPort(client)
		if err != nil {
			return
		}
		a = ap.Addr()
	}
	a = a.Unmap().WithZone("")
	for _, n := range s.bits {
		if n > a.BitLen() {
			continue
		}
		if p, err := a.Prefix(n); err == nil {
			if i, ok := s.at[p]; ok {
				f(i)
			}
		}
	}
}

// seenSQL is SQL for the addresses a log saw and when it last did, and what
// it can tell of blocks: requests, network, or "" for one that has too few
// addresses to say that another wasn't there. No SQL for a log with none.
// and narrows it, by time.
func (e *Engine) seenSQL(t *tableSet, and string) (q, sees string) {
	name := strings.ToLower(t.format.Name)
	last := func(col string) string {
		return "SELECT CAST(" + col + " AS VARCHAR) AS who, max(time) FROM " + t.name + " WHERE " + col + " IS NOT NULL" + and + " GROUP BY 1"
	}
	if c, ok := flowLogs[name]; ok {
		return last(c.src), "network"
	}
	switch {
	case hasFindings(t.format.Name):
		return "SELECT who, max(time) FROM (SELECT unnest(remote_ips) AS who, coalesce(last_seen, time) AS time FROM " + t.name + ") WHERE who IS NOT NULL" + and + " GROUP BY 1", ""
	case name == "cloudtrail":
		return last("sourceipaddress"), ""
	case t.format.Trace != nil && t.format.Trace.Client != "":
		return last(t.format.Trace.Client), "requests"
	case name == "nlb" || name == "alb-conn":
		return last("client_ip"), "requests"
	}
	return "", ""
}

// Unblock says when each address on a block list was last seen, and makes
// the files that take those off it that weren't for some days.
func (e *Engine) Unblock(ctx context.Context, req UnblockRequest) (*Unblock, error) {
	if req.Days == 0 {
		req.Days = UnblockDays
	}
	if req.Days < 1 || req.Days > maxUnblockDays {
		return nil, fmt.Errorf("give a number of days from 1 to %d", maxUnblockDays)
	}
	list, err := parseBlocked(req.List)
	if err != nil {
		return nil, err
	}
	if e.hide.Load().Addresses() {
		return nil, errUnblockHidden
	}
	u := &Unblock{Days: req.Days, Kind: list.kind, Unread: list.unread, Addresses: make([]BlockedAddress, len(list.addrs)), Logs: []UnblockLog{},
		Files: []BlocklistFile{}, Steps: []BlockStep{}, Notes: []string{}}
	for i, p := range list.addrs {
		u.Addresses[i].Address = p.String()
	}
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		return err
	}

	if u.Logs, err = e.lastSeen(ctx, newBlockedSet(list.addrs), time.Time{}, time.Time{}, func(i int, at time.Time, table string) {
		if a := &u.Addresses[i]; a.Last == nil || at.After(*a.Last) {
			a.Last, a.Table = &at, table
		}
	}); err != nil {
		return nil, fail(err)
	}
	if len(u.Logs) == 0 {
		return nil, errors.New("there are no logs of requests or connections here, so whether an address was seen can't be told")
	}
	var through time.Time
	for _, l := range u.Logs {
		through = later(through, l.To)
	}
	since := through.AddDate(0, 0, -req.Days)
	u.Since, u.Through = since.Format(time.RFC3339), through.Format(time.RFC3339)
	anyFar, netFar := farBack(u.Logs, since, through)
	if err := u.tooShort(anyFar, netFar, through); err != nil {
		return nil, err
	}

	for i := range u.Addresses {
		a := &u.Addresses[i]
		if a.Quiet = a.Last == nil || a.Last.Before(since); a.Quiet {
			u.Quiet++
		}
	}
	slices.SortStableFunc(u.Addresses, func(x, y BlockedAddress) int {
		if x.Last == nil || y.Last == nil {
			return cmp.Compare(b2i(x.Last != nil), b2i(y.Last != nil))
		}
		return x.Last.Compare(*y.Last)
	})
	// Just addresses are what HAProxy reads, and an IP set's as well.
	kind := list.kind
	if to := forOf(e.tablesNow()...); kind == "" && (to == blockHAProxy || to == blockCloudflare) {
		kind = to
	}
	return u, u.files(list, kind, cmp.Or(list.scope, scopeOf(e.tablesNow()...)), netFar, through)
}

const blockedUnseen = "What a firewall or a network ACL drops never reaches a load balancer, so only VPC flow logs, Transit Gateway flow logs or Network Firewall's own logs can say that it stopped trying"

// tooShort is an error if the logs can't say of anybody that they were quiet
// for so long.
func (u *Unblock) tooShort(anyFar, netFar bool, through time.Time) error {
	network := behindNetwork(u.Kind)
	if anyFar && !network || netFar {
		return nil
	}
	days := -1
	for _, l := range u.Logs {
		if through.Sub(l.To) < 24*time.Hour && (!network || l.sees == "network") {
			days = max(days, int(through.Sub(l.From)/(24*time.Hour)))
		}
	}
	switch {
	case days < 0:
		return errors.New(blockedUnseen + ": there are none here")
	case days < 1:
		return errors.New("the logs that would show them go back less than a day, so nobody can be said to have been quiet: load older ones too")
	}
	return fmt.Errorf("the logs that would show them go back %s, so nobody can be said to have been quiet for %d: load older ones too, or give fewer days", counted(int64(days), "day", "days"), u.Days)
}

// files makes the evidence, and what takes the quiet ones off a list of kind,
// or off each kind of AWS's that the logs can tell of.
func (u *Unblock) files(list *blockedList, kind, scope string, netFar bool, through time.Time) error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"address", "take_off", "last_seen", "seen_in"})
	var ipv4, ipv6, all []string
	for _, a := range u.Addresses {
		off, last := "no", ""
		if a.Quiet {
			off = "yes"
			all = append(all, a.Address)
			if strings.Contains(a.Address, ":") {
				ipv6 = append(ipv6, a.Address)
			} else {
				ipv4 = append(ipv4, a.Address)
			}
		}
		if a.Last != nil {
			last = a.Last.Format(time.RFC3339)
		}
		_ = w.Write([]string{a.Address, off, last, FormulaSafe(a.Table)})
	}
	if w.Flush(); w.Error() != nil {
		return w.Error()
	}
	const evidence = "local-athena-unblock.csv"
	u.Files = append(u.Files, BlocklistFile{Name: evidence, Type: "text/csv", What: "Evidence: every address on the list, when these logs last saw it, and whether to take it off", Text: buf.String()})
	var far []string
	for _, l := range u.Logs {
		if l.Far {
			far = append(far, nameChars.ReplaceAllString(l.Table, "-"))
		} else {
			u.Notes = append(u.Notes, fmt.Sprintf("%s is only from %s to %s: what it saw counts, but it can't say that somebody was quiet for %d days.", l.Table, l.From.Format(time.DateOnly), l.To.Format(time.DateOnly), u.Days))
		}
	}
	where := "For a web ACL on CloudFront that is CloudFront's logs or the WAF's own, as what it blocks never reaches the load balancer."
	if name := blockNames[kind]; name != "" {
		where = "What " + name + " refuses is in its own logs, and in those of what is in front of it, and never gets to what is behind it."
	}
	u.Notes = append(u.Notes, "Only what these logs could see counts. "+where)
	if list.part {
		u.Notes = append(u.Notes, notePart)
	}
	if len(all) == 0 {
		return nil
	}
	if list.tf != nil {
		off := map[netip.Prefix]bool{}
		for _, a := range all {
			off[netip.MustParsePrefix(a)] = true
		}
		text, n := list.tf.without(off)
		if n > 0 {
			u.Files = append(u.Files, BlocklistFile{Name: unblockTerraform, Type: "text/plain", What: "Your Terraform file without " + counted(int64(n), "address that went quiet", "addresses that went quiet"), Text: text})
			u.Steps = append(u.Steps, BlockStep{"To take them off: put what is in " + unblockTerraform + " in place of the file you gave, and look at the plan", []string{"terraform plan"}})
		}
		if n < len(off) {
			u.Notes = append(u.Notes, fmt.Sprintf("Of the quiet ones, %d %s in the file in some other way than as an address of its own in a list: take them out by hand.", len(off)-n, map[bool]string{true: "is", false: "are"}[len(off)-n == 1]))
		}
		return nil
	}
	if blockNames[kind] != "" {
		off := map[netip.Prefix]bool{}
		for _, a := range all {
			off[netip.MustParsePrefix(a)] = true
		}
		return u.proxyOff(list, kind, off)
	}
	intro := func(to string) string {
		return fmt.Sprintf(`# Takes addresses off %s that weren't seen for %d days
# before %s. Made by local-athena from
# %s.
#
# Look at the evidence (%s) first: only what these logs
# could see counts.`, to, u.Days, blockTime(through), strings.Join(far, ", "), evidence)
	}
	add := func(kind, name, what, args, text string) {
		if u.Kind == "" || u.Kind == kind {
			u.Files = append(u.Files, BlocklistFile{Name: name, Type: "text/x-shellscript", What: what + "; it asks first", Text: text})
			u.Steps = append(u.Steps, BlockStep{what + " (it shows the change and asks first)", []string{"sh " + name + " " + args}})
		}
	}
	add("waf", unblockWAFFile, "To take them off "+cmp.Or(list.name, "an AWS WAF IP set"), strings.Join([]string{cmp.Or(list.name, "IP_SET_NAME"), cmp.Or(list.id, "IP_SET_ID"), scope}, " "),
		wafScript(intro("an AWS WAF IP set"), scope, ipv4, ipv6, true))
	if netFar {
		add("firewall", unblockFirewallFile, "To take them off a Network Firewall rule group that was made here", FirewallGroup, firewallScript(intro("an AWS Network Firewall rule group"), all, true))
		add("acl", unblockACLFile, "To delete the rules that deny them in a network ACL", "NETWORK_ACL_ID", aclRemoveScript(intro("a network ACL"), all))
	} else if u.Kind == "" {
		u.Notes = append(u.Notes, "So the file is for an AWS WAF IP set only. "+blockedUnseen+": there are none here that go back far enough.")
	}
	return nil
}
