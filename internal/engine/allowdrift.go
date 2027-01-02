package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
)

// Whether the IP sets that a rule on countries leaves alone (countryspare.go)
// still say what the allowlist does. Nothing keeps the two together: a partner
// who went on the allowlist since is turned away by the rule as anyone else
// from there, and one whose entry has run out still gets past it.
//
// So whoever runs this gives the IP sets as they are in AWS, and is told what
// is in one and not in the other, whom it has cost anything, and how to put it
// right.

const (
	driftAddFile = SpareName + "-add.sh"
	driftOffFile = SpareName + "-remove.sh"
	// driftTerraform is whoever's own file as it should be, and not one to put
	// next to it.
	driftTerraform = SpareName + "-changed.tf"
	driftCSV       = SpareName + "-check.csv"
	// driftSoon is how soon an entry runs out that is told of before.
	driftSoon = 7 * 24 * time.Hour
)

// AllowDriftFiles are the names of all the files a comparison can have.
func AllowDriftFiles() []string {
	return []string{driftAddFile, driftOffFile, driftTerraform, driftCSV}
}

// AllowDriftRequest is the IP sets, and the time to look in for what was
// blocked of those that are missing from them, as in a BlockCheckRequest.
type AllowDriftRequest struct {
	Sets string `json:"sets"`
	// Kept: those that are kept (knownkept.go), not Sets.
	Kept bool   `json:"kept"`
	Last int    `json:"last"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Why an address is in an IP set and shouldn't be.
const (
	DriftEnded = "ended" // its entry of the allowlist ran out
	DriftWider = "wider" // only a part of it is on the allowlist
	DriftGone  = "gone"  // the allowlist doesn't have it
)

// AllowDrift is how the allowlist and the IP sets differ.
type AllowDrift struct {
	Sets []KnownSet `json:"sets"`
	// Kept is when they were, if these are those that are kept.
	Kept string `json:"kept,omitempty"`
	// Entries are those of the allowlist that say an address, and Paths those
	// that don't, which no IP set can have.
	Entries int `json:"entries"`
	Paths   int `json:"paths,omitempty"`
	// Missing are the entries that aren't in the IP sets, or only in part, and
	// Left what is in those and not on the allowlist, Ended of them for having
	// run out.
	Missing []DriftEntry `json:"missing"`
	Left    []DriftEntry `json:"left"`
	Ended   int          `json:"ended"`
	// Stopped is how many requests from those missing were blocked from From
	// to To, by any rule. No times: no log here tells.
	Stopped int64  `json:"stopped"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	// Unread is how much of the IP sets is no address.
	Unread int `json:"unread,omitempty"`
	// Soon is how many entries of the allowlist run out within a week.
	Soon  int             `json:"soon,omitempty"`
	Files []BlocklistFile `json:"files"`
	Steps []BlockStep     `json:"steps"`
	Notes []string        `json:"notes"`

	add []netip.Prefix // what to put in, for the allowlist to be in them
	off []netip.Prefix // and what to take off
	// networks: the allowlist has some by number, and ruled: the rule was given
	// too, which has those.
	networks, ruled bool
}

// DriftEntry is an entry of the allowlist, or an address of an IP set.
type DriftEntry struct {
	// Address is an address, a network, list:NAME or asn:NUMBER.
	Address string `json:"address"`
	// Line and Text are the entry's that it is of, or was, and Until the day
	// that runs out.
	Line  int    `json:"line,omitempty"`
	Text  string `json:"text,omitempty"`
	Until string `json:"until,omitempty"`
	// Ranges is how many of those of a crawlers' list are missing, Of so many.
	Ranges int `json:"ranges,omitempty"`
	Of     int `json:"of,omitempty"`
	// Part: some of it is in an IP set. NoSet: none was given for addresses
	// of its version.
	Part  bool `json:"part,omitempty"`
	NoSet bool `json:"no_set,omitempty"`
	// Set is the IP set it is in, Why it shouldn't be, and Known the first few
	// on the allowlist that are in it.
	Set   string   `json:"set,omitempty"`
	Why   string   `json:"why,omitempty"`
	Known []string `json:"known,omitempty"`
	// Country is where it is by GeoIP, if all of it is there, and Blocked that
	// the rule blocks those from there.
	Country string `json:"country,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
	// Stopped is how many of its requests were blocked, and LastStopped when
	// the last was.
	Stopped     int64      `json:"stopped,omitempty"`
	LastStopped *time.Time `json:"last_stopped,omitempty"`

	nets []netip.Prefix
	asn  int64
}

// netSpans are networks as the addresses they go from and to, in order and
// with none in two.
type netSpans [][2]netip.Addr

func spansOf(nets []netip.Prefix) (s netSpans) {
	nets = slices.Clone(nets)
	slices.SortFunc(nets, comparePrefix)
	for _, p := range nets {
		from, to := p.Masked().Addr(), lastOf(p)
		if n := len(s) - 1; n >= 0 && s[n][0].BitLen() == from.BitLen() {
			if next := s[n][1].Next(); !next.IsValid() || from.Compare(next) <= 0 {
				if to.Compare(s[n][1]) > 0 {
					s[n][1] = to
				}
				continue
			}
		}
		s = append(s, [2]netip.Addr{from, to})
	}
	return s
}

// lastOf is the last address of a network.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// at is the last of them that starts at a or before.
func (s netSpans) at(a netip.Addr) (span [2]netip.Addr, ok bool) {
	i := sort.Search(len(s), func(i int) bool { return s[i][0].Compare(a) > 0 }) - 1
	if i < 0 || s[i][0].BitLen() != a.BitLen() {
		return span, false
	}
	return s[i], true
}

// has says whether all of p is in them, and touches whether any of it is.
func (s netSpans) has(p netip.Prefix) bool {
	x, ok := s.at(p.Masked().Addr())
	return ok && x[1].Compare(lastOf(p)) >= 0
}

func (s netSpans) touches(p netip.Prefix) bool {
	x, ok := s.at(lastOf(p))
	return ok && x[1].Compare(p.Masked().Addr()) >= 0
}

// entryNets are the networks an entry of the allowlist is for, as an IP set
// takes them: none for one by its number.
func (e *Engine) entryNets(en allowlist.Entry) []netip.Prefix {
	switch {
	case en.List != "": // these are known also where the logs' addresses are hidden
		return e.opts.IPRanges.Prefixes(en.List)
	case en.Prefix.IsValid():
		return []netip.Prefix{en.Prefix}
	}
	return nil
}

// driftOf compares the allowlist with the IP sets.
func (e *Engine) driftOf(l *allowlist.List, k *knownSets) *AllowDrift {
	d := &AllowDrift{Sets: k.sets, Unread: k.unread, ruled: k.ruled, Missing: []DriftEntry{}, Left: []DriftEntry{}, Files: []BlocklistFile{}, Steps: []BlockStep{}, Notes: []string{}}
	var inSets, known []netip.Prefix
	for _, s := range k.sets {
		inSets = append(inSets, s.addrs...)
	}
	have := spansOf(inSets)

	asns := map[int64]bool{}
	seen := map[string]bool{}
	for _, en := range l.Entries {
		if !en.HasAddress() {
			d.Paths++
			continue
		}
		d.Entries++
		if !en.Until.IsZero() && time.Until(en.Until) < driftSoon {
			d.Soon++
		}
		x := DriftEntry{Line: en.Line, Text: en.Text, Until: en.UntilDate()}
		if en.ASN != 0 {
			x.Address, x.asn, d.networks = "asn:"+strconv.FormatUint(en.ASN, 10), int64(en.ASN), true
			if asns[x.asn] = true; k.ruled && !slices.Contains(k.asns, x.asn) && !seen[x.Address] {
				d.Missing, seen[x.Address] = append(d.Missing, x), true
			}
			continue
		}
		nets := e.entryNets(en)
		known = append(known, nets...)
		for _, p := range nets {
			if !have.has(p) {
				x.nets = append(x.nets, p)
				x.Part = x.Part || have.touches(p)
				x.NoSet = x.NoSet || !k.holds(versionOf(p))
			}
		}
		if x.Address = bare(en.Prefix.String()); en.List != "" {
			x.Address, x.Ranges, x.Of = "list:"+en.List, len(x.nets), len(nets)
			x.Part = x.Ranges < x.Of || x.Part
		}
		if len(x.nets) > 0 && !seen[x.Address] {
			d.Missing, seen[x.Address] = append(d.Missing, x), true
		}
	}
	// One that is in another that is missing is told of with that.
	var all []netip.Prefix
	for _, x := range d.Missing {
		all = append(all, x.nets...)
	}
	outer := map[netip.Prefix]bool{}
	for _, p := range outermost(all) {
		outer[p] = true
	}
	d.Missing = slices.DeleteFunc(d.Missing, func(x DriftEntry) bool { return len(x.nets) == 1 && !outer[x.nets[0]] })

	ok := spansOf(known)
	known = outermost(known)
	ended := e.endedOf(l.Expired)
	var stays []netip.Prefix
	for _, s := range k.sets {
		for _, p := range s.addrs {
			if ok.has(p) {
				stays = append(stays, p)
				continue
			}
			d.off = append(d.off, p)
			x := DriftEntry{Address: bare(p.String()), Set: s.Name, Why: DriftGone, nets: []netip.Prefix{p}}
			if en := ended(p); en != nil {
				x.Why, x.Line, x.Text, x.Until = DriftEnded, en.Line, en.Text, en.UntilDate()
				d.Ended++
			} else if ok.touches(p) {
				x.Why = DriftWider
				i := sort.Search(len(known), func(i int) bool { return known[i].Addr().Compare(p.Addr()) >= 0 })
				for ; i < len(known) && len(x.Known) < 3 && p.Contains(known[i].Addr()); i++ {
					x.Known = append(x.Known, bare(known[i].String()))
				}
			}
			d.Left = append(d.Left, x)
		}
	}
	for _, n := range k.asns {
		if asns[n] {
			continue
		}
		x := DriftEntry{Address: "asn:" + strconv.FormatInt(n, 10), Why: DriftGone, asn: n}
		if i := slices.IndexFunc(l.Expired, func(en allowlist.Entry) bool { return int64(en.ASN) == n }); i >= 0 {
			en := l.Expired[i]
			x.Why, x.Line, x.Text, x.Until = DriftEnded, en.Line, en.Text, en.UntilDate()
			d.Ended++
		}
		d.Left = append(d.Left, x)
	}
	// What is on the allowlist has to be in them still once the rest is gone.
	left := spansOf(stays)
	for _, p := range known {
		if !left.has(p) {
			d.add = append(d.add, p)
		}
	}
	return d
}

// endedOf finds the entry that had an address and ran out, the last if several
// did.
func (e *Engine) endedOf(expired []allowlist.Entry) func(p netip.Prefix) *allowlist.Entry {
	by := map[netip.Prefix]*allowlist.Entry{}
	for i := range expired {
		en := &expired[i]
		for _, p := range e.entryNets(*en) {
			if was := by[p.Masked()]; was == nil || was.Until.Before(en.Until) {
				by[p.Masked()] = en
			}
		}
	}
	return func(p netip.Prefix) (found *allowlist.Entry) {
		for bits := p.Bits(); bits >= 0 && len(by) > 0; bits-- {
			if wider, err := p.Addr().Prefix(bits); err == nil && by[wider] != nil && (found == nil || found.Until.Before(by[wider].Until)) {
				found = by[wider]
			}
		}
		return found
	}
}

// AllowDrift says how the allowlist and the IP sets differ that a rule on
// countries leaves alone, and makes what puts that right.
func (e *Engine) AllowDrift(ctx context.Context, req AllowDriftRequest) (*AllowDrift, error) {
	if e.opts.Allowlist == nil {
		return nil, ErrNoAllowlist
	}
	l, err := e.opts.Allowlist.Current()
	if err != nil {
		return nil, fmt.Errorf("the allowlist has a problem to fix first: %w", err)
	}
	k, kept, err := e.knownSetsOf(req)
	if err != nil {
		return nil, err
	}
	d := e.driftOf(l, k)
	d.Kept = kept
	rule := k.rule
	if rule == nil {
		rule = e.awsRule()
	}
	e.driftPlaces(d, rule)
	if err := e.driftStopped(ctx, d, func(eyes []checkedEye) (time.Time, time.Time, error) {
		return blockSpan(BlockCheckRequest{Last: req.Last, From: req.From, To: req.To}, eyes)
	}); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	slices.SortStableFunc(d.Missing, func(x, y DriftEntry) int {
		return cmp.Or(cmp.Compare(y.Stopped, x.Stopped), cmp.Compare(b2i(y.Blocked), b2i(x.Blocked)))
	})
	rank := map[string]int{DriftEnded: 0, DriftGone: 1, DriftWider: 2}
	slices.SortStableFunc(d.Left, func(x, y DriftEntry) int { return cmp.Compare(rank[x.Why], rank[y.Why]) })
	d.notes(e, k, rule)
	return d, d.files(k, time.Now())
}

// awsRule is the rule on countries that is kept, if it can be AWS WAF's.
func (e *Engine) awsRule() *countryList {
	if r := e.ruleNow(); r != nil && r.Of != blockCloudflare {
		return r.list()
	}
	return nil
}

// driftPlaces says where those missing are, and whether rule blocks them there.
func (e *Engine) driftPlaces(d *AllowDrift, rule *countryList) {
	for i := range d.Missing {
		x := &d.Missing[i]
		if len(x.nets) != 1 || x.Of > 0 {
			continue
		}
		if x.Country = e.countryOf(x.nets[0]); rule != nil {
			x.Blocked = rule.blocks(x.Country)
		}
	}
}

// countryOf is the country of a network by GeoIP, "" if it isn't known, or not
// the same for its first address and its last.
func (e *Engine) countryOf(p netip.Prefix) string {
	if e.opts.GeoIP == nil {
		return ""
	}
	first := e.opts.GeoIP.Lookup(p.Addr().String()).Country
	if !p.IsSingleIP() && first != e.opts.GeoIP.Lookup(lastOf(p).String()).Country {
		return ""
	}
	return first
}

// driftStopped counts what was blocked of those missing, in the time that span
// says. Two logs can have the same requests: the one that has most of them
// counts.
func (e *Engine) driftStopped(ctx context.Context, d *AllowDrift, span func([]checkedEye) (time.Time, time.Time, error)) error {
	var nets []netip.Prefix
	var of []int
	for i, x := range d.Missing {
		for _, p := range x.nets {
			nets, of = append(nets, p), append(of, i)
		}
	}
	if len(nets) == 0 || e.hide.Load().Addresses() {
		return nil
	}
	eyes, _, err := e.blockEyes(ctx, "waf")
	if errors.Is(err, errNoRequests) {
		return nil
	} else if err != nil {
		return err
	}
	from, to, err := span(eyes)
	if err != nil {
		return err
	}
	d.From, d.To = from.Format(time.RFC3339), to.Format(time.RFC3339)
	set := newBlockedSet(nets)
	for _, x := range eyes {
		places, _, err := e.checkedIn(ctx, x, set, betweenSQL(from, to), nil)
		if err != nil {
			return err
		}
		n, last := make([]int64, len(d.Missing)), make([]time.Time, len(d.Missing))
		for at, clients := range places {
			for _, c := range clients {
				i := of[at.entry]
				n[i], last[i] = n[i]+c.out, later(last[i], c.lastOut)
			}
		}
		for i := range n {
			if y := &d.Missing[i]; n[i] > y.Stopped {
				y.Stopped, y.LastStopped = n[i], &last[i]
			}
		}
	}
	for _, x := range d.Missing {
		d.Stopped += x.Stopped
	}
	return nil
}

// notes are what there is to know of it.
func (d *AllowDrift) notes(e *Engine, k *knownSets, rule *countryList) {
	note := func(format string, args ...any) { d.Notes = append(d.Notes, fmt.Sprintf(format, args...)) }
	var noSet []string
	for _, v := range []string{"IPV4", "IPV6"} {
		if slices.ContainsFunc(d.Missing, func(x DriftEntry) bool {
			return x.NoSet && slices.ContainsFunc(x.nets, func(p netip.Prefix) bool { return versionOf(p) == v && !k.holds(v) })
		}) {
			noSet = append(noSet, strings.Replace(v, "IPV", "IPv", 1))
		}
	}
	for _, v := range noSet {
		note("There is no IP set for %s in what you gave, and the allowlist has %s addresses. If your rule names one, give that as well. If not, make the rule again from the map, and it comes with one.", v, v)
	}
	if len(d.Missing) > 0 {
		switch {
		case rule == nil:
			note("One that is missing matters if it is in a country your rule blocks. Watch the rule in Check a block…, or give it after the IP sets, and this says which are.")
		case e.opts.GeoIP == nil:
			note("One that is missing matters if it is in a country your rule blocks. Which are takes GeoIP: local-athena geoip download.")
		}
		switch {
		case d.To != "":
			note("What was blocked is by any rule, and not only by the one on countries.")
		case !slices.ContainsFunc(d.Missing, func(x DriftEntry) bool { return len(x.nets) > 0 }):
		case e.hide.Load().Addresses():
			note("The addresses in these logs are hidden (--hide-paths), so whether one that is missing was blocked can't be told.")
		default:
			note("No log here tells what AWS WAF blocked, so whether one that is missing was can't be said: load its own, or those of what it is in front of.")
		}
	}
	if slices.ContainsFunc(d.Missing, func(x DriftEntry) bool { return x.Of > 0 }) {
		note("The ranges of a crawlers' list change by themselves. After each local-athena ipranges download, look here again.")
	}
	if slices.ContainsFunc(d.Left, func(x DriftEntry) bool { return x.Why == DriftGone }) {
		note("What isn't on the allowlist was taken off it, or is only in AWS. If you still know who it is, put it on the allowlist, rather than take it off there.")
	}
	if slices.ContainsFunc(d.Left, func(x DriftEntry) bool { return x.Why == DriftWider }) {
		note("What is wider than the allowlist lets more people past the rule than you said. What the allowlist has of it goes in by itself, so add first, and then take off.")
	}
	if d.networks && !k.ruled {
		note("The allowlist has networks by number (asn:). Those are in the rule itself and in no IP set, so give the rule after the IP sets to compare them too.")
	}
	if in, out := d.numbers(); in != "" || out != "" {
		var do []string
		if in != "" {
			do = append(do, "add "+in)
		}
		if out != "" {
			do = append(do, "take off "+out)
		}
		note("Networks by number are in the rule, in its AsnMatchStatement (asn_list in Terraform): %s there.", strings.Join(do, ", and "))
	}
	if d.Soon > 0 {
		note("%s within a week. An IP set doesn't know of that, so look here again then.", counted(int64(d.Soon), "entry of the allowlist runs out", "entries of the allowlist run out"))
	}
	if d.Paths > 0 {
		note("%s no address, so the rule doesn't leave %s alone.", counted(int64(d.Paths), "entry of the allowlist is for a path and says", "entries of the allowlist are for paths and say"), map[bool]string{true: "that", false: "those"}[d.Paths == 1])
	}
	if k.terraform && k.text == "" {
		note("The IP sets are from a Terraform file: change them there, as what a script changes Terraform would put back. Give the file here, and this makes it as it should be.")
	}
	if d.Unread > 0 {
		note("%s in what you gave isn't an address, and was left out.", counted(int64(d.Unread), "thing", "things"))
	}
}

// numbers are the networks by number that the rule lacks, and those it has for
// nothing.
func (d *AllowDrift) numbers() (in, out string) {
	list := func(from []DriftEntry) string {
		var s []string
		for _, x := range from {
			if x.asn != 0 {
				s = append(s, strconv.FormatInt(x.asn, 10))
			}
		}
		return strings.Join(s, ", ")
	}
	return list(d.Missing), list(d.Left)
}

// files are what puts the IP sets right, and a table of it all.
func (d *AllowDrift) files(k *knownSets, now time.Time) error {
	if len(d.Missing) == 0 && len(d.Left) == 0 {
		return nil
	}
	intro := func(what string) string {
		return fmt.Sprintf(`# %s
# Made by local-athena on %s, from the allowlist and the
# IP sets as they were given to it.`, what, blockTime(now))
	}
	add := slices.DeleteFunc(slices.Clone(d.add), func(p netip.Prefix) bool { return !k.holds(versionOf(p)) })
	if k.terraform {
		if k.text != "" && len(add)+len(d.off) > 0 {
			off := map[netip.Prefix]bool{}
			for _, p := range d.off {
				off[p] = true
			}
			var what []string
			if n := len(add); n > 0 {
				what = append(what, "with "+counted(int64(n), "address added", "addresses added"))
			}
			if n := len(off); n > 0 {
				what = append(what, "without "+counted(int64(n), "that shouldn't be in it", "that shouldn't be in it"))
			}
			d.Files = append(d.Files, BlocklistFile{Name: driftTerraform, Type: "text/plain", What: "Your Terraform file, " + strings.Join(what, " and "), Text: k.edited(add, off)})
			d.Steps = append(d.Steps, BlockStep{"Put what is in " + driftTerraform + " in place of the file you gave, and look at the plan", []string{"terraform plan"}})
		}
	} else {
		d.scripts(k, add, intro)
	}
	table, err := d.csv()
	if err != nil {
		return err
	}
	d.Files = append(d.Files, BlocklistFile{Name: driftCSV, Type: "text/csv", What: "All of it as a table, with what each entry says", Text: table})
	return nil
}

// scripts are for IP sets that aren't Terraform's: one adds and one takes off.
func (d *AllowDrift) scripts(k *knownSets, add []netip.Prefix, intro func(string) string) {
	scope := wafRegional
	if slices.ContainsFunc(k.sets, func(s KnownSet) bool { return s.Scope == wafCloudFront }) {
		scope = wafCloudFront
	}
	// What an IP set is called on the command line.
	args := func(s KnownSet, version string) string {
		of := map[string]string{"IPV4": "IPV4_SET", "IPV6": "IPV6_SET"}[version]
		return strings.Join([]string{cmp.Or(s.Name, of+"_NAME"), cmp.Or(s.ID, of+"_ID"), cmp.Or(s.Scope, scope)}, " ")
	}
	put := func(file, what, step string, list []netip.Prefix, off bool) {
		if len(list) == 0 {
			return
		}
		var v4, v6 []string
		for _, p := range list {
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
		var run []string
		for _, v := range []struct {
			version string
			list    []string
		}{{"IPV4", v4}, {"IPV6", v6}} {
			for _, s := range k.sets {
				here := s.takes(v.version)
				if off {
					here = slices.ContainsFunc(s.addrs, func(p netip.Prefix) bool { return versionOf(p) == v.version && slices.Contains(v.list, p.String()) })
				}
				if len(v.list) == 0 || !here {
					continue
				}
				if run = append(run, "sh "+file+" "+args(s, v.version)); !off {
					break // in one is enough
				}
			}
		}
		d.Files = append(d.Files, BlocklistFile{Name: file, Type: "text/x-shellscript", What: what + "; it asks first", Text: wafScriptAs(file, intro(what+"."), scope, v4, v6, off)})
		d.Steps = append(d.Steps, BlockStep{step + " (it shows the change and asks first)", run})
	}
	put(driftAddFile, "Adds what the allowlist has and the IP sets don't", "Add what is missing", add, false)
	put(driftOffFile, "Takes off what the IP sets have and the allowlist doesn't", "Take off what shouldn't be in them", d.off, true)
}

// csv is all of it as a table: a line for each range of a crawlers' list.
func (d *AllowDrift) csv() (string, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	rows := [][]string{{"state", "address", "ip_set", "why", "allowlist_line", "entry", "until", "country", "country_blocked", "blocked_requests", "last_blocked"}}
	row := func(state string, x DriftEntry, address string) {
		line, n, last := "", "", ""
		if x.Line > 0 {
			line = strconv.Itoa(x.Line)
		}
		if state == "missing" && d.To != "" && x.asn == 0 {
			n = strconv.FormatInt(x.Stopped, 10)
		}
		if x.LastStopped != nil {
			last = x.LastStopped.UTC().Format(time.RFC3339)
		}
		blocked := ""
		if x.Blocked {
			blocked = "yes"
		}
		why := x.Why
		switch {
		case x.NoSet:
			why = "no IP set for its version"
		case x.Part:
			why = "only in part"
		}
		rows = append(rows, []string{state, address, x.Set, why, line, x.Text, x.Until, x.Country, blocked, n, last})
	}
	for _, x := range d.Missing {
		if x.Of > 0 {
			for _, p := range x.nets {
				row("missing", x, bare(p.String()))
			}
			continue
		}
		row("missing", x, x.Address)
	}
	for _, x := range d.Left {
		row("left over", x, x.Address)
	}
	for _, r := range rows {
		for i := range r {
			r[i] = FormulaSafe(r[i])
		}
		if err := w.Write(r); err != nil {
			return "", err
		}
	}
	w.Flush()
	return b.String(), w.Error()
}
