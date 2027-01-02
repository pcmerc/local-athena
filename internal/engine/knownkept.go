package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/plainfile"
)

// The IP sets that a rule on countries leaves alone can be kept, as a block
// list is (blockkept.go) and in the same file, for the daily digest to say when
// the allowlist and they have come apart (allowdrift.go). They are given on
// the page, or with --known-good-sets, whose file is read again when it
// changes.
//
// A digest goes to others, and the allowlist is the owner's alone: it has
// counts of both, and no address.

// onlyKnown is what a kept list is of when these are all it has: as with
// onlyCountries, a local-athena that doesn't know of them can't read it.
const onlyKnown = "known-good"

// ErrKnownFromFile is for IP sets that can only be changed in their file.
var ErrKnownFromFile = errors.New("the IP sets are those --known-good-sets names: change that file")

var errNoKnown = errors.New("no IP sets of known-good addresses are kept any more")

// keptKnown are the IP sets as they are kept. They aren't changed once made.
type keptKnown struct {
	Kept string         `json:"kept"`
	Sets []keptKnownSet `json:"sets"`
	// Ruled: the rule was with them, and ASNs are the networks it leaves alone.
	Ruled     bool    `json:"ruled,omitempty"`
	ASNs      []int64 `json:"asns,omitempty"`
	Terraform bool    `json:"terraform,omitempty"`
	kept      time.Time
}

type keptKnownSet struct {
	Name      string   `json:"name,omitempty"`
	ID        string   `json:"id,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Version   string   `json:"version,omitempty"`
	Addresses []string `json:"addresses"`
	addrs     []netip.Prefix
}

// KnownKept sums up the IP sets that are kept.
type KnownKept struct {
	Sets      []KnownSet `json:"sets"`
	Addresses int        `json:"addresses"`
	Kept      string     `json:"kept"`
	// File: they are --known-good-sets', and change with that.
	File bool `json:"file,omitempty"`
}

// keepKnown is k as it is kept from now on.
func keepKnown(k *knownSets, now time.Time) *keptKnown {
	out := &keptKnown{Ruled: k.ruled, ASNs: k.asns, Terraform: k.terraform, kept: now.UTC().Truncate(time.Second)}
	out.Kept = out.kept.Format(time.RFC3339)
	for _, s := range k.sets {
		x := keptKnownSet{Name: s.Name, ID: s.ID, Scope: s.Scope, Version: s.Version, Addresses: []string{}, addrs: s.addrs}
		for _, p := range s.addrs {
			x.Addresses = append(x.Addresses, p.String())
		}
		out.Sets = append(out.Sets, x)
	}
	return out
}

// read checks them as they were kept.
func (k *keptKnown) read() (err error) {
	bad := errors.New("it isn't as local-athena writes it")
	if k.kept, err = time.Parse(time.RFC3339, k.Kept); err != nil || len(k.Sets) == 0 || len(k.Sets) > maxKnownSets {
		return bad
	}
	all := 0
	for i := range k.Sets {
		s := &k.Sets[i]
		if s.Name != "" && !ipSetName.MatchString(s.Name) || s.ID != "" && !ipSetID.MatchString(s.ID) ||
			!slices.Contains([]string{"", wafRegional, wafCloudFront}, s.Scope) || !slices.Contains([]string{"", "IPV4", "IPV6"}, s.Version) {
			return bad
		}
		if all += len(s.Addresses); all > maxKnownAddrs {
			return bad
		}
		for _, a := range s.Addresses {
			p, ok := blockedPrefix(a)
			if !ok || p.Bits() == 0 {
				return bad
			}
			s.addrs = append(s.addrs, p)
		}
	}
	if slices.ContainsFunc(k.ASNs, func(n int64) bool { return n <= 0 || n >= 1<<32 }) {
		return bad
	}
	return nil
}

func (k *keptKnown) same(o *keptKnown) bool {
	if k == nil || o == nil {
		return k == o
	}
	return k.kept.Equal(o.kept) && k.Ruled == o.Ruled && k.Terraform == o.Terraform && slices.Equal(k.ASNs, o.ASNs) && slices.EqualFunc(k.Sets, o.Sets, func(a, b keptKnownSet) bool {
		return a.Name == b.Name && a.ID == b.ID && a.Scope == b.Scope && a.Version == b.Version && slices.Equal(a.addrs, b.addrs)
	})
}

// sets are they as they are compared.
func (k *keptKnown) sets() *knownSets {
	out := &knownSets{terraform: k.Terraform, asns: k.ASNs, ruled: k.Ruled}
	for _, s := range k.Sets {
		out.sets = append(out.sets, KnownSet{Name: s.Name, ID: s.ID, Scope: s.Scope, Version: s.Version, Count: len(s.addrs), addrs: s.addrs})
	}
	return out
}

// withKnown is the list with other IP sets, or nil for none.
func (l *keptList) withKnown(known *keptKnown) *keptList {
	r := l.rest()
	r.known = known
	return l.put(r)
}

// known are the IP sets kept with a list, or nil.
func (l *keptList) known() *keptKnown {
	if l == nil {
		return nil
	}
	return l.Known
}

// knownNow are the IP sets that are kept, or nil, and why there is no telling
// of them.
func (e *Engine) knownNow() (*keptKnown, error) {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if s := cmp.Or(e.blockedErr, e.knownFrom.err); s != "" {
		return nil, errors.New(s)
	}
	return e.blocked.known(), nil
}

// readKnownSource keeps what --known-good-sets' file has. blockedMu must be
// held.
func (e *Engine) readKnownSource(now time.Time) error {
	fi := stampOf(e.opts.KnownSets)
	k, err := e.readKnownFile()
	if err != nil {
		return err
	}
	at := now // the sets are as old as the file
	if fi != nil && fi.ModTime().Before(now) {
		at = fi.ModTime()
	}
	if err := e.editBlocked(func(was *keptList) (*keptList, error) {
		return was.withKnown(keepKnown(k, at)), nil
	}); err != nil {
		return err
	}
	e.knownFrom.stamp = fi
	return nil
}

func (e *Engine) readKnownFile() (*knownSets, error) {
	b, err := plainfile.ReadFile(e.opts.KnownSets, maxBlockSource)
	if err != nil {
		return nil, err
	}
	return parseKnownSets(string(b))
}

// KeptKnownSets sums up the IP sets that are kept: nil for none.
func (e *Engine) KeptKnownSets() (*KnownKept, error) {
	e.refreshBlocked(time.Now())
	if err := e.opts.blockedNeed(nil); err != nil {
		return nil, err
	}
	k, err := e.knownNow()
	if k == nil || err != nil {
		return nil, err
	}
	out := &KnownKept{Sets: k.sets().sets, Kept: k.Kept, File: e.opts.KnownSets != ""}
	for _, s := range out.Sets {
		out.Addresses += s.Count
	}
	return out, nil
}

// knownSetsOf are the IP sets a comparison is with, and when they were kept if
// it is those.
func (e *Engine) knownSetsOf(req AllowDriftRequest) (*knownSets, string, error) {
	if !req.Kept {
		k, err := parseKnownSets(req.Sets)
		return k, "", err
	}
	if kept, err := e.KeptKnownSets(); err != nil {
		return nil, "", err
	} else if kept == nil {
		return nil, "", errNoKnown
	}
	kept, err := e.knownNow()
	if err != nil {
		return nil, "", err
	}
	if kept == nil {
		return nil, "", errNoKnown
	}
	if kept.Terraform && e.opts.KnownSets != "" { // the file is here to be changed
		if k, err := e.readKnownFile(); err == nil && keepKnown(k, kept.kept).same(kept) {
			return k, kept.Kept, nil
		}
	}
	return kept.sets(), kept.Kept, nil
}

// KeepKnownSets keeps IP sets for the digest, in place of those there were.
func (e *Engine) KeepKnownSets(sets string) (*KnownKept, error) {
	switch {
	case e.opts.Allowlist == nil:
		return nil, ErrNoAllowlist
	case e.opts.KnownSets != "":
		return nil, ErrKnownFromFile
	}
	if err := e.opts.blockedNeed(nil); err != nil {
		return nil, err
	}
	k, err := parseKnownSets(sets)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := e.replaceBlocked(func(was *keptList) *keptList { return was.withKnown(keepKnown(k, now)) }); err != nil {
		return nil, err
	}
	return e.KeptKnownSets()
}

// ForgetKnownSets keeps none any more.
func (e *Engine) ForgetKnownSets() error {
	if e.opts.KnownSets != "" {
		return ErrKnownFromFile
	}
	return e.replaceBlocked(func(was *keptList) *keptList { return was.withKnown(nil) })
}

// ------------------------------------------------------------- the digest

// DigestKnown is how the allowlist and the IP sets that are kept have come
// apart, in numbers.
type DigestKnown struct {
	// Missing is how many entries of the allowlist aren't in the IP sets, and
	// Blocked how many of those are in a country the kept rule blocks.
	Missing int `json:"missing"`
	Blocked int `json:"blocked,omitempty"`
	// Left is how many addresses are in them and not on the allowlist, Ended of
	// those because their entry ran out.
	Left  int `json:"left"`
	Ended int `json:"ended,omitempty"`
	// Stopped is how many requests of those missing were blocked that day.
	Stopped int64 `json:"stopped,omitempty"`
	// Kept is the day the IP sets are from.
	Kept  string `json:"kept,omitempty"`
	Error string `json:"error,omitempty"`
}

// addKnown adds how the two have come apart to a digest. It is how they are
// now, so only the digest of the newest day the logs have says so.
func (e *Engine) addKnown(ctx context.Context, d *Digest) {
	if e.opts.Allowlist == nil || e.opts.blockedNeed(nil) != nil {
		return
	}
	e.refreshBlocked(time.Now())
	kept, err := e.knownNow()
	if kept == nil && err == nil {
		return
	}
	newest, late := e.NewestOf(ctx, e.DigestTables())
	if late == nil && newest.Sub(d.To) >= 24*time.Hour {
		return
	}
	out := &DigestKnown{}
	var l *allowlist.List
	if err == nil {
		if l, err = e.opts.Allowlist.Current(); err != nil {
			err = errors.New("the allowlist has a problem to fix first") // which may quote it
		}
	}
	if err == nil {
		drift := e.driftOf(l, kept.sets())
		out.Missing, out.Left, out.Ended, out.Kept = len(drift.Missing), len(drift.Left), drift.Ended, kept.kept.Format(time.DateOnly)
		e.driftPlaces(drift, e.awsRule())
		for _, x := range drift.Missing {
			out.Blocked += b2i(x.Blocked)
		}
		err = e.driftStopped(ctx, drift, func([]checkedEye) (time.Time, time.Time, error) { return d.From, d.To, nil })
		out.Stopped = drift.Stopped
	}
	switch {
	case ctx.Err() != nil:
		out.Error = digestLate
	case err != nil:
		out.Error = err.Error()
	case out.Missing == 0 && out.Left == 0:
		return
	}
	d.KnownGood = out
}

// lines are what the digest says of it.
func (k *DigestKnown) lines() (out []string) {
	switch {
	case k == nil:
		return nil
	case k.Error != "":
		return []string{"Couldn't compare the allowlist with the IP sets your country rule leaves alone: " + oneLine(k.Error)}
	}
	if k.Missing > 0 {
		s := counted(int64(k.Missing), "entry of the allowlist isn't", "entries of the allowlist aren't") + " in the IP sets your country rule leaves alone"
		if k.Blocked > 0 {
			s += fmt.Sprintf(", %s from a country it blocks", commas(int64(k.Blocked)))
		}
		if k.Stopped > 0 {
			s += ": " + counted(k.Stopped, "request", "requests") + " from " + map[bool]string{true: "it", false: "them"}[k.Missing == 1] + " blocked that day"
		}
		out = append(out, s)
	}
	if k.Left > 0 {
		s := counted(int64(k.Left), "address", "addresses") + " in those IP sets " + map[bool]string{true: "isn't", false: "aren't"}[k.Left == 1] + " on the allowlist"
		if k.Ended > 0 {
			s += fmt.Sprintf(", %s of them because the entry ran out", commas(int64(k.Ended)))
		}
		out = append(out, s)
	}
	if n := len(out) - 1; n >= 0 {
		out[n] += strings.Join([]string{". The IP sets are from ", k.Kept, ". Which, and how to put it right: Compare with AWS… in the allowlist's Review… on the page, or local-athena block --check-known-good"}, "")
	}
	return out
}
