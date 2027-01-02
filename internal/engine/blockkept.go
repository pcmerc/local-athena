package engine

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// The blocklist alert rule tells when an address on a block list in AWS gets
// in again: blocklist, or blocklist/6h for another window than an hour. The
// list is one that was kept for it, on the page or with --blocklist FILE, as
// local-athena never asks AWS for it. Who gets in is told as a check of a
// block does (blockcheck.go), and the daily digest has a line on them.
//
// AWS doesn't say since when an address is on a list, and what one did before
// is no failing of the block. So each is kept with the time from which the
// block should have worked: what the person who kept the list says, or, from
// a file, when the file first had it.
//
// A rule on countries is kept next to it, in the same file (countrykept.go),
// the IP sets that one leaves alone (knownkept.go), and the records that are
// watched (watched.go).

const (
	blockedKind = "local-athena kept block list"
	// blockedName tells a sealed one from the events, whose key is the same.
	blockedName = "blocklist"
	blockedLock = ".blocklist.lock"
	// maxBlockedFile caps what is read of the kept list, and maxBlockSource
	// of --blocklist's file, as on the page.
	maxBlockedFile = 4 << 20
	maxBlockSource = 1 << 20
	// blockGrace is how long AWS may take to put a change into effect
	// everywhere.
	blockGrace = 10 * time.Minute
	// blockSettle is how long a file may be half written before that is told:
	// what the AWS CLI prints goes into it as it comes.
	blockSettle = 2 * time.Minute
	// maxBlockSince is how many times a check tells apart.
	maxBlockSince = 12
)

var (
	errBlockedHidden = errors.New("the addresses in these logs are hidden (--hide-paths), so those on a block list can't be found in them")
	errBlockedSealed = errors.New("the block list that is kept is encrypted: add --encrypt-cache, as the web UI has it")
	errBlockedNoKeep = errors.New("there is nowhere to keep a block list")
	errBlockedUnread = errors.New("the block list that is kept can't be read")
	// ErrBlockedFromFile is for a list that can only be changed in its file.
	ErrBlockedFromFile = errors.New("the block list is the one --blocklist names: change that file")
)

// keptList is a block list as it is kept. It isn't changed once made.
type keptList struct {
	Kind string `json:"kind"`
	// Of is what it is of, if it said: waf, firewall or acl.
	Of        string        `json:"of,omitempty"`
	Kept      string        `json:"kept"`
	Addresses []keptAddress `json:"addresses"`
	// Rule is the rule on countries that is kept besides.
	Rule *keptRule `json:"country_rule,omitempty"`
	// Known are the IP sets that rule leaves alone (knownkept.go).
	Known *keptKnown `json:"known_good,omitempty"`
	// Watched are the records that are watched (watched.go).
	Watched *keptWatched `json:"watched,omitempty"`
	kept    time.Time
}

// blockSource is where a list that is kept comes from, given at the start: a
// file, as it was read, and why it can't be, since when.
type blockSource struct {
	stamp os.FileInfo
	err   string
	bad   time.Time
}

type keptAddress struct {
	Address string `json:"address"`
	// Since is from when on the block should have worked for it.
	Since  string `json:"since"`
	prefix netip.Prefix
	since  time.Time
}

// BlockKept sums up the block list that is kept.
type BlockKept struct {
	Kind      string `json:"kind,omitempty"`
	Addresses int    `json:"addresses"`
	// Kept is when it was, and Since from when on the first of them should
	// have been blocked.
	Kept  string `json:"kept"`
	Since string `json:"since"`
	// File: it is --blocklist's, and changes with that.
	File bool `json:"file,omitempty"`
	// Unread is how much of the list looks like an address and isn't one.
	Unread int `json:"unread,omitempty"`
	// Watched: an alert rule of this run tells of it.
	Watched bool `json:"watched"`
}

func init() {
	caughtRules["blocklist"] = &caughtRule{window: time.Hour, since: true, across: true,
		one: "blocked address that still gets in", many: "blocked addresses that still get in", who: "blocked address", whos: "blocked addresses",
		found: "that got through", none: "no address on the block list got in",
		needs: func(e *Engine) error {
			if err := e.opts.blockedNeed(e.hide.Load()); err != nil {
				return err
			}
			return e.blockedProblem()
		},
		idle: (*Engine).blockedIdle,
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.blockedIn(ctx, []*tableSet{t}, from, to)
		},
		windows: func(b *btRun, ctx context.Context, _ DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.blockedWindows(ctx, start, w)
		}}
}

// blockedNeed says what keeps a run from telling who on a list gets in.
func (opts *Options) blockedNeed(hide *hidepaths.Rules) error {
	switch {
	case hide.Addresses():
		return errBlockedHidden
	case opts.BlockedSealed:
		return errBlockedSealed
	case opts.BlockedPath == "":
		return errBlockedNoKeep
	}
	return nil
}

// tellsBlocks says that a log can tell who got through a block of some kind.
func tellsBlocks(t *tableSet) bool {
	return blockEyeOf(t, blockAny) != nil || blockEyeOf(t, "acl") != nil
}

// blockedOf is what the list is taken to be of, as a check takes it.
func (l *keptList) of(tables []*tableSet) string {
	if l.Of != "" {
		return l.Of
	}
	if slices.ContainsFunc(tables, func(t *tableSet) bool { return blockEyeOf(t, blockAny) != nil }) {
		return blockAny
	}
	return "acl"
}

// ------------------------------------------------------------------- keeping

// readBlocked reads the list kept in the file at path, sealed with key unless
// that is nil; nil if there is none.
func readBlocked(path string, key *sealed.Key) (*keptList, error) {
	b, err := plainfile.ReadFile(path, maxBlockedFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil && key != nil {
		b, err = key.OpenFor(b, blockedName)
	}
	if err != nil {
		return nil, err
	}
	return parseKept(b)
}

func parseKept(b []byte) (l *keptList, err error) {
	l = &keptList{}
	if err := json.Unmarshal(b, l); err != nil {
		return nil, err
	}
	without := len(l.Addresses) == 0 && (l.Of == onlyCountries && l.Rule != nil || l.Of == onlyKnown && l.Known != nil || l.Of == onlyWatched && l.Watched != nil)
	if l.kept, err = time.Parse(time.RFC3339, l.Kept); err != nil || !slices.Contains([]string{"", "waf", "firewall", "acl"}, l.Of) && blockNames[l.Of] == "" && !without || len(l.Addresses) > MaxBlocklist {
		return nil, errors.New("it isn't as local-athena writes it")
	}
	if l.Rule != nil {
		if err := l.Rule.read(); err != nil {
			return nil, err
		}
	}
	if l.Known != nil {
		if err := l.Known.read(); err != nil {
			return nil, err
		}
	}
	if l.Watched != nil {
		if err := l.Watched.read(); err != nil {
			return nil, err
		}
	}
	for i := range l.Addresses {
		a := &l.Addresses[i]
		var ok bool
		if a.prefix, ok = blockedPrefix(a.Address); ok && a.prefix.Bits() > 0 {
			a.since, err = time.Parse(time.RFC3339, a.Since)
		}
		if !ok || a.prefix.Bits() == 0 || err != nil {
			return nil, errors.New("it isn't as local-athena writes it")
		}
	}
	return l, nil
}

func saveBlocked(path string, l *keptList, key *sealed.Key) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if key != nil {
		if b, err = key.SealFor(b, blockedName); err != nil {
			return err
		}
	}
	return writePrivate(path, b, ".blocklist-*")
}

// keepList is list as it is kept from now on. since is from when on the block
// should have worked for an address that was isn't about: nil, or the list
// that was kept.
func keepList(list *blockedList, was *keptList, since, now time.Time) *keptList {
	l := &keptList{Kind: blockedKind, Of: list.kind, kept: now.UTC().Truncate(time.Second)}
	l.Kept = l.kept.Format(time.RFC3339)
	known := map[netip.Prefix]time.Time{}
	if was != nil {
		for _, a := range was.Addresses {
			known[a.prefix] = a.since
		}
	}
	for _, p := range list.addrs {
		at, ok := known[p]
		if !ok {
			at = since.UTC().Truncate(time.Second)
		}
		l.Addresses = append(l.Addresses, keptAddress{Address: p.String(), Since: at.Format(time.RFC3339), prefix: p, since: at})
	}
	return l
}

func (l *keptList) same(o *keptList) bool {
	return l != nil && o != nil && l.Of == o.Of && l.Rule.same(o.Rule) && l.Known.same(o.Known) && l.Watched.same(o.Watched) && slices.EqualFunc(l.Addresses, o.Addresses, func(a, b keptAddress) bool { return a.prefix == b.prefix && a.since.Equal(b.since) })
}

// editBlocked changes which list is kept: fn gets the one there is, and nil
// for either is none. Another local-athena can do so too, at any time.
func (e *Engine) editBlocked(fn func(was *keptList) (*keptList, error)) error {
	if e.opts.BlockedSealed {
		return errBlockedSealed
	}
	if e.opts.BlockedPath == "" {
		return errBlockedNoKeep
	}
	dir := filepath.Dir(e.opts.BlockedPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return filelock.Hold(filepath.Join(dir, blockedLock), closedPatience, func() error {
		was, err := readBlocked(e.opts.BlockedPath, e.opts.EventsKey)
		if err != nil {
			return fmt.Errorf("%w: %s", errBlockedUnread, withoutPath(err))
		}
		l, err := fn(was)
		if err != nil {
			return err
		}
		switch {
		case l == nil:
			if err := os.Remove(e.opts.BlockedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		case !l.same(was):
			if err := saveBlocked(e.opts.BlockedPath, l, e.opts.EventsKey); err != nil {
				return err
			}
		}
		e.setBlocked(l)
		e.blockedStamp, e.blockedErr = stampOf(e.opts.BlockedPath), ""
		return nil
	})
}

// loadBlocked reads the list that is kept, and the file it is from, and so for
// the rule on countries. The error says of which flag it is.
func (e *Engine) loadBlocked(now time.Time) error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if e.opts.BlockedPath == "" || e.opts.BlockedSealed {
		return nil
	}
	e.readKept()
	if e.opts.Blocklist != "" {
		if err := e.readBlockSource(now); err != nil {
			return fmt.Errorf("--blocklist: %w", err)
		}
	}
	if e.opts.CountryRule != "" {
		if err := e.readRuleSource(now); err != nil {
			return fmt.Errorf("--country-rule: %w", err)
		}
	}
	if e.opts.KnownSets != "" {
		if err := e.readKnownSource(now); err != nil {
			return fmt.Errorf("--known-good-sets: %w", err)
		}
	}
	return nil
}

// readKept reads the list as it is kept now. blockedMu must be held.
func (e *Engine) readKept() {
	e.blockedStamp = stampOf(e.opts.BlockedPath)
	l, err := readBlocked(e.opts.BlockedPath, e.opts.EventsKey)
	if err != nil {
		e.setBlocked(nil)
		e.blockedErr = errBlockedUnread.Error() + ": " + withoutPath(err)
		return
	}
	e.setBlocked(l)
	e.blockedErr = ""
}

// setBlocked has l as what is kept. blockedMu must be held.
func (e *Engine) setBlocked(l *keptList) {
	e.blocked = l
	e.watch(l.rest().watched)
}

// readBlockSource keeps what --blocklist's file has. blockedMu must be held.
func (e *Engine) readBlockSource(now time.Time) error {
	path := e.opts.Blocklist
	fi := stampOf(path)
	b, err := plainfile.ReadFile(path, maxBlockSource)
	if err != nil {
		return err
	}
	list, err := parseBlocked(string(b))
	if errors.Is(err, ErrCountryList) {
		return errors.New("that is a rule for countries: give it with --country-rule")
	} else if err != nil {
		return err
	}
	// What is new on it was blocked by when the file was written.
	since := now
	if fi != nil && fi.ModTime().Before(now) {
		since = fi.ModTime()
	}
	if err := e.editBlocked(func(was *keptList) (*keptList, error) {
		return keepList(list, was, since.Add(blockGrace), now).put(was.rest()), nil
	}); err != nil {
		return err
	}
	e.blockFrom.stamp, e.blockUnread = fi, list.unread
	return nil
}

// refreshBlocked has the list that another local-athena kept since, or that
// --blocklist's file has now. A file that can't be read, or is only half
// there, leaves the list as it was, and is told of when it stays so.
func (e *Engine) refreshBlocked(now time.Time) {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if e.opts.BlockedPath == "" || e.opts.BlockedSealed {
		return
	}
	if !sameStamp(e.blockedStamp, stampOf(e.opts.BlockedPath)) {
		e.readKept()
	}
	if e.opts.Blocklist != "" {
		e.blockFrom.refresh(stampOf(e.opts.Blocklist), e.blocked != nil && len(e.blocked.Addresses) > 0, now, e.readBlockSource, "the block list --blocklist names")
	}
	if e.opts.CountryRule != "" {
		var fi os.FileInfo
		if e.ruleFrom.stamp != nil {
			fi = stampOf(e.opts.CountryRule)
		}
		e.ruleFrom.refresh(fi, e.blocked.rule() != nil, now, e.readRuleSource, "the file --country-rule names")
	}
	if e.opts.KnownSets != "" {
		e.knownFrom.refresh(stampOf(e.opts.KnownSets), e.blocked.known() != nil, now, e.readKnownSource, "the file --known-good-sets names")
	}
}

// refresh reads the file again unless it is as it was, there. what is it in
// words.
func (s *blockSource) refresh(fi os.FileInfo, there bool, now time.Time, read func(time.Time) error, what string) {
	if sameStamp(s.stamp, fi) && there {
		s.err = ""
		return
	}
	err := read(now)
	switch {
	case err == nil:
		s.err, s.bad = "", time.Time{}
	case s.bad.IsZero():
		s.bad = now
	case now.Sub(s.bad) > blockSettle:
		s.err = what + " can't be read: " + withoutPath(err)
	}
}

// withoutPath is an error without the file it is about: alerts and digests
// go to others.
func withoutPath(err error) string {
	if p := (*os.PathError)(nil); errors.As(err, &p) {
		err = p.Err
	}
	return err.Error()
}

// blockedProblem says why there is no telling who gets in, or nil.
func (e *Engine) blockedProblem() error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if s := cmp.Or(e.blockedErr, e.blockFrom.err); s != "" {
		return errors.New(s)
	}
	return nil
}

// blockedNow is the list of addresses that is kept, or nil.
func (e *Engine) blockedNow() *keptList {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	if e.blocked == nil || len(e.blocked.Addresses) == 0 {
		return nil
	}
	return e.blocked
}

// KeptBlocklist sums up the block list that is kept: nil for none.
func (e *Engine) KeptBlocklist() (*BlockKept, error) {
	e.refreshBlocked(time.Now())
	if err := e.opts.blockedNeed(nil); err != nil {
		return nil, err
	}
	if err := e.blockedProblem(); err != nil {
		return nil, err
	}
	l := e.blockedNow()
	if l == nil {
		return nil, nil
	}
	k := &BlockKept{Kind: l.Of, Addresses: len(l.Addresses), Kept: l.Kept, File: e.opts.Blocklist != "",
		Watched: slices.ContainsFunc(e.opts.Alerts, func(r AlertRule) bool { return r.Metric == "blocklist" })}
	first := l.Addresses[0].since
	for _, a := range l.Addresses {
		if a.since.Before(first) {
			first = a.since
		}
	}
	k.Since = first.Format(time.RFC3339)
	if k.File {
		e.blockedMu.Lock()
		k.Unread = e.blockUnread
		e.blockedMu.Unlock()
	}
	return k, nil
}

// listOf is the block list a check is of.
func (e *Engine) listOf(req BlockCheckRequest) (*blockedList, error) {
	if !req.Kept {
		return parseBlocked(req.List)
	}
	if _, err := e.KeptBlocklist(); err != nil {
		return nil, err
	}
	l := e.blockedNow()
	if l == nil {
		return nil, errors.New("no block list is kept any more")
	}
	list := &blockedList{kind: l.Of}
	for _, a := range l.Addresses {
		list.addrs = append(list.addrs, a.prefix)
	}
	return list, nil
}

// KeepBlocklist keeps a block list for the blocklist alert, in place of the
// one there was. The block should work from the start of the time that is
// asked for, as in a check of it, or from now on.
func (e *Engine) KeepBlocklist(ctx context.Context, req BlockCheckRequest) (*BlockKept, error) {
	if e.opts.Blocklist != "" {
		return nil, ErrBlockedFromFile
	}
	if err := e.opts.blockedNeed(e.hide.Load()); err != nil {
		return nil, err
	}
	list, err := parseBlocked(req.List)
	if err != nil {
		return nil, err
	}
	from, err := e.keptFrom(ctx, req, list.kind)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := e.replaceBlocked(func(was *keptList) *keptList { return keepList(list, nil, from, now).put(was.rest()) }); err != nil {
		return nil, err
	}
	k, err := e.KeptBlocklist()
	if k != nil {
		k.Unread = list.unread
	}
	return k, err
}

// keptFrom is from when on a block that is kept should have worked: the start
// of the time that is asked for, in the logs for one of kind, or now.
func (e *Engine) keptFrom(ctx context.Context, req BlockCheckRequest, kind string) (time.Time, error) {
	if req.Last == 0 && req.From == "" {
		return time.Now(), nil
	}
	eyes, _, err := e.blockEyes(ctx, kind)
	if err != nil {
		return time.Time{}, err
	}
	from, _, err := blockSpan(req, eyes)
	return from, err
}

// ForgetBlocklist keeps no block list any more.
func (e *Engine) ForgetBlocklist() error {
	if e.opts.Blocklist != "" {
		return ErrBlockedFromFile
	}
	return e.replaceBlocked(func(was *keptList) *keptList { return (*keptList)(nil).put(was.rest()) })
}

// replaceBlocked is for the owner, who is told which file is in the way.
func (e *Engine) replaceBlocked(fn func(was *keptList) *keptList) error {
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	err := e.editBlocked(func(was *keptList) (*keptList, error) { return fn(was), nil })
	if errors.Is(err, errBlockedUnread) {
		return fmt.Errorf("%w. To start over, delete %s", err, e.opts.BlockedPath)
	}
	return err
}

// takeBlocked takes over the list, the rule on countries, its IP sets and the
// watched records that a run without EventsKey kept, each of the first three
// unless the encrypted one was kept later. It returns how many addresses,
// countries and IP sets that is.
func (e *Engine) takeBlocked(path string) (int, error) {
	was, err := readBlocked(path, nil)
	if err != nil || was == nil {
		return 0, err
	}
	e.blockedMu.Lock()
	defer e.blockedMu.Unlock()
	there, err := readBlocked(e.opts.BlockedPath, e.opts.EventsKey)
	if err != nil {
		return 0, errors.New("the encrypted block list can't be read")
	}
	list, n, watched := joinKept(there, was)
	if n+watched == 0 {
		return 0, nil
	}
	if e.opts.LeavePlain {
		e.setBlocked(list)
		return 0, nil
	}
	if err := e.editBlocked(func(*keptList) (*keptList, error) { return list, nil }); err != nil {
		return 0, err
	}
	if got, err := readBlocked(e.opts.BlockedPath, e.opts.EventsKey); err != nil {
		return 0, err
	} else if !list.same(got) {
		return 0, errors.New("the encrypted copy doesn't read the same")
	}
	e.taken.Watched = watched
	return n, nil
}

// ----------------------------------------------------------------- telling

// blockedOn says whether the rule is checked on t: the list is of something
// that t can tell of. Without a list a rule of security's says nothing.
func (e *Engine) blockedOn(r AlertRule, t *tableSet) bool {
	l := e.blockedNow()
	if l == nil {
		return !r.set || e.blockedProblem() != nil
	}
	return blockEyeOf(t, l.of(e.tablesNow())) != nil
}

// blockedIdle says why nothing can be told of the logs up to to.
func (e *Engine) blockedIdle(to time.Time) string {
	l := e.blockedNow()
	switch {
	case l == nil:
		return "no block list is kept: keep one in Check a block…, or name its file with --blocklist"
	case !slices.ContainsFunc(l.Addresses, func(a keptAddress) bool { return a.since.Before(to) }):
		return "the block list is newer than these logs"
	}
	return ""
}

// blockTimes are the times from which on addresses count in [from, to), each
// with the entries it is of. When there are more than a check tells apart,
// some wait for a little longer.
func (l *keptList) blockTimes(from, to time.Time) (at []time.Time, of [][]int) {
	by := map[time.Time][]int{}
	for i, a := range l.Addresses {
		if s := later(from, a.since); s.Before(to) {
			by[s] = append(by[s], i)
		}
	}
	for s := range by {
		at = append(at, s)
	}
	slices.SortFunc(at, time.Time.Compare)
	if n := len(at); n > maxBlockSince {
		var few []time.Time
		for k := range maxBlockSince {
			part := at[k*n/maxBlockSince : (k+1)*n/maxBlockSince]
			last := part[len(part)-1]
			for _, s := range part[:len(part)-1] {
				by[last] = append(by[last], by[s]...)
			}
			few = append(few, last)
		}
		at = few
	}
	for _, s := range at {
		slices.Sort(by[s])
		of = append(of, by[s])
	}
	return at, of
}

// onList are the addresses a log has in [from, to) that the entries of list
// numbered in of cover.
func (e *Engine) onList(ctx context.Context, x checkedEye, set blockedSet, from, to time.Time) (who []string, err error) {
	q := "SELECT DISTINCT who FROM (\n  " + strings.ReplaceAll(x.rows, "{range}", betweenSQL(from, to)) + "\n)\nWHERE who IS NOT NULL"
	err = e.eachWho(ctx, q, func(rows *sql.Rows) error {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		on := false
		if set.each(s, func(int) { on = true }); on {
			who = append(who, s)
		}
		return nil
	})
	return who, err
}

func betweenSQL(from, to time.Time) string {
	return fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
}

// blockedIn lists the entries of the kept list that got in, in [from, to) of
// tables, and still do by the end of it: how often, and what let them in.
func (e *Engine) blockedIn(ctx context.Context, tables []*tableSet, from, to time.Time) ([]newItem, error) {
	l := e.blockedNow()
	if l == nil {
		return nil, nil
	}
	kind := l.of(e.tablesNow())
	type open struct {
		CheckedPlace
		what string
		sure bool // AWS WAF's own log, which says why
	}
	found := map[int]open{}
	at, of := l.blockTimes(from, to)
	for _, t := range tables {
		eye := blockEyeOf(t, kind)
		if eye == nil {
			continue
		}
		x := checkedEye{eye, UnblockLog{Table: t.name}}
		what := "request"
		if eye.conns {
			what = "connection"
		}
		for i, start := range at {
			var prefixes []netip.Prefix
			for _, n := range of[i] {
				prefixes = append(prefixes, l.Addresses[n].prefix)
			}
			set := newBlockedSet(prefixes)
			who, err := e.onList(ctx, x, set, start, to)
			if err != nil {
				return nil, err
			}
			if len(who) == 0 {
				continue
			}
			places, _, err := e.checkedIn(ctx, x, set, betweenSQL(start, to), who)
			if err != nil {
				return nil, err
			}
			for at, clients := range places {
				p := checkedPlace(at, clients)
				if p.State != BlockOpen {
					continue
				}
				// Several logs, and several load balancers in one, can have
				// the same requests: the one that says most tells.
				n, was := of[i][at.entry], found[of[i][at.entry]]
				if was.Table == "" || eye.wafs && !was.sure || eye.wafs == was.sure && cmp.Or(cmp.Compare(p.Through, was.Through), cmp.Compare(was.Where, p.Where)) > 0 {
					found[n] = open{p, what, eye.wafs}
				}
			}
		}
	}
	var order []int
	for n := range found {
		order = append(order, n)
	}
	slices.SortFunc(order, func(x, y int) int { return cmp.Or(cmp.Compare(found[y].Through, found[x].Through), cmp.Compare(x, y)) })
	var out []newItem
	for _, n := range order[:min(len(order), caughtLimit)] {
		p, a := found[n], l.Addresses[n]
		did := plural(p.Through, p.what) + " let in"
		if p.Clients > 1 {
			did = fmt.Sprintf("%s of its addresses, %s", commas(int64(p.Open)), did)
		}
		if len(p.Why) > 0 {
			did += ": " + plainPath(p.Why[0])
		}
		if p.Where != "" {
			did += ", at `" + plainPath(shown(ctx, "elb", p.Where)) + "`"
		}
		out = append(out, newItem{key: a.Address, text: shownPrefix(ctx, a.prefix) + " (" + did + ")"})
	}
	return out, nil
}

// shownPrefix is an entry as an alert shows it: an address without its /32.
func shownPrefix(ctx context.Context, p netip.Prefix) string {
	s := clientText(shown(ctx, "client_ip", p.Addr().String()))
	if !p.IsSingleIP() {
		s += fmt.Sprintf("/%d", p.Bits())
	}
	return s
}

// blockedWindows says which windows of w from start have anything of an
// address that was on the list.
func (b *btRun) blockedWindows(ctx context.Context, start time.Time, w time.Duration) (map[int64]bool, error) {
	l := b.e.blockedNow()
	if l == nil {
		return nil, errors.New("no block list is kept: keep one in Check a block…, or name its file with --blocklist")
	}
	eye := blockEyeOf(b.t, l.of(b.e.tablesNow()))
	if eye == nil {
		return nil, nil
	}
	x := checkedEye{eye, UnblockLog{Table: b.t.name}}
	var prefixes []netip.Prefix
	for _, a := range l.Addresses {
		prefixes = append(prefixes, a.prefix)
	}
	who, err := b.e.onList(ctx, x, newBlockedSet(prefixes), start, b.to)
	if err != nil || len(who) == 0 {
		return nil, err
	}
	return b.windowsOf(ctx, "SELECT DISTINCT (epoch_us(time) - {origin}) // {w}\nFROM (\n  "+strings.ReplaceAll(x.rows, "{range}", betweenSQL(start, b.to))+
		"\n)\nWHERE who IN ("+sqlStrings(who)+") AND got_in", start, w)
}

// addBlocked adds the addresses on the kept list that got in to a digest.
func (e *Engine) addBlocked(ctx context.Context, d *Digest) {
	e.refreshBlocked(time.Now())
	l := e.blockedNow()
	if e.opts.blockedNeed(e.hide.Load()) != nil || l == nil && e.blockedProblem() == nil || l != nil && e.blockedIdle(d.To) != "" {
		return
	}
	var tables []*tableSet
	for _, t := range e.tablesNow() {
		if tellsBlocks(t) && d.has(t.name) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return
	}
	list, err := e.blockedIn(ctx, tables, d.From, d.To)
	if err == nil {
		err = e.blockedProblem()
	}
	if f, ok := foundOf(ctx, "blocklist", list, err); ok {
		d.GotIn = &f
	}
}
