package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// The cameback alert rule tells when an address that an abuse report was
// sent about attacks again: cameback, or cameback/6h for another window than
// an hour. It looks where a report does (abuse.go), and as for the list of
// the reports sent (abusenear.go), whatever the address does of what one
// reports counts, however little. The daily digest has a line on them too,
// of all its logs at once.

// abuseGrace is how long after a report what the address does isn't told of:
// it was at it when the report was written.
const abuseGrace = time.Hour

// maxReported is how many of the addresses reported are looked for, those
// reported last.
const maxReported = 5000

var (
	errNoNotes        = errors.New("the abuse reports sent are noted on the timeline, and there is none here")
	errNotesSealed    = errors.New("the abuse reports sent are noted on the timeline, which is encrypted: add --encrypt-cache, as the web UI has it")
	errNotesUnread    = errors.New("the abuse reports sent are noted on the timeline, which can't be read")
	errReportedHidden = errors.New("the addresses in these logs are hidden (--hide-paths), so those that were reported can't be found in them")
)

func init() {
	caughtRules["cameback"] = &caughtRule{window: time.Hour, since: true, across: true,
		one: "reported address that attacked again", many: "reported addresses that attacked again", who: "reported address", whos: "reported addresses",
		found: "that attacked again", none: "no reported address attacked again",
		needs: func(e *Engine) error { return e.opts.reportedNeed(e.hide.Load()) },
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.cameBack(ctx, []*tableSet{t}, from, to)
		},
		windows: func(b *btRun, ctx context.Context, _ DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
			return b.reportedWindows(ctx, start, w)
		}}
}

// reportedNeed says what keeps a run from telling who came back.
func (opts *Options) reportedNeed(hide *hidepaths.Rules) error {
	switch {
	case hide.Addresses():
		return errReportedHidden
	case opts.EventsSealed:
		return errNotesSealed
	case opts.EventsPath == "":
		return errNoNotes
	}
	return nil
}

// reports are the events that note a report that was sent, the newest first.
func (e *Engine) reports() ([]Event, error) {
	e.evMu.RLock()
	defer e.evMu.RUnlock()
	if e.uiEventsErr != "" {
		return nil, errNotesUnread
	}
	var out []Event
	for _, ev := range e.uiEvents {
		if ev.Reported != "" {
			out = append(out, ev)
		}
	}
	slices.SortStableFunc(out, func(x, y Event) int { return y.t.Compare(x.t) })
	return out, nil
}

// reportedBy are the addresses that had been reported before to, each from
// abuseGrace after a report until the next one on it: those reported last
// first. What the allowlist covers whole isn't among them.
func (e *Engine) reportedBy(to time.Time) ([]abuseSince, error) {
	evs, err := e.reports()
	if err != nil || len(evs) == 0 {
		return nil, err
	}
	allow, _ := e.allowList() // one with a problem leaves out nobody
	look := e.allowLookup()
	next := map[string]time.Time{}
	var out []abuseSince
	for _, ev := range evs {
		for _, addr := range strings.Fields(ev.Reported) {
			x := abuseSince{id: ev.ID + " " + addr, addr: addr, at: ev.t.Add(abuseGrace), until: next[addr], report: ev.t}
			next[addr] = ev.t
			if !x.at.Before(to) || !x.until.IsZero() && !x.until.After(x.at) || allow != nil && allow.Covers(addr, look) > 0 {
				continue
			}
			if out = append(out, x); len(out) == maxReported {
				return out, nil
			}
		}
	}
	return out, nil
}

// during is a scope's condition for [from, to).
func during(from, to time.Time) string {
	return fmt.Sprintf(" AND time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
}

// cameBack lists the addresses that had been reported and, in [from, to) of
// tables, attacked again: what each did, and when it was reported last.
func (e *Engine) cameBack(ctx context.Context, tables []*tableSet, from, to time.Time) ([]newItem, error) {
	since, err := e.reportedBy(to)
	if err != nil || len(since) == 0 {
		return nil, err
	}
	g, err := e.abuseGather(ctx, abuseScope{since: since, rng: during(from, to), in: tables})
	if err != nil {
		return nil, err
	}
	type back struct {
		abuseSince
		*abuseTally
		n int64
	}
	at := map[string]int{}
	var all []back
	for _, x := range since {
		a := g.by[x.id]
		if a == nil {
			continue
		}
		if a.whatever(); len(a.kinds) == 0 {
			continue
		}
		if i, ok := at[x.addr]; ok {
			// Reported again in between: it is told of once, by the newest.
			for _, k := range a.kinds {
				addKind(all[i].kinds, k)
			}
			continue
		}
		at[x.addr] = len(all)
		all = append(all, back{abuseSince: x, abuseTally: a})
	}
	for i := range all {
		_, all[i].n, _ = briefly(all[i].kinds)
	}
	slices.SortStableFunc(all, func(x, y back) int { return cmp.Compare(y.n, x.n) })
	var out []newItem
	for _, b := range all[:min(len(all), caughtLimit)] {
		what, _, _ := briefly(b.kinds)
		// A new report makes it new again: whether that one helped is asked anew.
		out = append(out, newItem{key: b.id, text: fmt.Sprintf("%s (%s; reported %s)", clientText(shown(ctx, "client_ip", b.addr)), what, b.report.UTC().Format("2 Jan 2006"))})
	}
	return out, nil
}

// seenElsewhere marks those of list that a rule told of on another table in
// the last day as told of on t: several logs have the same requests.
func (e *Engine) seenElsewhere(r AlertRule, t *tableSet, list []newItem, now time.Time) {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	for _, name := range e.alertTables {
		other := e.alertState[alertKey(r.Text, name)]
		if name == t.name || other == nil {
			continue
		}
		for _, it := range list {
			if at, ok := other.seen[it.key]; !ok || now.Sub(at) > suspectsForget {
				continue
			}
			key := alertKey(r.Text, t.name)
			st := e.alertState[key]
			if st == nil {
				st = &alertState{}
				e.alertState[key] = st
			}
			if st.seen == nil {
				st.seen = map[string]time.Time{}
			}
			st.seen[it.key] = now
		}
	}
}

// reportedWindows says which windows of w from start have anything of an
// address that had been reported.
func (b *btRun) reportedWindows(ctx context.Context, start time.Time, w time.Duration) (map[int64]bool, error) {
	since, err := b.e.reportedBy(b.to)
	if err != nil || len(since) == 0 {
		return nil, err
	}
	s := abuseScope{since: since, rng: during(start, b.to)}
	from, col, at := b.t.name, "", "time"
	switch name := strings.ToLower(b.t.format.Name); abuseKindOf(b.t) {
	case "flows":
		col = flowLogs[name].src
	case "signins":
		col = "sourceipaddress"
	case "findings":
		from, col, at = "(SELECT time, coalesce(last_seen, time) AS last, unnest(list_distinct(remote_ips)) AS ip FROM "+b.t.name+") AS f", "ip", "last"
	default:
		col = b.t.format.Trace.Client
	}
	src, _, _, where := s.rows(from, "", col, at)
	return b.windowsOf(ctx, "SELECT DISTINCT (epoch_us(time) - {origin}) // {w}\nFROM "+src+"\nWHERE "+where+s.rng, start, w)
}

// addCameBack adds the reported addresses that attacked again to a digest.
func (e *Engine) addCameBack(ctx context.Context, d *Digest) {
	if e.opts.reportedNeed(e.hide.Load()) != nil {
		return
	}
	var tables []*tableSet
	for _, t := range e.abuseTables() {
		if d.has(t.name) {
			tables = append(tables, t)
		}
	}
	if len(tables) == 0 {
		return
	}
	list, err := e.cameBack(ctx, tables, d.From, d.To)
	if f, ok := foundOf(ctx, "cameback", list, err); ok {
		d.CameBack = &f
	}
}

// has says that a table is in the digest.
func (d *Digest) has(table string) bool {
	return slices.ContainsFunc(d.Tables, func(x DigestTable) bool { return x.Table == table }) || slices.ContainsFunc(d.Boards, func(x DigestBoard) bool { return x.Table == table })
}

// foundLine is what a digest says of what was found in all its logs.
func foundLine(f *DigestFound) (out []string) {
	if f != nil {
		for _, l := range foundLines([]DigestFound{*f}) {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

// ReportedBlocklist makes the files to block the addresses with that were
// reported and attacked again since, those AbuseSentList says are back.
// to is what the files are for, and scope the IP set's (BlocklistRequest).
func (e *Engine) ReportedBlocklist(ctx context.Context, to, scope string) (*Blocklist, error) {
	scope, err := wafScope(scope, scopeOf(e.tablesNow()...))
	if err != nil {
		return nil, err
	}
	if to, err = blockFor(to, forOf(e.tablesNow()...)); err != nil {
		return nil, err
	}
	allow, err := e.blockAllow()
	if err != nil {
		return nil, err
	}
	sent, through, err := e.AbuseSentList(ctx)
	if err != nil {
		return nil, err
	}
	b := newBlocklist(to)
	if !through.IsZero() {
		b.To = through.Format(time.RFC3339)
	}
	m := e.blockMaker(b, allow, ownOf(to))
	if err := m.head("reported_at", "reported_to", "since_then", "requests_since", "last_seen"); err != nil {
		return nil, err
	}
	back := map[string]bool{}
	for _, r := range sent {
		b.From = r.At.UTC().Format(time.RFC3339) // the oldest is last
		for _, c := range r.Clients {
			if c.State != AbuseBack {
				continue
			}
			last := ""
			if c.Last != nil {
				last = c.Last.UTC().Format(time.RFC3339)
			}
			cidr, err := m.add(c.Client, !back[c.Client], r.At.UTC().Format(time.RFC3339), r.To, c.What, strconv.FormatInt(c.Requests, 10), last)
			if err != nil {
				return nil, err
			}
			if c.Scanned {
				m.scans(cidr)
			}
			back[c.Client] = true
		}
	}
	b.Suspects = len(back)
	until := through
	if until.IsZero() {
		until = time.Now()
	}
	return b, m.files(blockWords{
		evidence: "local-athena-reported.csv",
		what:     "Evidence: every reported address that attacked again, what it did since the report, and whether it is on the blocklist",
		scope:    scope,
		desc:     "Reported addresses that attacked again, up to " + blockTime(until) + ", from local-athena",
		who:      "addresses that attacked again after an abuse report on them",
		from:     "from logs up to " + blockTime(until),
		warn: `these addresses are
# leads, not verdicts, and one can be somebody else's after a while. Blocking
# a shared address (a corporate proxy, a NAT, a mobile carrier) blocks everyone
# behind it.`,
	})
}
