package engine

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The suspects alert rule tells of each new scanner, prober or fake crawler
// in the newest logs: a client the suspicious clients panel would flag for
// a scanning tool's user agent, asking for probe paths, or claiming to be a
// crawler from an address its company doesn't list. "New" is per table: not
// flagged by this rule in the last day. It fires again for every check that
// finds more, and resolves once a check finds none (after the quiet time).

var suspectsRe = regexp.MustCompile(`(?i)^\s*suspects\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

const (
	defaultSuspectsWindow = 15 * time.Minute
	// suspectsForget: a client flagged before is new again once this rule
	// hasn't flagged it for this long.
	suspectsForget = 24 * time.Hour
	// maxSuspectsSeen caps the clients remembered per table; past it the
	// longest unseen are forgotten.
	maxSuspectsSeen = 50000
	// suspectsListed: how many an alert names; the rest are counted.
	suspectsListed = 3
	// suspectsLimit: how many one check reads, the most suspicious first.
	suspectsLimit = 1000
)

func parseSuspectsRule(s string) (AlertRule, bool, error) {
	m := suspectsRe.FindStringSubmatch(s)
	if m == nil {
		return AlertRule{}, false, nil
	}
	r := AlertRule{Text: "suspects", Metric: "suspects", Above: true, Window: defaultSuspectsWindow}
	if m[1] != "" {
		var ok bool
		if r.Window, ok = ruleWindow(m[1], m[2]); !ok {
			return AlertRule{}, true, fmt.Errorf("alert %q: the window is from 1m to 24h", s)
		}
		if r.Window != defaultSuspectsWindow {
			r.Text += "/" + m[1] + strings.ToLower(m[2])
		}
	}
	return r, true, nil
}

// A suspect is one flagged client, with what it did.
type suspect struct {
	client         string
	tool, fake     string
	cloud          string
	bad            string // the known-bad lists it is on
	guard, level   string // the type of the worst finding with it, and how serious
	guardBy        string // whose it is: GuardDuty's, or Security Hub's
	probes         int64
	probing        bool
	attacks        int64  // requests with an attack in them
	attackKinds    string // their kinds, comma-separated
	failing, burst bool
	share4         float64 // percent of its requests answered 4xx
	peak, blocks   int64   // its busiest minute; requests the WAF blocked
	// What it got: probes and attacks answered 2xx, a login after so many
	// failed ones, records it asked for and opened, and what it took more of
	// than a busy client ("data", "files").
	probesOK, attacksOK, guesses int64
	walked, opened               int64
	more                         string
	mb, files                    int64
	traps, smuggles              int64 // requests for trap paths; that could smuggle another
	risk                         int64 // its score, 0 to 100
	// days: on how many of the last 30 it was flagged, this one too; 0
	// when on no other.
	days int64
	// The different pages it opened at an even pace, how often in seconds,
	// and for how many hours.
	paced, paceEvery int64
	paceHours        string
}

// clientText is a client column's value as an alert can show it: the
// address, written canonically, or else (a log with something odd in the
// column) only plain characters of it.
func clientText(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 64 {
			b.WriteString("…")
			break
		}
		if r == '.' || r == ':' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	if b.Len() == 0 {
		return "(no address)"
	}
	return b.String()
}

// String says what the client did, from the query's own columns only: the
// tool and crawler names come from fixed lists and the cloud labels are
// checked when the lists are read, while paths, which a scanner chooses,
// are left out.
func (s suspect) String() string {
	var why []string
	if s.bad != "" {
		why = append(why, "on "+s.bad)
	}
	if s.guard != "" {
		why = append(why, "in a "+s.guardBy+" finding: "+s.guard+", "+s.level)
	}
	if s.traps > 0 {
		why = append(why, "asked for a trap path")
	}
	if s.tool != "" {
		why = append(why, s.tool+" user agent")
	}
	if s.fake != "" {
		w := "fake " + s.fake
		if s.cloud != "" {
			w += " from " + s.cloud
		}
		why = append(why, w)
	}
	if s.attacks >= minAttacks {
		w := plural(s.attacks, "attack attempt") + " (" + strings.ReplaceAll(s.attackKinds, ", ", "; ") + ")"
		if s.attacksOK > 0 {
			w += fmt.Sprintf(" with %d answered 2xx", s.attacksOK)
		}
		why = append(why, w)
	}
	if s.probing {
		w := plural(s.probes, "probe")
		if s.probesOK > 0 {
			w += fmt.Sprintf(" with %d answered 2xx", s.probesOK)
		}
		why = append(why, w)
	}
	if s.smuggles > 0 {
		why = append(why, plural(s.smuggles, "request")+" that could smuggle another")
	}
	if s.guesses > 0 {
		why = append(why, "logged in after "+plural(s.guesses, "failed login"))
	}
	if s.walked > 0 {
		why = append(why, fmt.Sprintf("asked for %s different records and opened %s", commas(s.walked), commas(s.opened)))
	}
	if strings.Contains(s.more, "data") {
		why = append(why, "took "+fmtMB(s.mb))
	}
	if strings.Contains(s.more, "files") {
		why = append(why, "opened "+commas(s.files)+" different files or pages")
	}
	if s.paced > 0 {
		why = append(why, "opened a new page every "+fmtPause(s.paceEvery)+" for "+s.paceHours+" hours")
	}
	if s.failing {
		why = append(why, fmt.Sprintf("%.0f%% answered 4xx", s.share4))
	}
	if s.burst {
		why = append(why, fmt.Sprintf("%d requests in a minute", s.peak))
	}
	if s.blocks > 0 {
		why = append(why, fmt.Sprintf("%d blocked by the WAF", s.blocks))
	}
	if s.days > 1 {
		why = append(why, fmt.Sprintf("flagged on %d of the last %d days", s.days, recordDays))
	}
	if len(why) == 0 {
		return s.client
	}
	return s.client + " (" + strings.Join(why, ", ") + ")"
}

// newestSuspects lists the scanners, probers, attackers, known-bad addresses and fake crawlers in the
// newest window of a table's logs, the most suspicious first, and the time
// of the newest log entry.
func (e *Engine) newestSuspects(ctx context.Context, t *tableSet, window time.Duration) ([]suspect, time.Time, error) {
	var hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&hi); err != nil {
		return nil, time.Time{}, err
	}
	if hi == nil {
		return nil, time.Time{}, nil
	}
	newest := hi.UTC()
	list, err := e.suspectsIn(ctx, t, newest.Add(-window), newest, true)
	return list, newest, err
}

// suspectsIn lists the clients flagged in (from, to] of a table's logs, the
// most suspicious first: scanners, probers, attackers, known-bad addresses and fake crawlers
// only, if scan says so.
func (e *Engine) suspectsIn(ctx context.Context, t *tableSet, from, to time.Time, scan bool) ([]suspect, error) {
	to = to.Add(time.Microsecond)
	o := e.suspectOpts(false, suspectsLimit)
	o.scan, o.parts, o.geo = scan, true, false
	if !scan {
		o.taking(e, t)
	}
	q := e.securityFields(t).Replace(suspectsSQL(o))
	q = strings.NewReplacer("{t}", t.name, "{from}", tsLiteral(from), "{to}", tsLiteral(to),
		"{where}", fmt.Sprintf("time > %s AND time < %s", tsLiteral(from), tsLiteral(to))).Replace(q)
	res, err := e.Query(ctx, q, suspectsLimit, "")
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, c := range res.Columns {
		idx[c] = i
	}
	text := func(r []any, col string) string {
		i, ok := idx[col]
		if !ok || r[i] == nil {
			return ""
		}
		return TextValue(r[i], res.Types[i])
	}
	var out []suspect
	for _, r := range res.Rows {
		s := suspect{client: clientText(shown(ctx, "client_ip", text(r, "client_ip"))), tool: text(r, "tool"),
			fake: text(r, "fake_of"), cloud: text(r, "cloud"), bad: text(r, "known_bad"),
			guard: text(r, "guard_type"), level: text(r, "guard_level"), guardBy: text(r, "guard_by")}
		s.probes, _ = strconv.ParseInt(text(r, "probes"), 10, 64)
		s.probing = s.probes >= minProbes
		s.attacks, _ = strconv.ParseInt(text(r, "attacks"), 10, 64)
		s.attackKinds = text(r, "attack_kinds")
		s.failing, s.burst = text(r, "failing") == "true", text(r, "burst") == "true"
		s.share4, _ = strconv.ParseFloat(text(r, "4xx %"), 64)
		s.peak, _ = strconv.ParseInt(text(r, "peak/min"), 10, 64)
		s.blocks, _ = strconv.ParseInt(text(r, "waf_blocks"), 10, 64)
		for col, v := range map[string]*int64{"probes_ok": &s.probesOK, "attacks_ok": &s.attacksOK, "guesses": &s.guesses,
			"walked": &s.walked, "walk_opened": &s.opened, "mb": &s.mb, "files": &s.files, "traps": &s.traps, "smuggles": &s.smuggles, "risk": &s.risk, "days": &s.days, "paced": &s.paced, "pace_every": &s.paceEvery} {
			n, _ := strconv.ParseFloat(text(r, col), 64)
			*v = int64(n)
		}
		s.more, s.paceHours = text(r, "more"), text(r, "pace_hours")
		out = append(out, s)
	}
	return out, nil
}

// checkSuspects measures a suspects rule on one table and updates its
// state, adding to changes what started, came again or stopped.
func (e *Engine) checkSuspects(ctx context.Context, r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange) {
	list, newest, err := e.newestSuspects(ctx, t, r.Window)
	win := fmtWindow(r.Window)
	detail := fmt.Sprintf("%d flagged in the newest %s of logs", len(list), win)
	if len(list) == 0 {
		detail = "none flagged in the newest " + win + " of logs"
	}
	e.checkFresh(r, t, now, changes, suspectItems(list), newest, err, suspectsText, detail)
}

// A newItem is one thing a rule that tells of new things found (a
// suspicious client, a new path): its key, told of once until forgotten,
// and its words. What an unhidden rule found is in a column, on so many
// lines.
type newItem struct {
	key, text string
	in        string
	lines     int64
}

func suspectItems(list []suspect) []newItem {
	out := make([]newItem, len(list))
	for i, s := range list {
		out[i] = newItem{key: s.client, text: s.String()}
	}
	return out
}

// checkFresh updates the state of a rule that tells of new things (each
// one in list it hasn't told of in the last day): it fires while a check
// finds some, again for every check that finds more, and resolves once a
// check finds none (after the quiet time). err is the check's error, if
// it failed; newest, the time of the newest log line it read.
func (e *Engine) checkFresh(r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange, list []newItem, newest time.Time, err error,
	describe func([]newItem) string, detail string) {
	win := fmtWindow(r.Window)
	e.alertMu.Lock()
	key := alertKey(r.Text, t.name)
	st := e.alertState[key]
	if st == nil {
		st = &alertState{}
		e.alertState[key] = st
	}
	if err != nil {
		st.err = err.Error()
		e.alertMu.Unlock()
		return
	}
	st.err = ""
	if st.seen == nil {
		st.seen = map[string]time.Time{}
	}
	for c, at := range st.seen {
		if now.Sub(at) > suspectsForget {
			delete(st.seen, c)
		}
	}
	var fresh []newItem
	for _, s := range list {
		if _, ok := st.seen[s.key]; !ok {
			fresh = append(fresh, s)
		}
		st.seen[s.key] = now
	}
	if len(st.seen) > maxSuspectsSeen {
		forgetOldest(st.seen, len(st.seen)-maxSuspectsSeen)
	}

	n := len(fresh)
	text := describe(fresh)
	st.value, st.detail, st.num, st.hasNum, st.logTo = text, detail, float64(n), true, newest

	firing := n > 0
	again := false
	switch {
	case firing && st.firing:
		// More of them while it fires: told of too.
		again = true
		st.clearSince = time.Time{}
		if st.episode != nil && float64(n) > st.peak {
			st.peak, st.episode.Peak = float64(n), text
		}
	case !firing && st.firing && e.opts.AlertQuiet > 0:
		if st.clearSince.IsZero() {
			st.clearSince = now
		}
		if now.Sub(st.clearSince) < e.opts.AlertQuiet {
			firing = true
		}
	}
	if firing == st.firing && !again {
		e.alertMu.Unlock()
		return
	}
	var peak, msg string
	if !again {
		st.firing = firing
		st.clearSince = time.Time{}
		if firing {
			ep := &AlertEpisode{Rule: r.Text, Table: t.name, Start: now.UTC().Format(time.RFC3339), Value: text, Peak: text, start: now}
			st.episode, st.peak, st.since = ep, float64(n), now
			st.fired++
			st.logFrom = newest.Add(-r.Window)
			e.alertHistory = append(e.alertHistory, ep)
			if len(e.alertHistory) > maxAlertHistory {
				e.alertHistory = e.alertHistory[len(e.alertHistory)-maxAlertHistory:]
			}
		} else if ep := st.episode; ep != nil {
			peak = ep.Peak
			ep.End = now.UTC().Format(time.RFC3339)
			ep.Seconds = now.Sub(ep.start).Seconds()
			st.episode = nil
		}
	}
	switch {
	case !firing:
		msg = fmt.Sprintf("Resolved %s after %s: %s (%s) in %s", r.Text, fmtLasted(now.Sub(st.since)), text, detail, t.name)
	default:
		msg = fmt.Sprintf("Alert %s: %s, in the newest %s of logs in %s", r.Text, text, win, t.name)
	}
	a := Alert{Rule: r.Text, Table: t.name, Firing: firing, Value: text, Detail: detail, Peak: peak}
	change := AlertChange{Alert: a, Message: msg, Started: st.since}
	if firing {
		change.Since = st.since.UTC().Format(time.RFC3339)
	} else {
		change.Lasted = now.Sub(st.since)
	}
	*changes = append(*changes, change)
	e.alertMu.Unlock()
	at := newest
	if at.IsZero() {
		at = now
	}
	e.markAlert(at, msg)
}

// suspectsText says what a check found: the first few new suspicious
// clients by name, and how many more.
func suspectsText(fresh []newItem) string {
	return freshText(fresh, "new suspicious client", "no new suspicious clients", suspectsListed)
}

// freshText says what a check found: n of noun, the first listed of them
// by name, and how many more; none if it found none.
func freshText(fresh []newItem, noun, none string, listed int) string {
	if len(fresh) == 0 {
		return none
	}
	return plural(int64(len(fresh)), noun) + ": " + freshNames(fresh, listed)
}

// freshNames are the first listed of what a check found, and how many more.
func freshNames(fresh []newItem, listed int) string {
	names := make([]string, 0, listed)
	for i, s := range fresh {
		if i == listed {
			break
		}
		names = append(names, s.text)
	}
	text := strings.Join(names, ", ")
	if n := len(fresh); n > listed {
		text += fmt.Sprintf(" and %d more", n-listed)
	}
	return text
}

// forgetOldest removes the n entries seen longest ago.
func forgetOldest(seen map[string]time.Time, n int) {
	type entry struct {
		k string
		t time.Time
	}
	all := make([]entry, 0, len(seen))
	for k, t := range seen {
		all = append(all, entry{k, t})
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].t.Equal(all[j].t) {
			return all[i].t.Before(all[j].t)
		}
		return all[i].k < all[j].k
	})
	for _, en := range all[:n] {
		delete(seen, en.k)
	}
}
