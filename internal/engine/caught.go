package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/redact"
)

// The alert rules that tell of each new client, or path, that one of the
// checks for data being taken and for what got through finds in the newest
// logs: walking and bulk (taking.go), exposed, attacks and guessed
// (gotin.go). "New" is as for suspects: not told of in the last day.
//
//	walking      a client that opens one record after another
//	bulk         a client that takes far more data or files than the others
//	exposed      a secret file or admin page that was answered
//	attacks      a client whose attack was answered 2xx
//	guessed      a login that worked after many that failed
//	traps        a client that asked for a trap path (traps.go)
//	steady       a client that keeps an even pace for hours (steady.go)
//	groups       clients that do together what is too little alone (groups.go)
//	smuggling    a client whose requests could smuggle another (smuggling.go)
//	mistaken     a rule of Cloudflare's that turns real visitors away
//	             (mistaken.go)
//	rotating     a bot that changes address, in Cloudflare's logs
//	             (fingerprints.go)
//	repeat       a client flagged on earlier days that is back (offenders.go)
//	cameback     an address you reported that attacked again (cameback.go)
//	blocklist    an address on your block list that gets in (blockkept.go)
//	blockedcountries a country your rule blocks that gets in, and
//	turnedaway   a user of yours that it turned away (countrykept.go)
//	watched      who opened a record that is watched (watched.go)
//	countries    a country you don't serve that was given something, and
//	countries:logins, one that someone logged in from (traps.go)
//	newcountries a country that is new or well up (newcountries.go)
//
// Each takes a window: walking/6h.

// A caughtRule is one of them.
type caughtRule struct {
	window time.Duration // unless given,
	least  time.Duration // and no shorter than this (0: a minute)
	// one and many are what it finds: "1 new …", "2 new …".
	one, many string
	// found and none are what a check says of its window: "2 clients
	// flagged for …", "no client …".
	found, none string
	// who is what it is about: a client, a path.
	who  string
	whos string // several of them; "" for who with an s
	// needs is what it can't do without: a setting, a list.
	needs func(e *Engine) error
	// idle says why it can't find anything in logs up to to, or "".
	idle func(e *Engine, to time.Time) string
	list func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error)
	// kinds are the kinds of log it is for besides HTTP, or in its place
	// (boardcaught.go): part is list for the rows a rule is for, and windows
	// what might is. With both, each is for its own kind.
	kinds   []string
	part    func(e *Engine, ctx context.Context, t *tableSet, about DashboardFilter, from, to time.Time) ([]newItem, error)
	windows func(b *btRun, ctx context.Context, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error)
	// before is how much of the logs from before a window it takes to tell
	// what is new in it.
	before time.Duration
	// ahead: that is of logs from before all of the time it looks at, and not
	// just its end. What it finds is new or has become more, and the rule's
	// words for it say so.
	ahead bool
	// usual: that is to know what is usual, and what it finds was there
	// before, so a digest doesn't call it new.
	usual bool
	// once: several logs can have the same requests, and it tells of each once,
	// by the first of them, as those across do.
	once bool
	// since: a check looks back to the one before, however long ago that
	// was, for what is there once.
	since bool
	// across: it looks in every kind of log a report is made from, which
	// can have the same requests, and tells of each once. A digest has one
	// line on them for all its logs (cameback.go).
	across bool
	// ready brings what list reads next to the logs up to date over [from,
	// to), if it reads any.
	ready func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) error
	// might is what a window needs before the rule can find anything in it:
	// SQL for the requests that count, and for whether there are enough, of
	// n, how many each client sent, and b, their bytes. A replay reads only
	// those windows in full, a query each.
	might func(e *Engine, t *tableSet) (request, enough string)
	// halves: a replay's windows overlap by half, for what goes on for
	// long and would be cut in two.
	halves bool
}

// find is what a rule finds in [from, to).
func (c *caughtRule) find(e *Engine, ctx context.Context, r AlertRule, t *tableSet, from, to time.Time) ([]newItem, error) {
	if c.part != nil && (c.list == nil || r.Kind != "") {
		return c.part(e, ctx, t, r.about(), from, to)
	}
	return c.list(e, ctx, t, from, to)
}

// newFrom is the time that there must be logs from long enough before, to tell
// what is new in [from, to).
func (c *caughtRule) newFrom(from, to time.Time) time.Time {
	if c.ahead {
		return from
	}
	return to
}

// ofBoard says whether t is a log of one of its kinds.
func (c *caughtRule) ofBoard(t *tableSet) bool {
	return slices.Contains(c.kinds, strings.ToLower(t.format.Name))
}

func (c *caughtRule) count(n int64) string {
	if n != 1 && c.whos != "" {
		return strconv.FormatInt(n, 10) + " " + c.whos
	}
	return plural(n, c.who)
}

var caughtRules = map[string]*caughtRule{
	"walking": {window: time.Hour, one: "client walking through records", many: "clients walking through records", who: "client",
		found: "opening many different records", none: "no client walked through records", list: (*Engine).walkersIn,
		might: func(e *Engine, t *tableSet) (string, string) {
			return e.takingOpts(t, nil).mayBeRecord(), "max(n) >= " + strconv.Itoa(byCodes(minWalked))
		}},
	"bulk": {window: time.Hour, one: "client taking far more than the others", many: "clients taking far more than the others", who: "client",
		found: "taking far more than the others", none: "no client took far more than the others", list: (*Engine).bulkIn,
		might: func(*Engine, *tableSet) (string, string) {
			return "true", "max(n) >= " + strconv.Itoa(byCodes(minBulkFiles)) + " OR max(b) >= " + strconv.Itoa(minBulkBytes)
		}},
	"exposed": {window: defaultSuspectsWindow, one: "secret file or admin page answered", many: "secret files or admin pages answered", who: "path",
		found: "only scanners ask for answered", none: "no secret file or admin page was answered", list: (*Engine).exposedIn,
		might: func(_ *Engine, t *tableSet) (string, string) {
			return gotSQL(t.format.Dash) + " AND " + probeSQL, "true"
		}},
	"attacks": {window: defaultSuspectsWindow, one: "client whose attack was answered", many: "clients whose attack was answered", who: "client",
		found: "whose attack was answered 2xx", none: "no attack was answered 2xx", list: (*Engine).attackedIn,
		might: func(_ *Engine, t *tableSet) (string, string) {
			return gotSQL(t.format.Dash) + " AND " + attackPrefilter, "true"
		}},
	"guessed": {window: time.Hour, one: "login that worked after many failed", many: "logins that worked after many failed", who: "client",
		found: "that logged in after many tries failed", none: "no login worked after many failed", list: (*Engine).guessedIn,
		might: func(e *Engine, t *tableSet) (string, string) {
			return "{status} " + loginFailed + " AND " + e.loginSQL(t), "sum(n) >= " + strconv.Itoa(min(minLoginFails, minStuffFails))
		}},
	"traps": {window: defaultSuspectsWindow, one: "client that asked for a trap path", many: "clients that asked for a trap path", who: "client",
		found: "that asked for a trap path", none: "no client asked for a trap path", list: (*Engine).trappedIn,
		needs: func(e *Engine) error {
			if len(e.opts.TrapPaths) == 0 {
				return ErrNoTraps
			}
			return checkTraps(e.opts.TrapPaths, e.hide.Load())
		},
		might: func(e *Engine, _ *tableSet) (string, string) { return e.trapSQL(), "true" }},
	"steady": {window: steadyRule, least: 3 * time.Hour, halves: true, one: "client at a steady pace for hours", many: "clients at a steady pace for hours", who: "client",
		found: "opening pages at a steady pace for hours", none: "no client kept a steady pace for hours", list: (*Engine).steadyIn,
		might: func(*Engine, *tableSet) (string, string) { return "true", "max(n) >= " + strconv.Itoa(minSteady/2) }},
	"groups": {window: groupsRule, one: "group of clients acting together", many: "groups of clients acting together", who: "group",
		found: "of clients acting together", none: "no group of clients acted together", list: (*Engine).groupsIn,
		might: func(*Engine, *tableSet) (string, string) { return "true", "count(*) >= " + strconv.Itoa(groupNet) }},
	"smuggling": {window: defaultSuspectsWindow, one: "client sending requests that could smuggle another", many: "clients sending requests that could smuggle another", who: "client",
		found: "sending requests that could smuggle another", none: "no request that could smuggle another", list: (*Engine).smugglersIn,
		might: func(_ *Engine, t *tableSet) (string, string) { return smuggleSQL(t.format.Dash), "true" }},
	"repeat": {window: time.Hour, one: "client flagged on earlier days that is back", many: "clients flagged on earlier days that are back", who: "client",
		found: "flagged again, after 2 earlier days or more", none: "no client flagged on earlier days was flagged again", list: (*Engine).repeatersIn,
		needs: func(e *Engine) error {
			if e.opts.Lazy {
				return errNoRecord
			}
			return nil
		},
		ready: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) error {
			return e.useRecord(ctx, t, recordFrom(from), to, recordWait)
		},
		might: func(e *Engine, t *tableSet) (string, string) {
			return "CAST({client} AS VARCHAR) IN (SELECT client FROM " + recordTable + " WHERE src = '{t}' GROUP BY client HAVING count(*) >= " + strconv.Itoa(repeatDays) + ")", "true"
		}},
	"countries": {window: time.Hour, one: "country you don't serve, with requests answered", many: "countries you don't serve, with requests answered", who: "country", whos: "countries",
		found: "you don't serve with requests answered 2xx", none: "no request from a country you don't serve was answered 2xx",
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.abroadIn(ctx, t, from, to, false)
		},
		needs: (*Engine).abroad,
		might: func(e *Engine, t *tableSet) (string, string) { return gotSQL(t.format.Dash), e.anyAbroad() }},
	"countries:logins": {window: time.Hour, one: "country you don't serve that someone logged in from", many: "countries you don't serve that someone logged in from", who: "country", whos: "countries",
		found: "you don't serve that someone logged in from", none: "nobody logged in from a country you don't serve",
		list: func(e *Engine, ctx context.Context, t *tableSet, from, to time.Time) ([]newItem, error) {
			return e.abroadIn(ctx, t, from, to, true)
		},
		needs: (*Engine).abroad,
		might: func(e *Engine, t *tableSet) (string, string) {
			return loginWorked + " AND " + e.loginSQL(t), e.anyAbroad()
		}},
}

// ruleSettings says which setting a rule was given without: it would never
// find anything.
func ruleSettings(rules []AlertRule, opts *Options, hide *hidepaths.Rules) error {
	for _, r := range rules {
		if err := r.setting(opts, hide); err != nil {
			return fmt.Errorf("alert %q: %w", r.Text, err)
		}
	}
	return nil
}

func (r AlertRule) setting(opts *Options, hide *hidepaths.Rules) error {
	switch r.Metric {
	case "traps":
		if len(opts.TrapPaths) == 0 {
			return ErrNoTraps
		}
	case "repeat":
		if opts.Lazy {
			return errNoRecord
		}
	case "manyrecords":
		if opts.Lazy {
			return errNoOpened
		}
	case "cameback":
		return opts.reportedNeed(hide)
	case "blocklist", "blockedcountries", "turnedaway":
		return opts.blockedNeed(hide)
	case "watched":
		return opts.watchNeed()
	case "countries", "countries:logins":
		return countriesNeed(opts.Countries, hide, opts.GeoIP)
	case "newplaces", "newplaces:countries", "travel", "newlogins", "newlogins:countries", "newcountries":
		if hide.Addresses() {
			return errAddressesNoCountry
		} else if opts.GeoIP == nil {
			return ErrNoGeoIP
		}
	case "scans:inside":
		if hide.Addresses() {
			return errAddressesInside
		}
	}
	return nil
}

// byCodes is how many requests of a client can come out as n different
// records: hidden ones are counted by their codes, which allows for those
// that share one, so a little under n can.
func byCodes(n int) int { return n * 9 / 10 }

const (
	caughtListed = 3    // how many an alert names; the rest are counted
	caughtLimit  = 1000 // how many one check reads
)

var caughtRe = regexp.MustCompile(`(?i)^\s*(walking|bulk|exposed|attacks|guessed|traps|steady|groups|smuggling|mistaken|rotating|repeat|cameback|blocklist|blockedcountries|turnedaway|watched|newcountries|countries(?::logins)?)\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

func parseCaughtRule(s string) (AlertRule, bool, error) {
	m := caughtRe.FindStringSubmatch(s)
	if m == nil {
		return AlertRule{}, false, nil
	}
	name := strings.ToLower(m[1])
	r, err := caughtRules[name].rule(name, m[2], m[3])
	if err != nil {
		return AlertRule{}, true, fmt.Errorf("alert %q: %w", s, err)
	}
	return r, true, nil
}

// rule is the rule named so, with the window n and unit give, or its own
// without one.
func (c *caughtRule) rule(name, n, unit string) (AlertRule, error) {
	r := AlertRule{Text: name, Metric: name, Above: true, Window: c.window}
	if n == "" {
		return r, nil
	}
	var ok bool
	if r.Window, ok = ruleWindow(n, unit); !ok {
		return AlertRule{}, errors.New("the window is from 1m to 24h")
	}
	if r.Window < c.least {
		return AlertRule{}, fmt.Errorf("the window is from %s to 24h, as it watches what goes on for hours", fmtWindow(c.least))
	}
	if r.Window != c.window {
		r.Text += "/" + n + strings.ToLower(unit)
	}
	return r, nil
}

// text says what a check found: the first few by name, and how many more.
func (c *caughtRule) text(fresh []newItem) string {
	new := "new "
	if c.ahead {
		new = "" // it says so itself
	}
	switch len(fresh) {
	case 0:
		if c.ahead {
			new = "other "
		}
		return "no " + new + c.many
	case 1:
		return "1 " + new + c.one + ": " + freshNames(fresh, caughtListed)
	}
	return strconv.Itoa(len(fresh)) + " " + new + c.many + ": " + freshNames(fresh, caughtListed)
}

// checkCaught measures one of these rules on a table and updates its state,
// adding to changes what started, came again or stopped.
func (e *Engine) checkCaught(ctx context.Context, r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange) {
	c := caughtRules[r.Metric]
	var (
		lo, hi *time.Time
		newest time.Time
		list   []newItem
		read   = r // with the window read
	)
	var err error
	if c.needs != nil {
		err = c.needs(e)
	}
	if err == nil {
		err = e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi)
	}
	if err == nil && hi != nil {
		newest = hi.UTC()
		// The newest window, up to and with the newest log line.
		from, to := newest.Add(-r.Window), newest.Add(time.Microsecond)
		if c.since {
			from, read = e.freshSpan(r, t, newest)
		}
		if c.idle != nil {
			if why := c.idle(e, to); why != "" {
				e.alertUnknown(r, t, why)
				return
			}
		}
		if at := c.newFrom(from, newest); c.before > 0 && at.Sub(lo.UTC()) < c.before {
			e.alertUnknown(r, t, "no logs from "+fmtWindow(c.before)+" before the newest to compare with")
			return
		}
		if c.ready != nil {
			err = c.ready(e, ctx, t, from, to)
		}
		if err == nil {
			list, err = c.find(e, ctx, r, t, from, to)
		}
	}
	if (c.across || c.once) && err == nil {
		e.seenElsewhere(r, t, list, now)
	}
	win := fmtWindow(read.Window)
	detail := c.count(int64(len(list))) + r.of() + " " + c.found + " in the newest " + win + " of logs"
	if len(list) == 0 {
		detail = c.none + r.of() + " in the newest " + win + " of logs"
	}
	e.checkFresh(read, t, now, changes, list, newest, err, c.text, detail)
	if c.since && err == nil && hi != nil {
		e.alertMu.Lock()
		e.alertState[alertKey(r.Text, t.name)].upTo = newest
		e.alertMu.Unlock()
	}
}

// replayCaught replays one of them, a check per window, end to end, or
// each from the middle of the one before.
func (b *btRun) replayCaught(ctx context.Context, r AlertRule, res *Backtest) error {
	c, w := caughtRules[r.Metric], r.Window
	if c.needs != nil {
		if err := c.needs(b.e); err != nil {
			return err
		}
	}
	note, back := "windows end to end, not overlapping", int64(0)
	if c.halves {
		w /= 2
		note, back = "windows that overlap by half", 1
	}
	res.EverySeconds = int(w / time.Second)
	addNote(res, note)
	start := b.from.Truncate(w)
	if n := int64((b.to.Sub(start) + w - 1) / w); n > maxSuspectChecks {
		start = start.Add(time.Duration(n-maxSuspectChecks) * w)
		addNote(res, fmt.Sprintf("over the newest %d windows", maxSuspectChecks))
		res.From = rfc(start)
	}
	if c.ready != nil {
		if err := c.ready(b.e, ctx, b.t, start, b.to); err != nil {
			return err
		}
	}
	maybe, err := b.caughtWindows(ctx, c, r.about(), start, w)
	if err != nil {
		return err
	}
	if c.before > 0 {
		for at := start; at.Before(b.to) && at.Before(b.first.Add(c.before)); at = at.Add(w) {
			res.Unknown++
			res.UnknownWhy = "the first " + fmtWindow(c.before) + " of the logs have nothing before them to compare with"
		}
	}
	r.Window = w // from one check to the next
	return b.replayFresh(r, res, start, func(k int64, lo, at time.Time) ([]newItem, error) {
		if !maybe[k] && !maybe[k-back] {
			return nil, nil
		}
		return c.find(b.e, ctx, r, b.t, lo.Add(-time.Duration(back)*w), at)
	}, c.text)
}

// caughtWindows says which windows of w from start one of these rules may
// find something in.
func (b *btRun) caughtWindows(ctx context.Context, c *caughtRule, about DashboardFilter, start time.Time, w time.Duration) (map[int64]bool, error) {
	if c.windows != nil && (c.might == nil || c.ofBoard(b.t)) {
		return c.windows(b, ctx, about, start, w)
	}
	request, enough := c.might(b.e, b.t)
	return b.windowsOf(ctx, b.e.securityFields(b.t).Replace(`SELECT k
FROM (
  SELECT (epoch_us(time) - {origin}) // {w} AS k, CAST({client} AS VARCHAR) AS client,
         count(*) AS n, sum({bytes}) FILTER (WHERE {bytes} > 0) AS b
  FROM {t}
  WHERE time >= {from} AND time < {to} AND `+request+`
  GROUP BY 1, 2
)
GROUP BY 1
HAVING `+enough), start, w)
}

// caughtRows runs one of the queries over [from, to) of a table's logs, the
// first caughtLimit in order.
func (e *Engine) caughtRows(ctx context.Context, t *tableSet, from, to time.Time, q, order string, row func(text func(col string) string, num func(col string) int64)) error {
	fill := strings.NewReplacer("{t}", t.name, "{from}", tsLiteral(from), "{to}", tsLiteral(to),
		"{where}", fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to)))
	res, err := e.Query(ctx, fill.Replace(e.securityFields(t).Replace(q+top(order, caughtLimit))), caughtLimit, "")
	if err != nil {
		return err
	}
	at := map[string]int{}
	for i, c := range res.Columns {
		at[c] = i
	}
	for _, r := range res.Rows {
		text := func(col string) string {
			i, ok := at[col]
			if !ok || r[i] == nil {
				return ""
			}
			return TextValue(r[i], res.Types[i])
		}
		row(shownIn(ctx, text), func(col string) int64 {
			v, _ := strconv.ParseFloat(text(col), 64)
			return int64(v)
		})
	}
	return nil
}

// caughtOpts are what the queries leave out: an allowlist with a problem
// leaves out nobody.
func (e *Engine) caughtOpts(t *tableSet) takingOpts {
	allow, _ := e.allowList()
	return e.takingOpts(t, allow)
}

// What each found, in words. The kinds of record are the app's own paths,
// and still a scanner can ask for any: they go in a code span, as a new
// path does. A path that is hidden is a pattern in them.

func (e *Engine) walkersIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	// A client can walk through several kinds of record: the first two are
	// named.
	at, kinds := map[string]int{}, map[string]int{}
	err = e.caughtRows(ctx, t, from, to, walksSQL(e.caughtOpts(t)), walksOrder, func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		s := fmt.Sprintf("%s different records in `%s`, %s opened", commas(num("records")), plainPath(text("path")), commas(num("opened")))
		if in := num("in order %"); in >= 100*minInOrder {
			s += fmt.Sprintf(", %d%% in order", in)
		}
		i, ok := at[c]
		if !ok {
			at[c], kinds[c] = len(out), 1
			out = append(out, newItem{key: c, text: c + " (" + s + ")"})
			return
		}
		if kinds[c]++; kinds[c] == 2 {
			out[i].text = strings.TrimSuffix(out[i].text, ")") + "; " + s + ")"
		}
	})
	return out, err
}

func (e *Engine) bulkIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	err = e.caughtRows(ctx, t, from, to, bulkSQL(e.caughtOpts(t)), bulkOrder, func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		var what []string
		if more := text("more"); strings.Contains(more, "data") {
			what = append(what, fmtMB(num("mb"))+", a busy client "+fmtMB(num("busy client mb")))
		}
		if strings.Contains(text("more"), "files") {
			what = append(what, commas(num("files"))+" different files or pages, a busy client "+commas(num("busy client files")))
		}
		out = append(out, newItem{key: c, text: c + " (" + strings.Join(what, "; ") + ")"})
	})
	return out, err
}

func (e *Engine) exposedIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	q := "SELECT * FROM (" + probesSQL(t.format.Dash, e.caughtOpts(t)) + ")\nWHERE NOT same_page"
	err = e.caughtRows(ctx, t, from, to, q, "answered DESC, path", func(text func(string) string, num func(string) int64) {
		s := fmt.Sprintf("`%s` (%s to %s", plainPath(text("path")), plural(num("answered"), "time"), clientText(text("client_ip")))
		if n := num("clients"); n > 1 {
			s = fmt.Sprintf("`%s` (%s to %s", plainPath(text("path")), plural(num("answered"), "time"), plural(n, "client"))
		}
		out = append(out, newItem{key: text("path"), text: s + ")"})
	})
	return out, err
}

func (e *Engine) attackedIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	err = e.caughtRows(ctx, t, from, to, attackedSQL(t.format.Dash, e.caughtOpts(t)), "answered DESC, client_ip", func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		out = append(out, newItem{key: c, text: fmt.Sprintf("%s (%s; %d of %s answered 2xx)", c, strings.ReplaceAll(text("what"), ", ", "; "), num("answered"), commas(num("tried")))})
	})
	return out, err
}

func (e *Engine) guessedIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	q := "SELECT * FROM (" + guessedSQL(e.loginSQL(t), e.caughtOpts(t)) + ")"
	err = e.caughtRows(ctx, t, from, to, q, "failed DESC, value", func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		s := fmt.Sprintf("%s (%s, then %s worked)", c, plural(num("failed"), "failed login"), commas(num("worked")))
		if text("filter_key") == "user_agent" {
			// The user agent is what the client says, so it isn't shown.
			s = fmt.Sprintf("%s that share a user agent (%s, %s worked, most from %s)", plural(num("clients"), "client"), plural(num("failed"), "failed login"), commas(num("worked")), c)
		}
		out = append(out, newItem{key: text("filter_key") + " " + text("value"), text: s})
	})
	return out, err
}

func (e *Engine) trappedIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	// A client can ask for several: the one it asked for most is named.
	type caught struct {
		client, what string
		more         int
	}
	at := map[string]int{}
	var list []caught
	err = e.caughtRows(ctx, t, from, to, trapsSQL(e.trapSQL(), e.caughtOpts(t)), "requests DESC, client_ip, path", func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		if i, ok := at[c]; ok {
			list[i].more++
			return
		}
		at[c] = len(list)
		what := "`" + plainPath(text("path")) + "`"
		if num("answered") > 0 {
			what += ", answered 2xx"
		}
		list = append(list, caught{client: c, what: what})
	})
	for _, c := range list {
		if c.more > 0 {
			c.what += fmt.Sprintf(", and %d more", c.more)
		}
		out = append(out, newItem{key: c.client, text: c.client + " (" + c.what + ")"})
	}
	return out, err
}

func (e *Engine) steadyIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	err = e.caughtRows(ctx, t, from, to, steadySQL(e.caughtOpts(t)), steadyOrder, func(text func(string) string, num func(string) int64) {
		c := clientText(text("client_ip"))
		out = append(out, newItem{key: c, text: fmt.Sprintf("%s (%s different pages, one every %s, for %s hours)", c, commas(num("pages")), fmtPause(num("every s")), text("hours"))})
	})
	return out, err
}

func (e *Engine) groupsIn(ctx context.Context, t *tableSet, from, to time.Time) (out []newItem, err error) {
	at := map[string]int{}
	err = e.caughtRows(ctx, t, from, to, groupsSQL(e.loginSQL(t), e.caughtOpts(t)), groupsOrder, func(text func(string) string, num func(string) int64) {
		did := commas(num("times")) + " " + text("what")
		if p := text("path"); p != "" {
			did += ", such as `" + plainPath(p) + "`"
		}
		key := text("filter_key") + " " + text("value")
		if i, ok := at[key]; ok {
			out[i].text = strings.TrimSuffix(out[i].text, ")") + "; " + did + ")"
			return
		}
		at[key] = len(out)
		who := networkText(text("value"))
		if text("filter_key") == "user_agent" {
			// The user agent is what the clients say, so it isn't shown.
			who = "clients that share a user agent, one of them " + clientText(text("client_ip"))
		}
		out = append(out, newItem{key: key, text: fmt.Sprintf("%s (%s, %s)", who, plural(num("clients"), "client"), did)})
	})
	return out, err
}

func (e *Engine) abroadIn(ctx context.Context, t *tableSet, from, to time.Time, logins bool) (out []newItem, err error) {
	order := abroadOrder
	q := "SELECT * FROM (" + abroadSQL(e.opts.Countries, gotSQL(t.format.Dash), e.loginSQL(t), e.caughtOpts(t)) + ")\nWHERE answered > 0"
	if logins {
		q = "SELECT * FROM (" + abroadSQL(e.opts.Countries, gotSQL(t.format.Dash), e.loginSQL(t), e.caughtOpts(t)) + ")\nWHERE \"logged in\" > 0"
	}
	err = e.caughtRows(ctx, t, from, to, q, order, func(text func(string) string, num func(string) int64) {
		s := fmt.Sprintf("%s (%s of %s answered, from %s", text("name"), commas(num("answered")), plural(num("requests"), "request"), plural(num("clients"), "client"))
		if logins {
			s = fmt.Sprintf("%s (%s of %s worked, most from %s", text("name"), commas(num("logged in")), plural(num("logins"), "login"), clientText(text("client_ip")))
		}
		out = append(out, newItem{key: text("country"), text: s + ")"})
	})
	return out, err
}

// networkText is a network as an alert can show it.
func networkText(s string) string {
	if p, ok := parseNetwork(s); ok {
		return p.String()
	}
	if redact.LabelRe.MatchString(s) {
		return s // of a network: client-7f3a9c21/24
	}
	return clientText(s)
}

// fmtPause is a number of seconds, for people.
func fmtPause(s int64) string {
	if s < 120 {
		return strconv.FormatInt(s, 10) + " s"
	}
	return strconv.FormatInt((s+30)/60, 10) + " min"
}

// fmtMB is a number of megabytes, for people.
func fmtMB(mb int64) string {
	if mb == 0 {
		return "under 1 MB"
	}
	if mb >= 10_000 {
		return commas(mb/1000) + " GB"
	}
	return commas(mb) + " MB"
}
