package engine

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AlertRule is a condition on the newest logs, checked after every load:
// "5xx>2%" (the 5xx rate over the newest 5 minutes of logs), "p95>800ms/10m",
// "requests<100/10m", or "stale>20m" (no new log entry for 20 minutes).
// With a route before it, "/checkout p95>500ms", it is measured on that
// route's requests alone; with a kind of log before it, "cloudtrail
// denied>20", on those logs (boardalert.go); and with a part of the logs
// after either, "cloudwatch function=checkout errors>5%", on that part
// alone (slopart.go).
type AlertRule struct {
	Text      string        `json:"rule"`
	Route     string        `json:"route,omitempty"` // a path as the dashboard groups it; "" for every request
	Kind      string        `json:"kind,omitempty"`  // the logs it watches, as boardRules names them; "" for HTTP logs
	Metric    string        `json:"metric"`          // 5xx, 4xx, p50, p95, p99, requests, logins, stale, burn, suspects, newpaths, one of caughtRules, unhidden, cost or anomaly
	Above     bool          `json:"above"`           // > rather than <
	Threshold float64       `json:"threshold"`
	Window    time.Duration `json:"-"`
	Share     bool          `json:"share,omitempty"` // with a Kind: the threshold is a percentage
	// Filter is the part of the logs it is measured on, and For what that is
	// for people: "function checkout"; empty for all of them.
	Filter DashboardFilter `json:"-"`
	For    string          `json:"for,omitempty"`
	// For a burn rule (BurnRules): the objective, and which burn alert.
	slo  *SLO
	burn int
	// For an anomaly rule: what it watches, "" for the bad ways.
	anomaly string
	// set: security turned it on. For security itself: without is what it
	// leaves out ("bulk"), "" for the setting (securityrules.go).
	set     bool
	without string
}

const (
	defaultAlertWindow = 5 * time.Minute
	// minAlertRequests: fewer requests in the window than this, and a rate or
	// a percentile says too little to alert on (1 failure in 2 is 50%).
	minAlertRequests = 20
)

var alertRe = regexp.MustCompile(`^\s*([A-Za-z0-9]+)\s*([<>])\s*([0-9]*\.?[0-9]+)\s*(%|ms|s|m|h)?\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)

// ParseAlertRule reads a rule such as 5xx>2%, p95>800ms/10m,
// requests<100/10m, logins>50/5m (failed logins) or stale>20m; suspects (each new scanner, prober or
// fake crawler in the newest 15 minutes of logs) or suspects/1h; newpaths
// (each path answered in the newest 15 minutes that no earlier log line
// went to) or newpaths/1h; walking, exposed and the others of caughtRules
// (caught.go); cost>2/h (a load balancer, distribution,
// API, transit gateway or other line of the cost estimate over $2 an hour,
// over the newest hour of logs) or cost>2/h/30m;
// or anomaly (outside the normal range for 15 minutes), anomaly:p95/30m. A
// route may come first, with a space, /checkout p95>500ms, and after it a
// part of the logs, one load balancer's, say: group=app/web/50dc 5xx>1%.
func ParseAlertRule(s string) (AlertRule, error) {
	if r, ok, err := parseSecurity(s); ok {
		return r, err
	}
	route, rest, err := cutRoute(s, "alert")
	if err != nil {
		return AlertRule{}, err
	}
	if route == "" {
		if r, ok, err := parseBoardRule(s); ok {
			return r, err
		}
	}
	f, part, name, rest, err := cutParts("alert", "", rest)
	if err != nil {
		return AlertRule{}, err
	}
	before := strings.TrimSpace(route + " " + part)
	if securityRe.MatchString(rest) {
		return AlertRule{}, fmt.Errorf("alert %q: security watches all the logs; leave %s out", strings.TrimSpace(s), before)
	}
	r, err := parseAlertRule(rest)
	if err != nil {
		if before != "" {
			err = fmt.Errorf("%s: %w", before, err)
		}
		return AlertRule{}, err
	}
	if part != "" {
		if r.throughAll() {
			return AlertRule{}, fmt.Errorf("alert %q: %s looks through all the logs; leave %s out", strings.TrimSpace(s), r.Metric, part)
		}
		if who := r.everyOne(); who != "" {
			return AlertRule{}, fmt.Errorf("alert %q: %s watches every %s of a table; leave %s out", strings.TrimSpace(s), r.Metric, who, part)
		}
		r.Filter, r.For, r.Text = f, name, part+" "+r.Text
	}
	if route == "" {
		return r, nil
	}
	if r.throughAll() {
		return AlertRule{}, fmt.Errorf("alert %q: %s looks through all the logs; leave the route out", strings.TrimSpace(s), r.Metric)
	}
	if who := r.everyOne(); who != "" {
		return AlertRule{}, fmt.Errorf("alert %q: %s watches every %s of a table; leave the route out", strings.TrimSpace(s), r.Metric, who)
	}
	switch r.Metric {
	case "stale":
		return AlertRule{}, fmt.Errorf("alert %q: stale watches the newest log entry of a whole table; leave the route out", strings.TrimSpace(s))
	case "cost":
		return AlertRule{}, fmt.Errorf("alert %q: cost watches each load balancer, distribution or API, which is billed for all it carries; leave the route out", strings.TrimSpace(s))
	}
	r.Route, r.Text = route, route+" "+r.Text
	return r, nil
}

// throughAll is whether a rule looks through all the logs, whatever their
// kind, for what is in them once.
func (r AlertRule) throughAll() bool {
	c := caughtRules[r.Metric]
	return r.Metric == "unhidden" || c != nil && c.across
}

// everyOne is what a rule that tells of new ones watches all of: "client",
// "path"; "" for the other rules.
func (r AlertRule) everyOne() string {
	switch c := caughtRules[r.Metric]; {
	case c != nil && c.who == "path", r.Metric == "newpaths":
		return "path"
	case c != nil, r.Metric == "suspects":
		return "client"
	}
	return ""
}

func parseAlertRule(s string) (AlertRule, error) {
	if r, ok, err := parseSuspectsRule(s); ok {
		return r, err
	}
	if r, ok, err := parseNewPathsRule(s); ok {
		return r, err
	}
	if r, ok, err := parseUnhiddenRule(s); ok {
		return r, err
	}
	if r, ok, err := parseCaughtRule(s); ok {
		return r, err
	}
	if r, ok, err := parseCostRule(s); ok {
		return r, err
	}
	if r, ok, err := parseAnomalyRule(s); ok {
		return r, err
	}
	m := alertRe.FindStringSubmatch(s)
	if m == nil {
		if hint := boardRuleHint(s); hint != "" {
			return AlertRule{}, fmt.Errorf("alert %q: %s", s, hint)
		}
		return AlertRule{}, fmt.Errorf("alert %q: write it as 5xx>2%%, p95>800ms/10m, requests<100/10m, logins>50/5m, stale>20m, cost>2/h, security (all the rules after it but newpaths, unhidden and anomaly), suspects, newpaths, walking, bulk, exposed, attacks, guessed, traps, steady, groups, smuggling, mistaken, repeat, cameback, blocklist, blockedcountries, turnedaway, watched, countries, newcountries, unhidden or anomaly", s)
	}
	r := AlertRule{Metric: strings.ToLower(m[1]), Above: m[2] == ">", Window: defaultAlertWindow}
	v, err := strconv.ParseFloat(m[3], 64)
	if err != nil || math.IsInf(v, 0) {
		return AlertRule{}, fmt.Errorf("alert %q: %q is not a number", s, m[3])
	}
	unit := m[4]
	bad := func(why string) (AlertRule, error) { return AlertRule{}, fmt.Errorf("alert %q: %s", s, why) }
	switch r.Metric {
	case "5xx", "4xx":
		if unit != "" && unit != "%" {
			return bad("give the rate in percent, e.g. 2%")
		}
		if v > 100 {
			return bad("a rate is at most 100%")
		}
	case "p50", "p95", "p99":
		switch unit {
		case "ms":
			v /= 1000
		case "", "s":
		default:
			return bad("give the time in ms or s, e.g. 800ms")
		}
	case "requests":
		if unit != "" {
			return bad("give a number of requests in the window, e.g. requests<100/10m")
		}
	case "logins":
		if unit != "" || !r.Above {
			return bad("write it as logins>50/5m: more than 50 failed logins in the window")
		}
	case "stale":
		d := map[string]time.Duration{"m": time.Minute, "h": time.Hour}[unit]
		if d == 0 || !r.Above || m[5] != "" {
			return bad("write it as stale>20m: no new log entry for 20 minutes")
		}
		r.Threshold, r.Window = v*float64(d), 0
		if time.Duration(r.Threshold) < time.Minute {
			return bad("give a minute or more")
		}
		r.Text = "stale>" + m[3] + unit
		return r, nil
	default:
		if hint := boardRuleHint(s); hint != "" {
			return bad(hint)
		}
		return bad("the metrics are 5xx, 4xx, p50, p95, p99, requests, logins (failed ones), stale and cost (an hour, cost>2/h) (and, on their own, security for all that tell of attackers and stolen data, suspects for new scanners, newpaths for new paths answered, walking for clients that open one record after another, bulk for ones that take far more than others, exposed for secret files and admin pages answered, attacks for attacks answered, guessed for logins that worked after many failed, traps for clients in a trap path, steady for ones that keep an even pace for hours, groups for ones acting together, smuggling for requests crafted to confuse a server, mistaken for rules of Cloudflare's that may turn real visitors away, repeat for clients flagged on earlier days that are back, cameback for addresses you reported that attack again, blocklist for addresses on your block list that still get in, blockedcountries for countries your rule blocks that still get in, turnedaway for users of yours that it turned away, watched for openings of the records you watch, countries for countries you don't serve, newcountries for ones that are new or send far more than before, unhidden for what looks like personal data and isn't hidden, and anomaly for figures outside the normal range)")
	}
	r.Threshold = v
	if m[5] != "" {
		var ok bool
		if r.Window, ok = ruleWindow(m[5], m[6]); !ok {
			return bad("the window is from 1m to 24h")
		}
	}
	r.Text = r.Metric + m[2] + m[3] + unit
	if r.Window != defaultAlertWindow {
		r.Text += "/" + m[5] + m[6]
	}
	return r, nil
}

// ruleWindow is a rule's window, n minutes or hours (unit m or h), and
// whether it is from 1m to 24h; n is checked before it is multiplied, so
// a huge one can't wrap around into that range.
func ruleWindow(n, unit string) (time.Duration, bool) {
	v, err := strconv.Atoi(n)
	d := map[string]time.Duration{"m": time.Minute, "h": time.Hour}[strings.ToLower(unit)]
	if err != nil || d == 0 || v < 1 || v > 24*60 {
		return 0, false
	}
	w := time.Duration(v) * d
	return w, w >= time.Minute && w <= 24*time.Hour
}

// Alert is how one rule stands on one table.
type Alert struct {
	Rule   string `json:"rule"`
	Table  string `json:"table"`
	Firing bool   `json:"firing"`
	// Security: the security setting turned it on.
	Security bool `json:"security,omitempty"`
	// Since: when it started firing (RFC 3339, wall clock); "" if not firing.
	Since string `json:"since,omitempty"`
	// Value is the measured value, as text ("3.4%", "1.20 s", "812"); Detail
	// says over what ("812 requests in the newest 5 min of logs").
	Value  string `json:"value,omitempty"`
	Detail string `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`
	// Clearing: firing, but clear now, for less than the quiet time.
	Clearing bool `json:"clearing,omitempty"`
	// Peak is the worst value since it started firing.
	Peak string `json:"peak,omitempty"`
	// Silenced says what holds back its notifications (a silence or a
	// maintenance window), "" if nothing does.
	Silenced string `json:"silenced,omitempty"`
	// Causes say what is behind it while it fires, a line each: the errors
	// the applications logged for the failed requests, and the targets
	// failing their health checks. What came from the logs is in backticks.
	Causes []string `json:"causes,omitempty"`
}

// An AlertEpisode is one alert, from when it started firing to when it was
// resolved ("" while it fires).
type AlertEpisode struct {
	Rule  string `json:"rule"`
	Table string `json:"table"`
	Start string `json:"start"`
	End   string `json:"end,omitempty"`
	// Seconds it lasted, or has lasted so far.
	Seconds float64 `json:"seconds"`
	Value   string  `json:"value"` // when it started
	Peak    string  `json:"peak"`  // the worst it got
	// Flaps counts the times it cleared and came back within the quiet time.
	Flaps int `json:"flaps,omitempty"`
	// Silenced: what silenced it when it started, "" if nothing did.
	Silenced string `json:"silenced,omitempty"`
	// Causes: what was behind it, as an Alert has them.
	Causes []string `json:"causes,omitempty"`
	start  time.Time
}

const maxAlertHistory = 50

// AlertChange is a rule starting or stopping firing on a table.
type AlertChange struct {
	Alert
	Message string // one line, for the terminal and the event marker
	// Started is when it started firing; Lasted, for one that stopped, how
	// long it fired.
	Started time.Time
	Lasted  time.Duration
	// From and To are the stretch of the logs it is about, by their own
	// times: from the start of what the rule looked at when it started
	// firing to just past the newest log entry now. Zero when unknown.
	// Metric is the rule's, Window how much it looks at each time, and Route
	// what it is about: a route, or a part of the logs.
	// Nth is the rule's place among them, from 1.
	From, To time.Time
	Nth      int
	Metric   string
	Window   time.Duration
	About    DashboardFilter
	// NoDashboard is set for a table that has none, which an unhidden rule
	// watches too.
	NoDashboard bool
}

// addStretches fills in what changes are about.
func (e *Engine) addStretches(changes []AlertChange) {
	charted := map[string]bool{}
	for _, t := range e.tablesNow() {
		charted[t.name] = t.format.Dash != nil || boards[t.format.Name] != nil
	}
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	for i, c := range changes {
		changes[i].NoDashboard = !charted[c.Table]
		for n, r := range e.opts.Alerts {
			if r.Text != c.Rule {
				continue
			}
			changes[i].Nth = n + 1
			changes[i].Metric, changes[i].Window, changes[i].About = r.Metric, r.Window, r.about()
			break
		}
		if st := e.alertState[alertKey(c.Rule, c.Table)]; st != nil && !st.logTo.IsZero() {
			changes[i].From, changes[i].To = st.logFrom, st.logTo.Add(time.Microsecond)
		}
	}
}

type alertState struct {
	firing bool
	since  time.Time
	value  string
	detail string
	err    string
	// clearSince: when a firing alert last measured clear, zero if it isn't.
	clearSince time.Time
	peak       float64
	episode    *AlertEpisode
	// num is the last measured value, if measured (hasNum); fired counts
	// the times it started firing.
	num    float64
	hasNum bool
	fired  int
	// seen: for a suspects rule, the clients it flagged, and when last.
	seen map[string]time.Time
	// upTo: for a findings, newerrors or unhidden rule, the newest log line
	// of the last check.
	upTo time.Time
	// look is what an unhidden rule keeps from one check to the next.
	look *unhiddenLook
	// notified: while firing, whether that was sent (it wasn't silenced).
	notified bool
	// logFrom is the start of the logs it looked at when it started firing,
	// and logTo the newest log line at the last check.
	logFrom, logTo time.Time
	// causes: what is behind it while it fires, once found, for the
	// requests from causesFrom on; causesTold, whether a message had them.
	causes     []string
	causesFrom time.Time
	causesTold bool
}

func alertKey(rule, table string) string { return rule + "\x00" + table }

// Alerts returns how every rule stands on every table, in rule order.
func (e *Engine) Alerts() []Alert {
	if len(e.opts.Alerts) == 0 {
		return nil
	}
	now := time.Now()
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	var out []Alert
	for _, r := range e.opts.Alerts {
		for _, t := range e.alertTables {
			st := e.alertState[alertKey(r.Text, t)]
			if st == nil {
				continue
			}
			a := Alert{Rule: r.Text, Table: t, Security: r.set, Firing: st.firing, Value: st.value, Detail: st.detail, Error: st.err,
				Silenced: e.silencedLocked(r.Text, t, now)}
			if st.firing {
				a.Since = st.since.UTC().Format(time.RFC3339)
				a.Clearing = !st.clearSince.IsZero()
				a.Causes = st.causes
				if st.episode != nil {
					a.Peak = st.episode.Peak
				}
			}
			out = append(out, a)
		}
	}
	return out
}

// AlertHistory returns the alerts so far, newest first.
func (e *Engine) AlertHistory() []AlertEpisode {
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	out := make([]AlertEpisode, 0, len(e.alertHistory))
	for i := len(e.alertHistory) - 1; i >= 0; i-- {
		ep := *e.alertHistory[i]
		if ep.End == "" {
			ep.Seconds = time.Since(ep.start).Seconds()
		}
		out = append(out, ep)
	}
	return out
}

// windowStats are the figures for the newest window of one table's logs.
type windowStats struct {
	requests, s5xx, s4xx, ok int64
	logins, loginFails       int64 // login attempts, and the failed ones
	p50, p95, p99            *float64
	newest                   time.Time
	// For a rule with a Kind: the rows its share is of, those it watches,
	// and what most of those have in common.
	of, hits int64
	who      string
}

func (e *Engine) windowStats(ctx context.Context, t *tableSet, window time.Duration, about DashboardFilter) (windowStats, error) {
	spec := t.format.Dash
	and, err := e.andAbout(t, about, quote)
	if err != nil {
		return windowStats{}, err
	}
	// {logins} last, and what about brings in after it: neither is filled in.
	q := strings.NewReplacer("{t}", t.name, "{status}", spec.Status, "{lat}", spec.Latency, "{ok}", "("+spec.Latency+") >= 0",
		"{secs}", strconv.Itoa(int(window/time.Second))).Replace(`WITH newest AS (SELECT max(time) AS hi FROM {t})
SELECT count(*),
       count(*) FILTER (WHERE {status} >= 500),
       count(*) FILTER (WHERE {status} BETWEEN 400 AND 499),
       count(*) FILTER (WHERE {ok}),
       quantile_cont({lat}, 0.50) FILTER (WHERE {ok}),
       quantile_cont({lat}, 0.95) FILTER (WHERE {ok}),
       quantile_cont({lat}, 0.99) FILTER (WHERE {ok}),
       {logins},
       any_value(hi)
FROM {t}, newest
WHERE time > hi - INTERVAL '{secs} seconds' AND time <= hi`)
	var w windowStats
	var newest *time.Time
	q = strings.Replace(q, "{logins}", e.loginCountsSQL(t), 1) + and
	err = e.db.QueryRowContext(ctx, q).Scan(&w.requests, &w.s5xx, &w.s4xx, &w.ok, &w.p50, &w.p95, &w.p99, &w.logins, &w.loginFails, &newest)
	if newest != nil {
		w.newest = newest.UTC()
	}
	return w, err
}

func fmtWindow(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d h", d/time.Hour)
	}
	return fmt.Sprintf("%d min", d/time.Minute)
}

// measure works out a rule's value on a table. ok is false when there is
// too little in the window to say.
func (r AlertRule) measure(w windowStats, now time.Time) (v float64, text, detail string, ok bool) {
	if r.Kind != "" && r.Metric != "stale" {
		return r.measureBoard(w)
	}
	win := fmtWindow(r.Window)
	reqs, timed := "requests"+r.of(), "timed requests"+r.of()
	switch r.Metric {
	case "stale":
		if w.newest.IsZero() {
			return 0, "", "no logs" + r.of(), false
		}
		age := now.Sub(w.newest)
		return float64(age), "no new logs for " + fmtAge(age), "newest log entry" + r.of() + " at " + w.newest.Format("2006-01-02 15:04:05") + " UTC", true
	case "requests":
		detail = strings.TrimSpace(r.of() + " in the newest " + win + " of logs")
		return float64(w.requests), strconv.FormatInt(w.requests, 10) + " requests", detail, true
	case "logins":
		detail = fmt.Sprintf("%d of %d login attempts%s in the newest %s of logs", w.loginFails, w.logins, r.of(), win)
		return float64(w.loginFails), plural(w.loginFails, "failed login"), detail, true
	case "5xx", "4xx":
		n := w.s5xx
		if r.Metric == "4xx" {
			n = w.s4xx
		}
		detail = fmt.Sprintf("%d of %d %s in the newest %s of logs", n, w.requests, reqs, win)
		if w.requests < minAlertRequests {
			return 0, "", detail, false
		}
		v = 100 * float64(n) / float64(w.requests)
		return v, fmt.Sprintf("%s %.1f%%", r.Metric, v), detail, true
	default: // p50, p95, p99
		p := map[string]*float64{"p50": w.p50, "p95": w.p95, "p99": w.p99}[r.Metric]
		detail = fmt.Sprintf("%d %s in the newest %s of logs", w.ok, timed, win)
		if w.ok < minAlertRequests || p == nil {
			return 0, "", detail, false
		}
		return *p, fmt.Sprintf("%s %s", r.Metric, fmtSeconds(*p)), detail, true
	}
}

func fmtSeconds(s float64) string {
	if s < 1 {
		return fmt.Sprintf("%.0f ms", s*1000)
	}
	return fmt.Sprintf("%.2f s", s)
}

// fmtLasted is how long an alert lasted: "40 s", "12 min", "1.5 h".
func fmtLasted(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmtAge(d)
}

func fmtAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%.0f days", d.Hours()/24)
}

func (r AlertRule) threshold() string {
	if r.Kind != "" && !r.tellsNew() && r.Metric != "stale" && r.Metric != "anomaly" && r.Metric != "burn" && !(boardRules[r.Kind].lat != "" && strings.HasPrefix(r.Metric, "p")) {
		s := strconv.FormatFloat(r.Threshold, 'f', -1, 64)
		if r.Share {
			s += "%"
		}
		return s
	}
	if r.tellsNew() {
		return "none new"
	}
	switch r.Metric {
	case "5xx", "4xx":
		return strconv.FormatFloat(r.Threshold, 'f', -1, 64) + "%"
	case "requests", "logins":
		return strconv.FormatFloat(r.Threshold, 'f', -1, 64)
	case "stale":
		return fmtAge(time.Duration(r.Threshold))
	case "burn":
		return strconv.FormatFloat(r.Threshold, 'f', -1, 64) + "x"
	case "cost":
		return Dollars(r.Threshold) + " an hour"
	case "anomaly":
		return "the normal range"
	}
	return fmtSeconds(r.Threshold)
}

// checkedOn says whether a rule is checked on t, a table it watches: where
// the part of the logs it (or its objective) is for is, or where it fires
// already, so that it can resolve.
func (e *Engine) checkedOn(ctx context.Context, r AlertRule, t *tableSet) bool {
	if e.ruleIn(ctx, r, t) && (r.Metric != "blocklist" || e.blockedOn(r, t)) && (!r.onRule() || e.ruleOn(r, t)) && (r.Metric != "watched" || e.watchedOn(r)) {
		return true
	}
	e.alertMu.Lock()
	defer e.alertMu.Unlock()
	k := alertKey(r.Text, t.name)
	if st := e.alertState[k]; st != nil && st.firing {
		return true
	}
	delete(e.alertState, k) // from before the part was found elsewhere
	return false
}

// checkAlerts measures every rule on every table it watches, and reports the rules
// that started or stopped firing: on the terminal (via
// Options.OnAlert) and as events on the charts, at the time of the newest
// log entry they were measured on.
func (e *Engine) checkAlerts(ctx context.Context, now time.Time) []AlertChange {
	if len(e.opts.Alerts) == 0 {
		return nil
	}
	e.refreshBlocked(now)
	var tables []*tableSet
	var names []string
	for _, t := range e.tablesNow() {
		for _, r := range e.opts.Alerts {
			if r.watches(t) {
				tables = append(tables, t)
				names = append(names, t.name)
				break
			}
		}
	}
	type key struct {
		t     *tableSet
		w     time.Duration
		about DashboardFilter
		rule  string // for a rule with a Kind, its text
	}
	cache := map[key]windowStats{}
	errs := map[key]error{}
	type sloKey struct {
		t *tableSet
		s *SLO
	}
	sloCache := map[sloKey]SLOStatus{}
	sloErrs := map[sloKey]error{}
	anomalyCache := map[key]anomalyStats{}
	anomalyErrs := map[key]error{}
	boardAnomalies := map[key]boardAnomalyRead{}
	type costNow struct {
		c       *Cost
		newest  time.Time
		unknown string
		err     error
	}
	costCache := map[key]costNow{}
	var changes []AlertChange
	var due []causeDue
	e.alertMu.Lock()
	e.alertTables = names
	if e.alertState == nil {
		e.alertState = map[string]*alertState{}
	}
	e.alertMu.Unlock()
	for _, r := range e.opts.Alerts {
		for _, t := range tables {
			if !r.watches(t) || !e.checkedOn(ctx, r, t) {
				continue
			}
			if caughtRules[r.Metric] != nil {
				e.checkCaught(ctx, r, t, now, &changes)
				continue
			}
			switch r.Metric {
			case "suspects":
				e.checkSuspects(ctx, r, t, now, &changes)
				continue
			case "newpaths":
				e.checkNewPaths(ctx, r, t, now, &changes)
				continue
			case "unhidden":
				e.checkUnhidden(ctx, r, t, now, &changes)
				continue
			case "findings", "newerrors":
				e.checkBoardFresh(ctx, r, t, now, &changes)
				continue
			}
			var (
				v            float64
				text, detail string
				ok           bool
				newest       time.Time
				measureErr   error
			)
			if measureErr = e.ruleHidden(r.ruleRoute()); measureErr != nil {
				// It would find no requests, and say all is well.
			} else if measureErr = e.ruleLists(r); measureErr != nil {
				// Nor with nothing to look the addresses up in.
			} else if r.Metric == "cost" {
				k := key{t: t, w: r.Window, about: r.about()}
				cn, seen := costCache[k]
				if !seen {
					cn.c, cn.newest, cn.unknown, cn.err = e.costNow(ctx, t, r.Window, k.about)
					costCache[k] = cn
				}
				measureErr, newest = cn.err, cn.newest
				switch {
				case cn.err != nil:
				case cn.unknown != "":
					detail = cn.unknown
				default:
					v, text, detail = r.measureCost(cn.c)
					ok = true
				}
			} else if r.Metric == "anomaly" && r.Kind != "" {
				k := key{t: t, w: r.Window, about: r.about()}
				st, seen := boardAnomalies[k]
				if !seen {
					st, anomalyErrs[k] = e.readBoardAnomaly(ctx, t, r)
					boardAnomalies[k] = st
				}
				if measureErr = anomalyErrs[k]; measureErr == nil {
					v, text, detail, ok, measureErr = e.checkBoardAnomaly(ctx, t, r, st)
				}
				newest = st.newest
			} else if r.Metric == "anomaly" {
				k := key{t: t, w: r.Window, about: r.about()}
				st, seen := anomalyCache[k]
				if !seen {
					var err error
					if st, err = e.anomalyStats(ctx, t, r.Window, k.about); err != nil {
						anomalyErrs[k] = err
					}
					anomalyCache[k] = st
				}
				measureErr = anomalyErrs[k]
				v, text, detail, ok = r.measureAnomaly(st)
				newest = st.newest
			} else if r.slo != nil {
				k := sloKey{t, r.slo}
				st, seen := sloCache[k]
				if !seen {
					var err error
					if st, err = e.sloStatus(ctx, t, *r.slo); err != nil {
						sloErrs[k] = err
					}
					sloCache[k] = st
				}
				measureErr = sloErrs[k]
				v, text, detail, ok = r.measureBurn(st)
				newest = st.at
			} else {
				k := key{t: t, w: r.Window, about: r.about()}
				if r.Metric == "stale" {
					k.w = time.Minute // any window: only the newest time is used
				}
				if r.Kind != "" {
					k.rule = r.Text
				}
				w, seen := cache[k]
				if !seen && errs[k] == nil {
					var err error
					switch {
					case r.Metric == "stale" && k.about != (DashboardFilter{}):
						// The part's own newest entry, not the table's.
						var hi *time.Time
						if _, hi, err = e.spanOf(ctx, t, k.about); hi != nil {
							w.newest = hi.UTC()
						}
					case r.Kind != "":
						w, err = e.boardStats(ctx, t, r)
					default:
						w, err = e.windowStats(ctx, t, k.w, k.about)
					}
					if err != nil {
						errs[k] = err
					}
					cache[k] = w
				}
				measureErr = errs[k]
				v, text, detail, ok = r.measure(w, now)
				newest = w.newest
			}
			e.alertMu.Lock()
			st := e.alertState[alertKey(r.Text, t.name)]
			if st == nil {
				st = &alertState{}
				e.alertState[alertKey(r.Text, t.name)] = st
			}
			if measureErr != nil {
				st.err = measureErr.Error()
				e.alertMu.Unlock()
				continue
			}
			st.err, st.detail = "", detail
			if !ok {
				// Too little to go on: the rule stays as it was.
				st.value, st.hasNum = "", false
				e.alertMu.Unlock()
				continue
			}
			st.value, st.num, st.hasNum, st.logTo = text, v, true, newest
			firing := v > r.Threshold
			if !r.Above {
				firing = v < r.Threshold
			}
			worse := v > st.peak
			if !r.Above {
				worse = v < st.peak
			}
			switch {
			case firing && st.firing:
				if !st.clearSince.IsZero() && st.episode != nil {
					st.episode.Flaps++ // back within the quiet time: the same alert
				}
				st.clearSince = time.Time{}
				if worse && st.episode != nil {
					st.peak, st.episode.Peak = v, text
				}
			case !firing && st.firing && e.opts.AlertQuiet > 0:
				// Resolved only once clear for the quiet time.
				if st.clearSince.IsZero() {
					st.clearSince = now
				}
				if now.Sub(st.clearSince) < e.opts.AlertQuiet {
					firing = true
				}
			}
			class := r.causeClass(text)
			look := !e.opts.NoAlertCauses && firing && class != "" && !newest.IsZero()
			cause := causeDue{rule: r, t: t, class: class, to: newest.Add(time.Microsecond), change: -1}
			if firing != st.firing {
				st.firing = firing
				st.clearSince = time.Time{}
				var peak string
				if firing {
					ep := &AlertEpisode{Rule: r.Text, Table: t.name, Start: now.UTC().Format(time.RFC3339), Value: text, Peak: text, start: now}
					st.episode, st.peak = ep, v
					st.fired++
					st.logFrom = newest.Add(-r.Window)
					st.causes, st.causesTold, st.causesFrom = nil, false, newest.Add(-r.Window)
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
				at := newest
				if r.Metric == "stale" || at.IsZero() {
					at = now
				}
				if firing {
					st.since = now
				}
				a := Alert{Rule: r.Text, Table: t.name, Firing: firing, Value: text, Detail: detail, Peak: peak}
				change := AlertChange{Alert: a, Started: st.since}
				if firing {
					change.Since = now.UTC().Format(time.RFC3339)
				} else {
					change.Lasted = now.Sub(st.since)
					if !st.causesTold {
						change.Causes = st.causes // found too late to be sent when it started
					}
				}
				msg := fmt.Sprintf("Alert %s: %s, over %s (%s) in %s", r.Text, text, r.threshold(), detail, t.name)
				switch {
				case r.Metric == "anomaly":
					msg = fmt.Sprintf("Alert %s: %s, outside the normal range for %s (%s) in %s", r.Text, text, fmtWindow(r.Window), detail, t.name)
				case !r.Above:
					msg = fmt.Sprintf("Alert %s: %s, under %s (%s) in %s", r.Text, text, r.threshold(), detail, t.name)
				}
				if !firing {
					msg = fmt.Sprintf("Resolved %s after %s: %s (%s) in %s", r.Text, fmtLasted(now.Sub(st.since)), text, detail, t.name)
				}
				change.Message = msg
				if look {
					cause.change = len(changes)
					due = append(due, cause)
				}
				changes = append(changes, change)
				e.alertMu.Unlock()
				e.markAlert(at, msg)
				continue
			}
			if look && len(st.causes) == 0 && now.Sub(st.since) < causesRetry {
				due = append(due, cause)
			}
			e.alertMu.Unlock()
		}
	}
	e.findCauses(ctx, due, changes)
	changes = e.applySilences(changes, now)
	e.addStretches(changes)
	for _, c := range changes {
		if e.opts.OnAlert != nil {
			e.opts.OnAlert(c)
		}
	}
	return changes
}

// markAlert adds an alert's start or end to the charts' events, unless the
// same one is there already (as after a restart in the middle of it).
func (e *Engine) markAlert(at time.Time, msg string) {
	if e.opts.EventsPath == "" || e.opts.EventsRead {
		return
	}
	label := msg
	if r := []rune(label); len(r) > MaxEventLabel {
		label = string(r[:MaxEventLabel-1]) + "…"
	}
	at = at.Truncate(time.Second)
	for _, ev := range e.Events(at, at.Add(time.Second), 0) {
		if ev.Label == label {
			return
		}
	}
	// If it can't be saved (no room, a read-only disk), the alert still
	// shows on the terminal and in the page.
	_, _ = e.AddEvent(EventInput{Time: at, Label: label})
}
