package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/logwho"
	"github.com/pcmerc/local-athena/internal/urlsecrets"
)

// Alert rules for the logs that have a board rather than an HTTP dashboard.
// They start with the kind of log, as a route's rule starts with its path:
//
//	cloudtrail denied>20       over 20 calls denied in the newest 15 minutes
//	waf blocked>10%/1h         over 10% of requests blocked in the newest hour
//	cloudwatch p95>3s          Lambda's 95th percentile duration
//	vpc stale>1h               no new flow for an hour
//	cloudtrail findings        each new call worth a look
//	cloudwatch newerrors       each error message no earlier log line has
//	waf anomaly                more than normal for the time of day (see
//	                           boardanomaly.go)
//
// A rule without a kind watches HTTP logs alone, as it always has.

// boardMetric is one figure of a board a rule can watch: the rows that
// meet cond, as a count or a share of those that meet of.
type boardMetric struct {
	key       string
	cond      string
	one, many string // what cond's rows are: denied call, denied calls
	// of: what a share is of, every row counted unless given; ofMany is
	// what those rows are.
	of, ofMany string
	// who: what most of them share (the caller, the rule), as an alert
	// names it.
	who string
	// quiet: no bad news in itself, so an anomaly rule watches it only
	// when it names it.
	quiet bool
	// byRule: what the user's own rules turned away or matched. After a
	// change to them more of it may be what was meant, so a before-and-after
	// comparison calls it neither worse nor better.
	byRule bool
	// lists: it needs the known-bad lists (knownbad.go).
	lists bool
}

// boardAlerts is what a board's rules can watch.
type boardAlerts struct {
	name    string // of the logs, for messages
	unit    string // the rows, many; also the metric that counts them all
	metrics []boardMetric
	// lat is a duration in seconds, for p50, p95 and p99; "" for none.
	lat, latMany string
	latName      string // what it is of, for the digest: Lambda
	// fresh is the rule that tells of new things, "" for none.
	fresh string
	// noAnomaly says why there is no anomaly rule for them, "" if there is.
	noAnomaly string
}

const boardWho = "coalesce(CAST(%s AS VARCHAR), '-')"

// modeSQL is the most common value of x; of several as common, the first in
// order, and not whichever DuckDB's threads came to first.
func modeSQL(x string) string { return "mode(" + x + " ORDER BY " + x + ")" }

var boardRules = map[string]*boardAlerts{
	"waf": {name: "AWS WAF", unit: "requests", metrics: []boardMetric{
		{key: "blocked", cond: "action = 'BLOCK'", one: "blocked request", many: "blocked requests", who: "terminatingruleid", byRule: true},
		{key: "challenged", cond: "action IN ('CAPTCHA', 'CHALLENGE')", one: "challenged request", many: "challenged requests", who: "terminatingruleid", byRule: true},
		{key: "counted", cond: "action <> 'BLOCK' AND " + wafCounted, one: "request a COUNT rule matched", many: "requests a COUNT rule matched", quiet: true, byRule: true},
	}},
	"vpc": {name: "VPC Flow Logs", unit: "flows", metrics: []boardMetric{
		{key: "rejected", cond: "action = 'REJECT'", one: "rejected flow", many: "rejected flows", who: "srcaddr", byRule: true},
	}},
	"tgw": {name: "Transit Gateway", unit: "flows", metrics: []boardMetric{
		{key: "lost", cond: tgwLost, one: "flow that lost packets", many: "flows that lost packets", who: "loss_reason"},
		{key: "noroute", cond: "packets_lost_no_route > 0", one: "flow with no route", many: "flows with no route", who: "dstaddr"},
		{key: "blackhole", cond: "packets_lost_blackhole > 0", one: "flow to a blackhole route", many: "flows to a blackhole route", who: "dstaddr"},
	}},
	"netfw": {name: "Network Firewall", unit: "events", metrics: []boardMetric{
		{key: "alerts", cond: "log_type = 'alert'", one: "firewall alert", many: "firewall alerts", who: "signature", byRule: true},
		{key: "blocked", cond: "action = 'blocked'", one: "blocked event", many: "blocked events", who: "signature", byRule: true},
	}},
	"resolver": {name: "Route 53 Resolver", unit: "queries", metrics: []boardMetric{
		{key: "nxdomain", cond: "rcode = 'NXDOMAIN'", one: "NXDOMAIN answer", many: "NXDOMAIN answers", who: "srcaddr"},
		{key: "servfail", cond: "rcode = 'SERVFAIL'", one: "SERVFAIL answer", many: "SERVFAIL answers", who: "srcaddr"},
		{key: "blocked", cond: "firewall_rule_action = 'BLOCK'", one: "query DNS Firewall blocked", many: "queries DNS Firewall blocked", who: "srcaddr", byRule: true},
	}},
	"nlb": {name: "NLB", unit: "connections", metrics: []boardMetric{
		{key: "failed", cond: nlbOutcome + " = 'failed'", one: "failed TLS handshake", many: "failed TLS handshakes", who: "elb"},
		{key: "alerts", cond: nlbOutcome + " = 'alert'", one: "TLS alert", many: "TLS alerts", who: "elb"},
	}},
	"alb-conn": {name: "ALB connection", unit: "connections", lat: "tls_handshake_latency", latName: "TLS handshake", latMany: "TLS handshakes", metrics: []boardMetric{
		{key: "failed", cond: connOutcome + " = 'failed'", one: "failed TLS handshake", many: "failed TLS handshakes", who: "tls_verify_error"},
		{key: "oldtls", cond: "coalesce(tls_protocol " + oldTLS + ", false)", one: "old TLS connection", many: "old TLS connections", who: "client_ip"},
	}},
	"alb-health": {name: "ALB health check", unit: "checks", lat: healthTime, latName: "health check", latMany: "checks that passed", metrics: []boardMetric{
		{key: "failed", cond: healthFailed, one: "failed health check", many: "failed health checks", who: "target_addr"},
		{key: "timeouts", cond: healthFailed + " AND coalesce(reason_code, '') IN ('TimedOut', 'RequestTimedOut')", one: "health check timeout", many: "health check timeouts", who: "target_addr"},
	}},
	"cloudtrail": {name: "CloudTrail", unit: "calls", fresh: "findings", metrics: []boardMetric{
		{key: "denied", cond: trailOutcome + " = 'denied'", one: "denied call", many: "denied calls", who: "actor"},
		{key: "failed", cond: trailOutcome + " = 'failed'", one: "failed call", many: "failed calls", who: "actor"},
		{key: "changes", cond: trailOutcome + " = 'change'", one: "change", many: "changes", who: "actor", quiet: true},
		{key: "root", cond: trailRoot, one: "call by the root user", many: "calls by the root user", who: "eventname"},
		{key: "signins", cond: "coalesce(" + trailSignIn + " = 'Failure', false)", one: "failed console sign-in", many: "failed console sign-ins",
			of: trailSignIn + " IS NOT NULL", ofMany: "console sign-ins", who: "sourceipaddress"},
	}},
	// A finding counts once, however often it was updated (countOf).
	"guardduty": {name: "GuardDuty", unit: "findings", fresh: "findings", noAnomaly: "GuardDuty itself tells what is out of the ordinary: guardduty findings tells of each new one", metrics: []boardMetric{
		{key: "high", cond: "severity >= 7", one: "high or critical finding", many: "high or critical findings", who: "type"},
		{key: "medium", cond: "severity_level = 'medium'", one: "medium finding", many: "medium findings", who: "type"},
		{key: "low", cond: "severity_level = 'low'", one: "low finding", many: "low findings", who: "type", quiet: true},
	}},
	"securityhub": {name: "Security Hub", unit: "findings", fresh: "findings", noAnomaly: "how many findings there are is no measure of anything: securityhub findings tells of each new one", metrics: []boardMetric{
		{key: "high", cond: "severity >= 7", one: "high or critical finding", many: "high or critical findings", who: "type"},
		{key: "medium", cond: "severity_level = 'medium'", one: "medium finding", many: "medium findings", who: "type"},
		{key: "low", cond: "severity_level = 'low'", one: "low finding", many: "low findings", who: "type", quiet: true},
		{key: "threats", cond: hubOf(logformat.HubThreat), one: "threat", many: "threats", who: "type"},
		{key: "sensitive", cond: hubOf(logformat.HubSensitive), one: "finding of sensitive data", many: "findings of sensitive data", who: "type"},
		{key: "exposures", cond: hubOf(logformat.HubExposure), one: "exposure", many: "exposures", who: "type"},
		{key: "vulnerabilities", cond: hubOf(logformat.HubVulnerability), one: "vulnerability", many: "vulnerabilities", who: "type"},
		{key: "failed", cond: hubOf(logformat.HubPosture), one: "failed check", many: "failed checks", who: "type"},
	}},
	"cloudwatch": {name: "CloudWatch", unit: "events", fresh: "newerrors", lat: "duration_ms / 1000", latName: "Lambda", latMany: "Lambda invocations", metrics: []boardMetric{
		{key: "errors", cond: cwKind + " = 'error'", one: "error", many: "errors", who: "log_group"},
		{key: "warnings", cond: cwKind + " = 'warning'", one: "warning", many: "warnings", who: "log_group"},
		{key: "timeouts", cond: cwTimeout, one: "Lambda timeout", many: "Lambda timeouts", of: cwReport, ofMany: "Lambda invocations", who: "function_name"},
		{key: "crashes", cond: cwCrash, one: "Lambda crash", many: "Lambda crashes", of: cwReport, ofMany: "Lambda invocations", who: "function_name"},
	}},
}

const (
	// defaultBoardWindow: these logs come in larger batches than a load
	// balancer's, and later, so rules on them look further back.
	defaultBoardWindow = 15 * time.Minute
	// defaultFreshWindow is a findings or newerrors rule's first look back,
	// and how late a log line may come and still be told of.
	defaultFreshWindow = time.Hour
	freshLimit         = 1000 // how many one check reads
	freshListed        = 3    // how many an alert names
)

var (
	boardRulePrefix = regexp.MustCompile(`^\s*([A-Za-z]+(?:-[A-Za-z]+)*)\s+(\S.*)$`)
	boardFreshRe    = regexp.MustCompile(`(?i)^\s*(findings|newerrors)\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)
)

// kindNames are the kinds with rules of their own, sorted.
func kindNames() []string {
	out := make([]string, 0, len(boardRules))
	for k := range boardRules {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (b *boardAlerts) metric(key string) *boardMetric {
	for i := range b.metrics {
		if b.metrics[i].key == key {
			return &b.metrics[i]
		}
	}
	return nil
}

// takes lists what a kind's rules can watch, for messages.
func (b *boardAlerts) takes() string {
	out := []string{b.unit}
	for _, m := range b.metrics {
		out = append(out, m.key)
	}
	if b.lat != "" {
		out = append(out, "p50", "p95", "p99")
	}
	out = append(out, "stale")
	if b.fresh != "" {
		out = append(out, b.fresh)
	}
	for k, x := range boardRules {
		if x == b {
			out = append(out, boardCaught(k)...)
		}
	}
	if b.noAnomaly == "" {
		out = append(out, "anomaly")
	}
	return strings.Join(out, ", ")
}

// parseBoardRule reads a rule that starts with a kind of log, and then a
// part of those logs if it is for one; ok says whether s is one.
func parseBoardRule(s string) (r AlertRule, ok bool, err error) {
	pm := boardRulePrefix.FindStringSubmatch(s)
	if pm == nil {
		return AlertRule{}, false, nil
	}
	kind := strings.ToLower(pm[1])
	b := boardRules[kind]
	if b == nil {
		return AlertRule{}, false, nil
	}
	s = strings.TrimSpace(s)
	bad := func(why string) (AlertRule, bool, error) {
		return AlertRule{}, true, fmt.Errorf("alert %q: %s", short(s), why)
	}
	f, part, name, rest, err := cutParts("alert", kind, pm[2])
	if err != nil {
		return AlertRule{}, true, err
	}
	if securityRe.MatchString(rest) {
		return bad("security takes no kind of log: it turns on the rules for all of them; to leave these out, security,-" + kind)
	}
	if unhiddenRe.MatchString(rest) {
		return bad("unhidden takes no kind of log: it looks through all the logs, these too")
	}
	if costRulePrefix.MatchString(rest) {
		one := ""
		if f.Group != "" {
			one = "; for one " + partName(kind, "group") + " alone, group=" + short(f.Group) + " " + strings.TrimSpace(rest)
		}
		return bad("a cost rule takes no kind of log: cost>2/h watches every table with a cost estimate, this one's too if it has one" + one)
	}
	if r, err = parseKindRule(kind, s, rest); err != nil || part == "" {
		return r, true, err
	}
	r.Filter, r.For, r.Text = f, name, kind+" "+part+strings.TrimPrefix(r.Text, kind)
	return r, true, nil
}

// parseKindRule reads rest, what a rule for a kind of log says of it; s is
// the whole of it, for what is wrong with it.
func parseKindRule(kind, s, rest string) (r AlertRule, err error) {
	b := boardRules[kind]
	ok := false
	bad := func(why string) (AlertRule, error) { return AlertRule{}, fmt.Errorf("alert %q: %s", short(s), why) }
	if m := boardFreshRe.FindStringSubmatch(rest); m != nil {
		name := strings.ToLower(m[1])
		if name != b.fresh {
			return bad(name + " is for " + freshKinds(name) + "; " + kind + " rules take " + b.takes())
		}
		r = AlertRule{Kind: kind, Metric: name, Above: true, Window: defaultFreshWindow, Text: kind + " " + name}
		if m[2] != "" {
			if r.Window, ok = ruleWindow(m[2], m[3]); !ok {
				return bad("the window is from 1m to 24h")
			}
			if r.Window != defaultFreshWindow {
				r.Text += "/" + m[2] + strings.ToLower(m[3])
			}
		}
		return r, nil
	}
	if r, ok, err := parseBoardCaught(kind, rest); err != nil {
		return bad(err.Error() + "; " + kind + " rules take " + b.takes())
	} else if ok {
		return r, nil
	}
	if r, ok, err := parseBoardAnomaly(kind, rest); err != nil {
		return bad(err.Error())
	} else if ok {
		return r, nil
	}
	m := alertRe.FindStringSubmatch(rest)
	if m == nil {
		return bad("after " + kind + ", write a rule such as " + b.example(kind) + "; it takes " + b.takes())
	}
	r = AlertRule{Kind: kind, Metric: strings.ToLower(m[1]), Above: m[2] == ">", Window: defaultBoardWindow}
	v, err := strconv.ParseFloat(m[3], 64)
	if err != nil || math.IsInf(v, 0) {
		return bad(strconv.Quote(m[3]) + " is not a number")
	}
	unit := m[4]
	switch {
	case r.Metric == "stale":
		d := map[string]time.Duration{"m": time.Minute, "h": time.Hour}[unit]
		if d == 0 || !r.Above || m[5] != "" {
			return bad("write it as " + kind + " stale>1h: no new log entry for an hour")
		}
		r.Threshold, r.Window = v*float64(d), 0
		if time.Duration(r.Threshold) < time.Minute {
			return bad("give a minute or more")
		}
		r.Text = kind + " stale>" + m[3] + unit
		return r, nil
	case b.lat != "" && (r.Metric == "p50" || r.Metric == "p95" || r.Metric == "p99"):
		switch unit {
		case "ms":
			v /= 1000
		case "", "s":
		default:
			return bad("give the time in ms or s, e.g. 3s")
		}
	case r.Metric == b.unit:
		if unit != "" {
			return bad("give a number of " + b.unit + " in the window, e.g. " + kind + " " + b.unit + "<100/1h")
		}
	case b.metric(r.Metric) != nil:
		if unit != "" && unit != "%" {
			return bad("give a number, or a share in percent, e.g. 5%")
		}
		if r.Share = unit == "%"; r.Share && v > 100 {
			return bad("a share is at most 100%")
		}
	default:
		return bad(kind + " rules take " + b.takes())
	}
	r.Threshold = v
	if m[5] != "" {
		if r.Window, ok = ruleWindow(m[5], m[6]); !ok {
			return bad("the window is from 1m to 24h")
		}
	}
	r.Text = kind + " " + r.Metric + m[2] + m[3] + unit
	if r.Window != defaultBoardWindow {
		r.Text += "/" + m[5] + m[6]
	}
	return r, nil
}

func (b *boardAlerts) example(kind string) string {
	return kind + " " + b.metrics[0].key + ">5%"
}

// boardRuleHint says how a rule on a board's figure is written, when s is
// one without its kind of log: "" if it isn't.
func boardRuleHint(s string) string {
	name := ""
	if m := boardFreshRe.FindStringSubmatch(s); m != nil {
		name = strings.ToLower(m[1])
	} else if m := boardCaughtRe.FindStringSubmatch(s); m != nil {
		name = strings.ToLower(m[1])
	} else if m := alertRe.FindStringSubmatch(s); m != nil {
		name = strings.ToLower(m[1])
	} else if m := boardAnomalyRe.FindStringSubmatch(s); m != nil {
		name = strings.ToLower(m[1])
	}
	if name == "" {
		return ""
	}
	var kinds []string
	for _, k := range kindNames() {
		if b := boardRules[k]; b.fresh == name || b.unit == name || b.metric(name) != nil || slices.Contains(boardCaught(k), name) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		return ""
	}
	return fmt.Sprintf("%s is for %s logs: write the kind of log first, %s %s", name, strings.Join(kinds, ", "), kinds[0], strings.TrimSpace(s))
}

// watches says whether a rule is checked on a table: a rule with a kind on
// that kind's, a cost rule on those with a cost estimate, an unhidden one on
// all that have text in them, a smuggling, mistaken or rotating one on those
// that say, a cameback one on all that an abuse report is made from, a blocklist one on all that can
// tell who got through a block, those on a country rule on all that can tell
// whose requests did, a newcountries one on those of a WAF and a
// Network Load Balancer besides HTTP logs, and the rest on HTTP logs.
func (r AlertRule) watches(t *tableSet) bool {
	switch {
	case r.Kind != "":
		return strings.EqualFold(t.format.Name, r.Kind)
	case r.Metric == "cost":
		return costable(t)
	case r.Metric == "unhidden":
		return len(findCalls(t.format)) > 0
	case r.Metric == "smuggling":
		return smuggleSQL(t.format.Dash) != ""
	case r.Metric == "mistaken":
		return t.format.Dash != nil && mistakenLogOf(t) != nil
	case r.Metric == "rotating":
		return t.format.Dash != nil && printLogOf(t) != nil
	case r.Metric == "cameback":
		return abuseKindOf(t) != ""
	case r.Metric == "blocklist":
		return tellsBlocks(t)
	case r.onRule():
		return blockEyeOf(t, blockAny) != nil
	case r.Metric == "watched":
		return watchable(t)
	case r.Metric == "newcountries":
		l := countryLogOf(t)
		return l != nil && !l.users
	}
	return t.format.Dash != nil
}

// Unwatched are the rules that no table loaded is checked by: there are no
// logs of their kind. Security is one when that goes for all it turns on.
func (e *Engine) Unwatched() []string {
	var out []string
	security, some := false, false
	for _, r := range e.opts.Alerts {
		security = security || r.set
		switch on := e.watched(r); {
		case on:
			some = some || r.set
		case !r.set:
			out = append(out, r.Text)
		}
	}
	if security && !some {
		out = append(out, "security")
	}
	return out
}

// watched says whether a rule is checked on any table loaded.
func (e *Engine) watched(r AlertRule) bool {
	for _, t := range e.tablesNow() {
		if r.watches(t) {
			return true
		}
	}
	return false
}

// boardBase is the condition every row a rule or a digest counts meets.
func boardBase(kind string) string {
	if hasFindings(kind) {
		return findingOpen
	}
	if b := boards[kind]; b != nil && b.base != "" {
		return "(" + b.base + ")"
	}
	return "true"
}

// boardCols are a rule's two counts, as SQL: the rows a share is of, and
// those it watches.
func (r AlertRule) boardCols() (of, hits string) {
	base := boardBase(r.Kind)
	count := func(conds ...string) string {
		return countOf(r.Kind) + " FILTER (WHERE (" + strings.Join(append([]string{base}, conds...), ") AND (") + "))"
	}
	m := boardRules[r.Kind].metric(r.Metric)
	if m == nil {
		return count(), count()
	}
	if m.of != "" {
		return count(m.of), count(m.cond)
	}
	return count(), count(m.cond)
}

// boardStats measures a rule on the newest window of a table's logs.
func (e *Engine) boardStats(ctx context.Context, t *tableSet, r AlertRule) (windowStats, error) {
	var w windowStats
	var hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT max(time) FROM "+t.name).Scan(&hi); err != nil || hi == nil {
		return w, err
	}
	w.newest = hi.UTC()
	if r.Metric == "stale" {
		return w, nil
	}
	b := boardRules[r.Kind]
	of, hits := r.boardCols()
	who := "NULL"
	if m := b.metric(r.Metric); m != nil && m.who != "" {
		who = modeSQL(fmt.Sprintf(boardWho, m.who)) + " FILTER (WHERE " + boardBase(r.Kind) + " AND (" + m.cond + "))"
	}
	lat := "CAST(NULL AS DOUBLE)"
	if b.lat != "" {
		lat = "(" + b.lat + ")"
	}
	and, err := e.andAbout(t, r.about(), quote)
	if err != nil {
		return w, err
	}
	q := strings.NewReplacer("{of}", of, "{hits}", hits, "{who}", who, "{lat}", lat, "{about}", and,
		"{t}", onePer(r.Kind, t.name, "time > "+tsLiteral(w.newest.Add(-r.Window))+" AND time <= "+tsLiteral(w.newest), ""),
		"{from}", tsLiteral(w.newest.Add(-r.Window)), "{to}", tsLiteral(w.newest)).Replace(`SELECT {of}, {hits}, {who},
       count({lat}) FILTER (WHERE {lat} >= 0),
       quantile_cont({lat}, 0.50) FILTER (WHERE {lat} >= 0),
       quantile_cont({lat}, 0.95) FILTER (WHERE {lat} >= 0),
       quantile_cont({lat}, 0.99) FILTER (WHERE {lat} >= 0)
FROM {t}
WHERE time > {from} AND time <= {to}{about}`)
	var most *string
	err = e.db.QueryRowContext(ctx, q).Scan(&w.of, &w.hits, &most, &w.ok, &w.p50, &w.p95, &w.p99)
	if most != nil {
		w.who = *most
	}
	return w, err
}

// measureBoard works out a rule with a kind, as measure does.
func (r AlertRule) measureBoard(w windowStats) (v float64, text, detail string, ok bool) {
	b := boardRules[r.Kind]
	in := strings.TrimSpace(r.of() + " in the newest " + fmtWindow(r.Window) + " of logs")
	if r.Metric == b.unit {
		return float64(w.hits), commas(w.hits) + " " + unitOf(w.hits, b.unit), in, true
	}
	m := b.metric(r.Metric)
	if m == nil { // p50, p95, p99
		p := map[string]*float64{"p50": w.p50, "p95": w.p95, "p99": w.p99}[r.Metric]
		detail = commas(w.ok) + " " + unitOf(w.ok, b.latMany) + " " + in
		if w.ok < minAlertRequests || p == nil {
			return 0, "", detail, false
		}
		return *p, fmt.Sprintf("%s %s", r.Metric, fmtSeconds(*p)), detail, true
	}
	ofMany := m.ofMany
	if ofMany == "" {
		ofMany = b.unit
	}
	of := commas(w.of) + " " + unitOf(w.of, ofMany)
	most := ""
	if w.hits > 0 && !r.names(w.who) {
		most = m.most(w.who)
	}
	if r.Share {
		detail = commas(w.hits) + " of " + of + " " + in + most
		if w.of < minAlertRequests {
			return 0, "", detail, false
		}
		v = 100 * float64(w.hits) / float64(w.of)
		return v, fmt.Sprintf("%.1f%% %s", v, m.many), detail, true
	}
	what := m.many
	if w.hits == 1 {
		what = m.one
	}
	return float64(w.hits), commas(w.hits) + " " + what, "of " + of + " " + in + most, true
}

// most says what most of a metric's rows share, who: "" for nothing.
func (m *boardMetric) most(who string) string {
	if who == "" || who == "-" {
		return ""
	}
	by := "by"
	switch m.who {
	case "log_group", "elb", "function_name":
		by = "in"
	case "sourceipaddress", "srcaddr", "src_ip", "client_ip":
		by = "from"
	case "eventname", "tls_verify_error":
		by = "often"
	case "type":
		by = "of type"
	case "loss_reason":
		by = "for"
	case "dstaddr":
		by = "to"
	case "terminatingruleid", "signature":
		// "by" and a name alone is a person: redaction goes by it.
		by = "by rule"
	}
	return ", most " + by + " `" + plainPath(who) + "`"
}

// unitOf is many, or its singular for one of them.
func unitOf(n int64, many string) string {
	if n != 1 {
		return many
	}
	if s, ok := strings.CutSuffix(many, "ies"); ok { // queries, vulnerabilities
		return s + "y"
	}
	if s, ok := strings.CutPrefix(many, "findings of"); ok {
		return "finding of" + s
	}
	if s, ok := strings.CutSuffix(many, "shes"); ok { // crashes
		return s + "sh"
	}
	return strings.TrimSuffix(many, "s")
}

// ---------------------------------------------------------- findings

// trailTold is the condition for a finding a rule and the digest tell of:
// a failed sign-in alone isn't one (signins counts those).
const trailTold = "finding IS NOT NULL AND finding <> 'console sign-in failed'"

// findingsSQL lists the calls worth a look in {where}, one row for each
// kind of finding, call and caller, the most serious first; cols go before,
// and group with them.
func findingsSQL(kind, t, where, cols, group string) string {
	if hasFindings(kind) {
		return newFindingsSQL(kind, t, where, cols, group)
	}
	return strings.NewReplacer("{t}", t, "{where}", where, "{cols}", cols, "{group}", group,
		"{finding}", trailFinding, "{rank}", trailRank, "{resource}", trailResource, "{on_user}", trailOnUser).Replace(`WITH f AS (
  SELECT time, {finding} AS finding, eventname AS event, coalesce(actor, '') AS actor, sourceipaddress AS src,
         coalesce({resource}, '') AS resource, coalesce({on_user}, '') AS on_user
  FROM {t}
  WHERE {where}
)
SELECT {cols}finding, coalesce(event, ''), actor, count(*) AS calls, coalesce(mode(src ORDER BY src), ''),
       any_value(resource ORDER BY time, resource), any_value(on_user ORDER BY time, on_user), '' AS id, false AS outward
FROM f
WHERE ` + trailTold + `
GROUP BY {group}finding, event, actor
ORDER BY {group}{rank}, calls DESC, event, actor`)
}

// A finding is one call worth a look, and how often it was made.
type finding struct {
	kind, event, actor    string
	calls                 int64
	src, resource, onUser string
	id                    string // GuardDuty's or Security Hub's: of one finding
	outward               bool   // src is whom the account's own server went to
}

func (f finding) key() string {
	if f.id != "" {
		return f.kind + "\x00" + f.id
	}
	return f.kind + "\x00" + f.event + "\x00" + f.actor
}

// String says what it is. What comes from the logs is in code spans, on
// one line and cut short, as a path is.
func (f finding) String() string {
	code := func(s string) string { return "`" + plainPath(s) + "`" }
	s := f.kind + " (" + code(f.event)
	if f.onUser != "" {
		s += " for " + code(f.onUser)
	} else if f.resource != "" {
		s += " on " + code(f.resource)
	}
	if f.actor != "" && f.kind != "root user" {
		s += " by " + code(f.actor)
	}
	if f.src != "" {
		from := " from "
		if f.outward {
			from = " to "
		}
		s += from + clientText(f.src)
	}
	if f.calls > 1 {
		s += ", " + commas(f.calls) + " times"
	}
	return s + ")"
}

// findingsIn lists the findings in [from, to) of a CloudTrail, GuardDuty or
// Security Hub table, among the rows that meet conds; args are what conds binds.
func (e *Engine) findingsIn(ctx context.Context, kind, t string, from, to time.Time, limit int, conds []string, args ...any) ([]finding, error) {
	where := strings.Join(append([]string{"time >= " + tsLiteral(from), "time < " + tsLiteral(to)}, conds...), " AND ")
	rows, err := e.db.QueryContext(ctx, findingsSQL(kind, e.findingsOnce(kind, t), where, "", "")+"\nLIMIT "+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []finding
	for rows.Next() {
		var f finding
		if err := rows.Scan(&f.kind, &f.event, &f.actor, &f.calls, &f.src, &f.resource, &f.onUser, &f.id, &f.outward); err != nil {
			return nil, err
		}
		f.event, f.actor, f.src = shown(ctx, "event", f.event), shown(ctx, "actor", f.actor), shown(ctx, "client_ip", f.src)
		f.resource, f.onUser = shown(ctx, "resource", f.resource), shown(ctx, "on_user", f.onUser)
		out = append(out, f)
	}
	return out, rows.Err()
}

func findingItems(list []finding) []newItem {
	out := make([]newItem, len(list))
	for i, f := range list {
		out[i] = newItem{key: f.key(), text: f.String()}
	}
	return out
}

func findingsText(fresh []newItem) string {
	return freshText(fresh, "new finding", "no new findings", freshListed)
}

// --------------------------------------------------------- new errors

// A newError is an error message, with what differs from one event to the
// next taken out (cwPattern), and how often it was logged.
type newError struct {
	pattern string
	events  int64
	group   string
}

// errorText is an error message as an alert or a digest shows it: what
// looks like a password, key or token hidden, the user it names left out, in
// a code span, cut short.
func errorText(pattern string) string {
	return "`" + plainPath(logwho.Replace(urlsecrets.MaskText(pattern), func(name string) string {
		if labelledUser.MatchString(name) { // a redacted digest's
			return name
		}
		return "{user}"
	})) + "`"
}

// labelledUser is a user as redaction writes one; numbers may be # already.
var labelledUser = regexp.MustCompile(`^user-[0-9a-f#]{1,16}$`)

func (n newError) String() string {
	s := errorText(n.pattern) + " (" + commas(n.events)
	if n.group != "" {
		s += " in `" + plainPath(n.group) + "`"
	}
	return s + ")"
}

var cwIsError = cwKind + " = 'error'"

// errorsIn lists the error messages in [from, to) of a CloudWatch table,
// the most frequent first, among the rows that meet conds (args are what
// they bind); with fresh, only those no earlier line of the table has, or
// with of, none that of picks.
func (e *Engine) errorsIn(ctx context.Context, t string, from, to time.Time, fresh bool, limit int, conds []string, args ...any) ([]newError, error) {
	return e.errorsOf(ctx, t, from, to, fresh, limit, false, conds, args...)
}

// errorsOf is errorsIn, with own to compare with the earlier lines that
// meet conds alone: the errors new to a part of the logs.
func (e *Engine) errorsOf(ctx context.Context, t string, from, to time.Time, fresh bool, limit int, own bool, conds []string, args ...any) ([]newError, error) {
	seen, join := "", ""
	if fresh {
		seen = `, seen AS (
  SELECT DISTINCT {pattern} AS pattern FROM {t} WHERE time < {from} AND {error}{own}
)`
		join = "ANTI JOIN seen USING (pattern)"
	}
	and := ""
	for _, c := range conds {
		and += " AND " + c
	}
	ownAnd := ""
	if own && fresh {
		ownAnd = and
		args = append(slices.Clone(args), args...) // bound again
	}
	q := strings.NewReplacer("{pattern}", cwPattern, "{error}", cwIsError, "{t}", t, "{from}", tsLiteral(from), "{to}", tsLiteral(to), "{and}", and, "{own}", ownAnd).Replace(
		`WITH cur AS (
  SELECT {pattern} AS pattern, count(*) AS events, coalesce(mode(log_group ORDER BY log_group), '') AS log_group
  FROM {t}
  WHERE time >= {from} AND time < {to} AND {error}{and}
  GROUP BY 1
)` + seen + `
SELECT pattern, events, log_group
FROM cur ` + join + `
WHERE pattern IS NOT NULL
ORDER BY events DESC, pattern
LIMIT ` + strconv.Itoa(limit))
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []newError
	for rows.Next() {
		var n newError
		if err := rows.Scan(&n.pattern, &n.events, &n.group); err != nil {
			return nil, err
		}
		n.pattern, n.group = shown(ctx, "pattern", n.pattern), shown(ctx, "log_group", n.group)
		out = append(out, n)
	}
	return out, rows.Err()
}

func newErrorItems(list []newError) []newItem {
	out := make([]newItem, len(list))
	for i, n := range list {
		out[i] = newItem{key: n.pattern, text: n.String()}
	}
	return out
}

func newErrorsText(fresh []newItem) string {
	return freshText(fresh, "new error", "no new errors", freshListed)
}

// freshSpan is where a rule for new things starts to read t, up to its
// newest log line: a window back, or a window before the newest line of the
// check before, so that nothing that came in between, or late, is missed.
// read is the rule with what is read for its window, in whole minutes (or
// hours), as the message has it.
func (e *Engine) freshSpan(r AlertRule, t *tableSet, newest time.Time) (from time.Time, read AlertRule) {
	from = newest.Add(-r.Window)
	e.alertMu.Lock()
	if st := e.alertState[alertKey(r.Text, t.name)]; st != nil && !st.upTo.IsZero() {
		if back := st.upTo.Add(-r.Window); back.Before(from) {
			from = back
		}
	}
	e.alertMu.Unlock()
	unit := time.Minute
	if newest.Sub(from) > 2*time.Hour {
		unit = time.Hour
	}
	r.Window = (newest.Sub(from) + unit - 1).Truncate(unit)
	return from, r
}

// checkBoardFresh measures a findings or newerrors rule on one table and
// updates its state.
func (e *Engine) checkBoardFresh(ctx context.Context, r AlertRule, t *tableSet, now time.Time, changes *[]AlertChange) {
	describe, none := findingsText, "nothing worth a look in the newest %s of logs"
	if r.Metric == "newerrors" {
		describe, none = newErrorsText, "no error in the newest %s of logs is new"
	}
	if hasFindings(r.Kind) {
		none = "no new finding of medium severity or above in the newest %s"
	}
	var lo, hi, own *time.Time
	var args sqlArgs
	conds, err := e.aboutConds(t, r.about(), args.bind)
	if err == nil {
		err = e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi)
	}
	if err == nil && len(conds) > 0 {
		// New to a part of the logs is what none of its earlier lines has.
		own, _, err = e.spanOf(ctx, t, r.about())
		lo = own
	}
	if err != nil || hi == nil || lo == nil {
		e.checkFresh(r, t, now, changes, nil, time.Time{}, err, describe, "no logs"+r.of())
		return
	}
	newest := hi.UTC()
	from, read := e.freshSpan(r, t, newest)
	if r.Metric == "newerrors" && !from.After(lo.UTC()) {
		// Every error would be new: too little to go on.
		e.alertUnknown(r, t, "no logs"+r.of()+" before the newest "+fmtWindow(r.Window)+" to compare with")
		return
	}
	var items []newItem
	to := newest.Add(time.Microsecond)
	if r.Metric == "findings" {
		var list []finding
		list, err = e.findingsIn(ctx, r.Kind, t.name, from, to, freshLimit, conds, args...)
		items = findingItems(list)
	} else {
		var list []newError
		list, err = e.errorsOf(ctx, t.name, from, to, true, freshLimit, len(conds) > 0, conds, args...)
		items = newErrorItems(list)
	}
	win := fmtWindow(read.Window)
	detail := fmt.Sprintf(none, win)
	if n := int64(len(items)); n > 0 {
		detail = plural(n, "finding") + r.of() + " in the newest " + win + " of logs"
		if r.Metric == "newerrors" {
			detail = plural(n, "error") + " in the newest " + win + " of logs that no earlier log line has"
			if r.For != "" {
				detail = plural(n, "error") + r.of() + " in the newest " + win + " of logs that none of its earlier log lines has"
			}
		}
	}
	e.checkFresh(read, t, now, changes, items, newest, err, describe, detail)
	if err == nil {
		e.alertMu.Lock()
		e.alertState[alertKey(r.Text, t.name)].upTo = newest
		e.alertMu.Unlock()
	}
}

// ------------------------------------------------------------ replay

// boardMinutes reads the minute series of the rules with a kind that are
// for what about picks: every row, each rule's two counts, and the timed
// rows.
func (b *btRun) boardMinutes(ctx context.Context, about DashboardFilter) (*minuteSeries, error) {
	from := b.from.Add(-b.lookback)
	if from.Before(b.first) {
		from = b.first
	}
	ms := &minuteSeries{start: unixMinute(from), boardOf: map[string][]int64{}, boardHits: map[string][]int64{}}
	size := unixMinute(b.to.Add(-time.Microsecond)) - ms.start + 1
	lat := "false"
	cols := []string{"epoch_ms(time) // 60000", "epoch_us(min(time))", "epoch_us(max(time))", "count(*)"}
	if l := boardRules[strings.ToLower(b.t.format.Name)].lat; l != "" {
		lat = "(" + l + ") >= 0"
	}
	cols = append(cols, "count(*) FILTER (WHERE "+lat+")")
	var args sqlArgs // the rule may have come in a request: what it names is bound
	and, err := b.e.andAbout(b.t, about, args.bind)
	if err != nil {
		return nil, err
	}
	var counted []string // the rules' texts, or their objectives'
	for _, r := range b.rules {
		if r.about() != about {
			continue
		}
		if r.slo != nil {
			if !slices.Contains(counted, r.slo.Text) { // its two burn rules share it
				of, bad := r.slo.boardRows()
				cols = append(cols, "count(*) FILTER (WHERE "+of+")", "count(*) FILTER (WHERE "+bad+")")
				counted = append(counted, r.slo.Text)
			}
		} else if b := boardRules[r.Kind]; b != nil && (r.Metric == b.unit || b.metric(r.Metric) != nil) {
			of, hits := r.boardCols()
			cols = append(cols, of, hits)
			counted = append(counted, r.Text)
		}
	}
	rows, err := b.e.db.QueryContext(ctx, "SELECT "+strings.Join(cols, ",\n       ")+"\nFROM "+b.t.name+
		"\nWHERE time >= "+tsLiteral(from)+" AND time < "+tsLiteral(b.to)+and+"\nGROUP BY 1 ORDER BY 1", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	raw := make([][]int64, len(cols)-1)
	for i := range raw {
		raw[i] = make([]int64, size)
	}
	vals := make([]int64, len(cols))
	dest := make([]any, len(cols))
	for i := range dest {
		dest[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if i := vals[0] - ms.start; i >= 0 && i < size {
			for k := range raw {
				raw[k][i] = vals[k+1]
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ms.lo, ms.hi = raw[0], raw[1]
	ms.n, ms.ok = runningTotals(raw[2]), runningTotals(raw[3])
	for i, text := range counted {
		ms.boardOf[text], ms.boardHits[text] = runningTotals(raw[4+2*i]), runningTotals(raw[5+2*i])
	}
	return ms, nil
}

// replayBoardFresh replays a findings or newerrors rule, a check per
// window, end to end.
func (b *btRun) replayBoardFresh(ctx context.Context, r AlertRule, res *Backtest) error {
	w := r.Window
	res.EverySeconds = int(w / time.Second)
	addNote(res, "windows end to end, not overlapping")
	start := b.from.Truncate(w)
	secs := strconv.FormatInt(int64(w/time.Second), 10)
	bucket := "time_bucket(INTERVAL '" + secs + " seconds', time, " + tsLiteral(start) + ")"
	found := map[int64][]newItem{}
	add := func(win time.Time, it newItem) {
		k := int64(win.UTC().Sub(start) / w)
		if len(found[k]) < freshLimit {
			found[k] = append(found[k], it)
		}
	}
	describe := findingsText
	first := b.first
	var args sqlArgs
	and, err := b.e.andAbout(b.t, r.about(), args.bind)
	if err != nil {
		return err
	}
	if r.Metric == "findings" {
		where := "time >= " + tsLiteral(start) + " AND time < " + tsLiteral(b.to) + and
		rows, err := b.e.db.QueryContext(ctx, findingsSQL(r.Kind, b.e.findingsOnce(r.Kind, b.t.name), where, bucket+" AS win, ", "win, "), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var win time.Time
			var f finding
			if err := rows.Scan(&win, &f.kind, &f.event, &f.actor, &f.calls, &f.src, &f.resource, &f.onUser, &f.id, &f.outward); err != nil {
				return err
			}
			add(win, newItem{key: f.key(), text: f.String()})
		}
		if err := rows.Err(); err != nil {
			return err
		}
	} else {
		describe = newErrorsText
		if and != "" {
			lo, _, err := b.e.spanOf(ctx, b.t, r.about())
			if err != nil {
				return err
			}
			if lo == nil {
				res.Error = "no logs" + r.of()
				return nil
			}
			first = lo.UTC()
		}
		// An error is new in the window its first log line falls in.
		q := strings.NewReplacer("{pattern}", cwPattern, "{error}", cwIsError, "{t}", b.t.name, "{to}", tsLiteral(b.to),
			"{start}", tsLiteral(start), "{bucket}", bucket, "{secs}", secs, "{about}", and).Replace(`WITH r AS (
  SELECT {pattern} AS pattern, time, log_group
  FROM {t}
  WHERE time < {to} AND {error}{about}
), f AS (
  SELECT pattern, min(time) AS time
  FROM r
  GROUP BY pattern
  HAVING min(time) >= {start}
), w AS (
  SELECT pattern, {bucket} AS win FROM f
)
SELECT win, pattern, count(*) AS events, coalesce(mode(log_group ORDER BY log_group), '')
FROM r JOIN w USING (pattern)
WHERE r.time < win + INTERVAL '{secs} seconds'
GROUP BY win, pattern
ORDER BY win, events DESC, pattern`)
		rows, err := b.e.db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var win time.Time
			var n newError
			if err := rows.Scan(&win, &n.pattern, &n.events, &n.group); err != nil {
				return err
			}
			add(win, newItem{key: n.pattern, text: n.String()})
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if !start.After(first) {
			res.Unknown, res.UnknownWhy = 1, "the first window has no earlier logs to compare with"
		}
	}
	return b.replayFresh(r, res, start, func(k int64, lo, _ time.Time) ([]newItem, error) {
		if r.Metric == "newerrors" && !lo.After(first) {
			return nil, nil
		}
		return found[k], nil
	}, describe)
}

// noBacktestTable says why rules (not cost ones) have no table to be
// tested on, where their kind of log matters; nil where it doesn't.
func noBacktestTable(rules []AlertRule, tables []*tableSet, table string) error {
	for _, r := range rules {
		if r.Kind == "" {
			continue
		}
		msg := r.Kind + " rules are tested on " + boardRules[r.Kind].name + " logs"
		if table != "" {
			return backtestTableError(msg + "; " + table + " isn't one")
		}
		return backtestTableError(msg + ", and none are loaded")
	}
	for _, r := range rules {
		if r.Metric == "smuggling" {
			return backtestTableError("smuggling is tested on ALB access logs, the only ones that say how each request was written")
		}
		if r.Metric == "mistaken" {
			return backtestTableError("mistaken is tested on Cloudflare's logs, the only ones of a web server or proxy that say which rule turned a request away; for AWS WAF's: waf mistaken")
		}
		if r.Metric == "rotating" {
			return backtestTableError("rotating is tested on Cloudflare's logs, the only ones of a web server or proxy with TLS fingerprints; for AWS WAF's: waf rotating")
		}
	}
	for _, t := range tables {
		k := strings.ToLower(t.format.Name)
		if b := boardRules[k]; b != nil && t.name == table {
			return backtestTableError(fmt.Sprintf("a rule without a kind of log is tested on HTTP logs; for %s, start it with %s: %s", table, k, b.example(k)))
		}
	}
	return nil
}

// backtestTableError is ErrBacktestTable in words of its own.
type backtestTableError string

func (e backtestTableError) Error() string        { return string(e) }
func (e backtestTableError) Is(target error) bool { return target == ErrBacktestTable }

// ErrNoAlertTable is a check of rules with no logs they watch.
var ErrNoAlertTable = errors.New("none of the logs loaded are ones the rules watch: rules and objectives without a kind of log are for HTTP logs (" + logformat.HTTPLogs + "), and the rest start with theirs, e.g. cloudtrail denied>20 or nlb availability=99.9%")
