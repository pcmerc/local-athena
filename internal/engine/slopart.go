package engine

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// An objective or an alert rule can be for a part of its logs, so that one
// bad Lambda function doesn't spend the budget of them all, and one busy
// load balancer doesn't hide what another does:
//
//	cloudwatch function=checkout availability=99%
//	nlb group=net/api/50dc6c495c0c9188 failed>5%
//	group=app/web/50dc6c495c0c9188 5xx>1%      one load balancer
//	/checkout source=prod latency=p95<500ms
//
// The parts are the dashboard's own filters, with the values its lists
// show, so that a click on the budget, or an alert's link, filters the
// dashboard to them.

// sloParts are the filters that say which part of the logs an objective or
// a rule is for. The others say how a request went (status, action, error),
// or name someone (client_ip, actor), whom alerts and messages needn't name.
var sloParts = []string{"group", "source", "function", "service", "event", "region", "target_group", "listener", "port", "host", "qtype", "attachment", "vpc", "tag",
	"cluster", "namespace", "pod", "label", "fingerprint", "resource", "kind", "product"}

const maxSLOPart = 512

var sloPartRe = regexp.MustCompile(`^\s*([A-Za-z_]+)=("[^"]*"|[^\s"]+)\s+(\S.*)$`)

// partsFor are the parts an objective or a rule for a kind of log ("" for
// HTTP logs) can be for.
func partsFor(kind string) []string {
	var out []string
	for _, k := range sloParts {
		if k == "group" || k == "source" || kind != "" && boards[kind].filters[k] != "" {
			out = append(out, k)
		}
	}
	return out
}

// partName is what a part is, for people: load balancer, function.
func partName(kind, key string) string {
	if key == "group" && kind != "" {
		l := []rune(boards[kind].labels.Group)
		if len(l) > 1 && !unicode.IsUpper(l[1]) { // not "VPC"
			l[0] = unicode.ToLower(l[0])
		}
		return string(l)
	}
	if b := boards[kind]; b != nil && b.names[key] != "" {
		return b.names[key]
	}
	for _, f := range boardFilters {
		if f.key == key {
			return f.what
		}
	}
	return key
}

// cutParts takes the parts off the front of s, what comes after the kind
// of log or the route in an objective or a rule (what: "slo" or "alert"):
// the filter they make, how they are written (text) and said (name), and
// the objective or rule itself.
func cutParts(what, kind, s string) (f DashboardFilter, text, name, rest string, err error) {
	thing := map[string]string{"slo": "an objective", "alert": "a rule"}[what]
	var texts, names []string
	for rest = s; ; {
		m := sloPartRe.FindStringSubmatch(rest)
		if m == nil {
			break
		}
		key, v := strings.ToLower(m[1]), strings.Trim(m[2], `"`)
		if key == "availability" || key == "latency" {
			break
		}
		bad := func(why string) (DashboardFilter, string, string, string, error) {
			return f, "", "", "", fmt.Errorf("%s %q: %s", what, short(strings.TrimSpace(s)), why)
		}
		known := partsFor(kind)
		switch {
		case !slices.Contains(known, key):
			of := "HTTP logs"
			if kind != "" {
				of = kind + " logs"
			}
			return bad(fmt.Sprintf("%s can't be for one %s: for %s it can be for one %s", thing, key, of, strings.Join(known, ", ")))
		case strings.TrimSpace(v) == "":
			return bad("say which " + partName(kind, key) + " after " + key + "=")
		case len(v) > maxSLOPart:
			return bad(fmt.Sprintf("a %s is at most %d bytes", partName(kind, key), maxSLOPart))
		case strings.ContainsFunc(v, unicode.IsControl):
			return bad("a " + partName(kind, key) + " can't hold control characters")
		case f.partValue(key) != "":
			return bad(key + " is given twice")
		}
		if key == "port" {
			if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 65535 {
				return bad("give a port number, 0 to 65535")
			}
		}
		f.setPart(key, v)
		shown := v
		if strings.ContainsFunc(v, unicode.IsSpace) || strings.Contains(v, ",") { // as --alert and --slo need it
			shown = `"` + v + `"`
		}
		texts = append(texts, key+"="+shown)
		if key == "group" && kind == "" {
			names = append(names, shown) // app/web/50dc… says what it is
		} else {
			names = append(names, partName(kind, key)+" "+shown)
		}
		rest = m[3]
	}
	return f, strings.Join(texts, " "), strings.Join(names, ", "), rest, nil
}

func (f DashboardFilter) partValue(key string) string {
	switch key {
	case "group":
		return f.Group
	case "source":
		return f.Source
	}
	return f.boardValue(key)
}

func (f *DashboardFilter) setPart(key, v string) {
	switch key {
	case "group":
		f.Group = v
	case "source":
		f.Source = v
	case "function":
		f.Function = v
	case "service":
		f.Service = v
	case "event":
		f.Event = v
	case "region":
		f.Region = v
	case "target_group":
		f.TargetGroup = v
	case "listener":
		f.Listener = v
	case "port":
		f.Port = v
	case "host":
		f.Host = v
	case "qtype":
		f.QType = v
	case "attachment":
		f.Attachment = v
	case "vpc":
		f.VPC = v
	case "tag":
		f.Tag = v
	case "cluster":
		f.Cluster = v
	case "namespace":
		f.Namespace = v
	case "pod":
		f.Pod = v
	case "label":
		f.Label = v
	case "fingerprint":
		f.Fingerprint = v
	case "kind":
		f.Kind = v
	case "product":
		f.Product = v
	case "resource":
		f.Resource = v
	}
}

// Set is the filters that are set, by key.
func (f DashboardFilter) Set() map[string]string {
	out := map[string]string{}
	for k, v := range map[string]string{
		"group": f.Group, "path": f.Path, "target": f.Target, "client_ip": f.ClientIP, "user_agent": f.UserAgent, "ua_kind": f.UAKind,
		"status": f.Status, "country": f.Country, "asn": f.ASN, "tls": f.TLS, "source": f.Source, "latency": f.Latency, "listed": f.Listed,
	} {
		if v != "" {
			out[k] = v
		}
	}
	for _, bf := range boardFilters {
		if v := f.boardValue(bf.key); v != "" {
			out[bf.key] = v
		}
	}
	return out
}

// about is what a rule (or its objective) is for, as the dashboard's
// filters: its route, and the part of the logs.
func (r AlertRule) about() DashboardFilter {
	if r.slo != nil {
		return r.slo.about()
	}
	f := r.Filter
	f.Path = r.Route
	return f
}

// part is the part of the logs a rule (or its objective) is for.
func (r AlertRule) part() DashboardFilter {
	if r.slo != nil {
		return r.slo.Filter
	}
	return r.Filter
}

// of says what a rule is for, after what it counts: " to /checkout of
// source prod", " of function checkout", or "" for everything.
func (r AlertRule) of() string {
	s := ""
	if r.Route != "" {
		s = " to " + r.Route
	}
	if r.For != "" {
		s += " of " + r.For
	}
	return s
}

// names says whether v is what the rule is for: no news in its alert.
func (r AlertRule) names(v string) bool {
	for _, p := range r.part().Set() {
		if p == v {
			return true
		}
	}
	fn := r.part().Function
	return fn != "" && v == "/aws/lambda/"+fn
}

// aboutConds is about as conditions on t's rows, each value written by lit:
// none when it is empty.
func (e *Engine) aboutConds(t *tableSet, about DashboardFilter, lit func(string) string) ([]string, error) {
	if about == (DashboardFilter{}) {
		return nil, nil
	}
	return e.filterConds(t.format.Dash, boards[strings.ToLower(t.format.Name)], t.name, about, lit)
}

// andAbout is aboutConds as what follows another condition: " AND …", or "".
func (e *Engine) andAbout(t *tableSet, about DashboardFilter, lit func(string) string) (string, error) {
	conds, err := e.aboutConds(t, about, lit)
	if err != nil || len(conds) == 0 {
		return "", err
	}
	return " AND " + strings.Join(conds, " AND "), nil
}

// spanOf is the first and last log entry of the part of t that about picks:
// nil when it has none.
func (e *Engine) spanOf(ctx context.Context, t *tableSet, about DashboardFilter) (lo, hi *time.Time, err error) {
	var args sqlArgs
	and, err := e.andAbout(t, about, args.bind)
	if err != nil {
		return nil, nil, err
	}
	err = e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name+" WHERE true"+and, args...).Scan(&lo, &hi)
	return lo, hi, err
}

func (s SLO) about() DashboardFilter {
	f := s.Filter
	f.Path = s.Route
	return f
}

// checkParts checks the parts that can't be told without the engine: a
// source it doesn't have.
func (e *Engine) checkParts() error {
	if err := e.checkRuleParts(e.opts.Alerts); err != nil {
		return fmt.Errorf("--alert %w", err)
	}
	for _, s := range e.opts.SLOs {
		if s.Filter.Source != "" {
			if _, err := e.sourceWhere(s.Filter.Source, quote); err != nil {
				return fmt.Errorf("--slo %q: %w", s.Text, err)
			}
		}
	}
	return nil
}

func (e *Engine) checkRuleParts(rules []AlertRule) error {
	for _, r := range rules {
		if r.slo == nil && r.Filter.Source != "" {
			if _, err := e.sourceWhere(r.Filter.Source, quote); err != nil {
				return fmt.Errorf("%q: %w", r.Text, err)
			}
		}
	}
	return nil
}

// sloIn says whether an objective is for t's logs, of those it watches, and
// ruleIn whether a rule is: see partIn.
func (e *Engine) sloIn(ctx context.Context, s SLO, t *tableSet) bool {
	return s.Logs != "" || e.partIn(ctx, partKey{part: s.Filter}, s.watches, t)
}

func (e *Engine) ruleIn(ctx context.Context, r AlertRule, t *tableSet) bool {
	return r.Kind != "" || e.partIn(ctx, partKey{part: r.part(), cost: r.Metric == "cost"}, r.watches, t)
}

// partKey is a part of the logs, among the HTTP logs, or with cost among
// those with a cost estimate.
type partKey struct {
	part DashboardFilter
	cost bool
}

// partIn says whether what is for a part of the logs is for t's, of the
// tables it watches. One load balancer is in one table: with several tables
// of HTTP logs, an objective or a rule for it is for those it is in, and
// not for the others, which would each say that there is nothing to judge.
// When it is in none, the first says so. (A kind of log has one table.)
func (e *Engine) partIn(ctx context.Context, k partKey, watches func(*tableSet) bool, t *tableSet) bool {
	if k.part == (DashboardFilter{}) {
		return true
	}
	e.statsMu.RLock()
	tables, gen := e.tables, e.generation
	e.statsMu.RUnlock()
	var of []*tableSet
	for _, t := range tables {
		if watches(t) {
			of = append(of, t)
		}
	}
	if len(of) < 2 {
		return true
	}
	e.partMu.Lock()
	defer e.partMu.Unlock()
	if e.partsIn == nil || e.partsInAt != gen {
		e.partsIn, e.partsInAt = map[partKey]map[string]bool{}, gen
	}
	in := e.partsIn[k]
	if in == nil {
		in = map[string]bool{}
		for _, t := range of {
			has, err := e.hasPart(ctx, t, k.part)
			if err != nil {
				return true // what reads its rows says why
			}
			if has {
				in[t.name] = true
			}
		}
		if len(in) == 0 {
			in[of[0].name] = true
		}
		e.partsIn[k] = in
	}
	return in[t.name]
}

// hasPart says whether a table has any row of a part of the logs.
func (e *Engine) hasPart(ctx context.Context, t *tableSet, part DashboardFilter) (has bool, err error) {
	conds, err := e.aboutConds(t, part, quote)
	if err != nil {
		return false, err
	}
	err = e.db.QueryRowContext(ctx, "SELECT count(*) > 0 FROM (SELECT 1 FROM "+t.name+" WHERE "+strings.Join(conds, " AND ")+" LIMIT 1)").Scan(&has)
	return has, err
}

// Unmatched are the alert rules for a part of the logs that the logs loaded
// don't have: a function that hasn't run yet, or a name mistyped.
func (e *Engine) Unmatched(ctx context.Context) []string {
	var out []string
	tables := e.tablesNow()
rules:
	for _, r := range e.opts.Alerts {
		if r.Filter == (DashboardFilter{}) {
			continue
		}
		watched := false
		for _, t := range tables {
			if !r.watches(t) {
				continue
			}
			watched = true
			if has, err := e.hasPart(ctx, t, r.Filter); has || err != nil {
				continue rules
			}
		}
		if watched { // else it is one of Unwatched
			out = append(out, r.Text)
		}
	}
	return out
}
