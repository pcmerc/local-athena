package engine

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// An objective can be for a part of its logs, so that one bad Lambda
// function doesn't spend the budget of them all:
//
//	cloudwatch function=checkout availability=99%
//	nlb group=net/api/50dc6c495c0c9188 availability=99.9%
//	group=app/web/50dc6c495c0c9188 availability=99.9%      one load balancer
//	/checkout source=prod latency=p95<500ms
//
// The parts are the dashboard's own filters, with the values its lists
// show, so that a click on the budget filters the dashboard to them.

// sloParts are the filters that say which part of the logs an objective is
// for. The others say how a request went (status, action, error), or name
// someone (client_ip, actor), whom alerts and messages needn't name.
var sloParts = []string{"group", "source", "function", "service", "event", "region", "target_group", "listener", "port", "host", "qtype", "attachment", "vpc"}

const maxSLOPart = 512

var sloPartRe = regexp.MustCompile(`^\s*([A-Za-z_]+)=("[^"]*"|[^\s"]+)\s+(\S.*)$`)

// partsFor are the parts an objective for a kind of log ("" for HTTP logs)
// can be for.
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
	for _, f := range boardFilters {
		if f.key == key {
			return f.what
		}
	}
	return key
}

// cutParts takes the parts off the front of s, what comes after the kind
// of log or the route in an objective: the filter they make, how they are
// written (text) and said (name), and the objective itself.
func cutParts(kind, s string) (f DashboardFilter, text, name, rest string, err error) {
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
			return f, "", "", "", fmt.Errorf("slo %q: %s", short(strings.TrimSpace(s)), why)
		}
		known := partsFor(kind)
		switch {
		case !slices.Contains(known, key):
			of := "HTTP logs"
			if kind != "" {
				of = kind + " logs"
			}
			return bad(fmt.Sprintf("an objective can't be for one %s: for %s it can be for one %s", key, of, strings.Join(known, ", ")))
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
		if strings.ContainsFunc(v, unicode.IsSpace) {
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
	return DashboardFilter{Path: r.Route}
}

func (s SLO) about() DashboardFilter {
	f := s.Filter
	f.Path = s.Route
	return f
}

// checkSLOParts checks the parts that can't be told without the engine:
// a source it doesn't have.
func (e *Engine) checkSLOParts() error {
	for _, s := range e.opts.SLOs {
		if s.Filter.Source != "" {
			if _, err := e.sourceWhere(s.Filter.Source, quote); err != nil {
				return fmt.Errorf("--slo %q: %w", s.Text, err)
			}
		}
	}
	return nil
}

// partIn says whether an objective is for t's logs, of those it watches.
// One load balancer is in one table: with several tables of HTTP logs, an
// objective for it is for those it is in, and not for the others, which
// would each say that there is nothing to judge. When it is in none, the
// first says so.
func (e *Engine) partIn(ctx context.Context, s SLO, t *tableSet) bool {
	if s.Logs != "" || s.Filter == (DashboardFilter{}) {
		return true // a kind of log has one table
	}
	e.statsMu.RLock()
	tables, gen := e.tables, e.generation
	e.statsMu.RUnlock()
	var of []*tableSet
	for _, t := range tables {
		if s.watches(t) {
			of = append(of, t)
		}
	}
	if len(of) < 2 {
		return true
	}
	e.partMu.Lock()
	defer e.partMu.Unlock()
	if e.partsIn == nil || e.partsInAt != gen {
		e.partsIn, e.partsInAt = map[DashboardFilter]map[string]bool{}, gen
	}
	in := e.partsIn[s.Filter]
	if in == nil {
		in = map[string]bool{}
		for _, t := range of {
			conds, err := e.filterConds(t.format.Dash, nil, t.name, s.Filter, quote)
			if err != nil {
				return true // what reads the objective's rows says why
			}
			var has bool
			q := "SELECT count(*) > 0 FROM (SELECT 1 FROM " + t.name + " WHERE " + strings.Join(conds, " AND ") + " LIMIT 1)"
			if err := e.db.QueryRowContext(ctx, q).Scan(&has); err != nil {
				return true
			}
			if has {
				in[t.name] = true
			}
		}
		if len(in) == 0 {
			in[of[0].name] = true
		}
		e.partsIn[s.Filter] = in
	}
	return in[t.name]
}
