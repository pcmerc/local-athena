package engine

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/routes"
)

// Per-route rules: an --alert or --slo with a route before it,
// "/checkout p95>500ms" or "/checkout latency=p95<500ms", is measured on
// the requests to that route alone. The route is a path as the dashboard
// groups it: one of the --routes patterns, or a path with {n} and {uuid}
// in it as the dashboard writes them without routes (/users/{n}).

// maxRuleRoute is the longest route a rule takes, as a routes pattern.
const maxRuleRoute = 1024

// ruleRouteRe is a route and what follows it: a / first, then anything
// but spaces, then the rule.
var ruleRouteRe = regexp.MustCompile(`^\s*(/\S*)\s+(\S.*?)\s*$`)

// cutRoute splits "/checkout p95>500ms" into its route and its rule; ""
// for a rule without one.
func cutRoute(s, what string) (route, rest string, err error) {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "/") {
		return "", s, nil
	}
	m := ruleRouteRe.FindStringSubmatch(t)
	if m == nil {
		return "", "", fmt.Errorf("%s %q: write the route, a space and the rule, e.g. /checkout p95>500ms", what, t)
	}
	route = m[1]
	switch {
	case len(route) > maxRuleRoute:
		return "", "", fmt.Errorf("%s %q: a route is at most %d bytes", what, short(t), maxRuleRoute)
	case strings.ContainsFunc(route, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return "", "", fmt.Errorf("%s: a route can't hold control characters", what)
	case strings.ContainsAny(route, "?#"):
		return "", "", fmt.Errorf("%s %q: a route is a path, without a query string or a #", what, t)
	}
	return route, m[2], nil
}

func short(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:79]) + "…"
	}
	return s
}

var braced = regexp.MustCompile(`\{[^{}/]*\}`)

// checkRuleRoute says whether the dashboard ever groups a path as route:
// it must be one of the routes' patterns, or a path they don't match,
// written as the dashboard writes it.
func checkRuleRoute(route string, set *routes.Set, hide *hidepaths.Rules) error {
	if hide.Label(route) != "" {
		return hiddenRoute(route, set, hide)
	}
	if strings.Contains(route, hidepaths.Hidden) {
		return fmt.Errorf("route %s: nothing is hidden (--hide-paths) that reads so", route)
	}
	if set != nil && slices.Contains(set.Patterns(), route) {
		return nil
	}
	if g := set.Group(route); g != route {
		return fmt.Errorf("route %s: the dashboard shows these requests as %s; write that", route, g)
	}
	for _, p := range braced.FindAllString(route, -1) {
		if p != "{n}" && p != "{uuid}" {
			if set == nil {
				return fmt.Errorf("route %s: %s comes from a routes file: give --routes with it, or write the path as the dashboard shows it, with numbers as {n} and UUIDs as {uuid}", route, p)
			}
			return fmt.Errorf("route %s is not one of the --routes patterns: write it as the file does, or as the dashboard's Paths list shows it", route)
		}
	}
	if strings.Contains(route, "*") && set == nil {
		return fmt.Errorf("route %s: * comes from a routes file: give --routes with it", route)
	}
	return nil
}

// hiddenRoute is why route names no path the dashboard shows, now that the
// path is hidden; nil if it isn't, or route is how it reads.
func hiddenRoute(route string, set *routes.Set, hide *hidepaths.Rules) error {
	l := hide.Label(route)
	if l == "" {
		return nil
	}
	if g := set.Group(l); g != route {
		return fmt.Errorf("route %s is hidden (--hide-paths), and its requests read as %s; write that", route, g)
	}
	return nil
}

// ruleHidden is hiddenRoute for a rule or objective while local-athena
// runs: what is hidden can change.
func (e *Engine) ruleHidden(route string) error {
	if route == "" {
		return nil
	}
	return hiddenRoute(route, e.opts.Routes, e.HidePaths())
}

// hiddenRules says which rules and objectives are for a path that has been
// hidden since they were given, "" for none: nothing matches them any more.
func (e *Engine) hiddenRules() string {
	for _, r := range e.opts.Alerts {
		if r.slo == nil {
			if err := e.ruleHidden(r.Route); err != nil {
				return fmt.Sprintf("--alert %q isn't checked any more: %v", r.Text, err)
			}
		}
	}
	for _, s := range e.opts.SLOs {
		if err := e.ruleHidden(s.Route); err != nil {
			return fmt.Sprintf("--slo %q isn't measured any more: %v", s.Text, err)
		}
	}
	return ""
}

// checkRuleRoutes checks the routes of the rules and objectives against
// how the dashboard groups paths.
func checkRuleRoutes(alerts []AlertRule, slos []SLO, set *routes.Set, hide *hidepaths.Rules) error {
	for _, r := range alerts {
		if r.Route != "" && r.slo == nil {
			if err := checkRuleRoute(r.Route, set, hide); err != nil {
				return fmt.Errorf("--alert %q: %w", r.Text, err)
			}
		}
	}
	for _, s := range slos {
		if s.Route != "" {
			if err := checkRuleRoute(s.Route, set, hide); err != nil {
				return fmt.Errorf("--slo %q: %w", s.Text, err)
			}
		}
	}
	return nil
}
