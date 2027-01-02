package engine

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// The security setting, --alert security: every rule that tells of an
// attacker, a bot or stolen data, or of visitors stopped by mistake where
// one should be, on whatever logs there are. A minus leaves one out:
// security,-bulk. A rule given besides takes the place of
// its own: security,walking/6h.

// securityRules are what it turns on. Rules with a number only the user can
// choose (logins>50, waf blocked>10%) aren't among them, nor those about
// changes of one's own (newpaths) or one's own data (unhidden).
var securityRules = []string{
	"suspects", "exposed", "attacks", "guessed", "walking", "bulk", "traps", "steady", "groups", "smuggling", "mistaken", "rotating", "repeat", "cameback", "blocklist", "blockedcountries", "turnedaway", "watched", "countries", "countries:logins", "newcountries",
	"waf rotating", "waf mistaken",
	"cloudtrail findings", "cloudtrail newplaces", "guardduty findings", "securityhub findings",
	"vpc scans", "vpc knownbad>0", "tgw scans", "tgw knownbad>0", "netfw scans", "netfw knownbad>0",
	"resolver tunnels", "resolver knownbad>0",
	"cloudwatch guessing", "cloudwatch guessed", "cloudwatch travel", "cloudwatch newlogins:countries", "cloudwatch manyrecords", "cloudwatch newcountries",
}

var (
	securityRe = regexp.MustCompile(`(?i)^\s*security\b`)
	withoutRe  = regexp.MustCompile(`^\s*-\s*([A-Za-z]\S*(?:\s+\S+)?)\s*$`)
)

// parseSecurity reads the setting, or what is left out of it; ok says
// whether s is one of them.
func parseSecurity(s string) (r AlertRule, ok bool, err error) {
	if securityRe.MatchString(s) {
		s = strings.TrimSpace(s)
		if !strings.EqualFold(s, "security") {
			return AlertRule{}, true, fmt.Errorf("alert %q: write security on its own; each of its rules has its own window, and one given besides is used instead: security,walking/6h", short(s))
		}
		return AlertRule{Text: "security", Metric: "security", Above: true}, true, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(s), "-") {
		return AlertRule{}, false, nil
	}
	name := ""
	if m := withoutRe.FindStringSubmatch(s); m != nil {
		name = strings.TrimSuffix(strings.ToLower(strings.Join(strings.Fields(m[1]), " ")), ">0")
	}
	for _, x := range securityRules {
		if r, err := ParseAlertRule(x); err == nil && name != "" && r.namedBy(name) {
			return AlertRule{Text: "-" + name, Metric: "security", without: name}, true, nil
		}
	}
	return AlertRule{}, true, fmt.Errorf("alert %q: it leaves a rule out of security, so name one of them, or a kind of log: %s", short(strings.TrimSpace(s)), strings.Join(securityRules, ", "))
}

// name is a rule's without its numbers: vpc knownbad.
func (r AlertRule) name() string { return strings.TrimSpace(r.Kind + " " + r.Metric) }

// namedBy says whether name, in lower case, is the rule's, its kind of log,
// or either's with less after it: countries is countries:logins too.
func (r AlertRule) namedBy(name string) bool {
	return name == r.Kind || slices.ContainsFunc([]string{r.name(), r.Metric}, func(s string) bool {
		return s == name || strings.HasPrefix(s, name+":")
	})
}

// A LeftOut is a rule security can't turn on, and what it needs.
type LeftOut struct {
	Rule AlertRule
	Why  error
}

// expandSecurity puts the rules of the security setting in its place, but
// those left out, given besides, or that can't find anything: what a
// setting that isn't there keeps them from is said in left.
func expandSecurity(rules []AlertRule, opts *Options, hide *hidepaths.Rules) (out []AlertRule, left []LeftOut, err error) {
	var set, given []AlertRule
	var without []string
	on := false
	for _, r := range rules {
		switch {
		case r.without != "":
			without = append(without, r.without)
		case r.Metric == "security":
			on = true
		case r.about() == (DashboardFilter{}):
			given = append(given, r)
		}
	}
	if !on {
		if len(without) > 0 {
			return nil, nil, fmt.Errorf("alert -%s leaves a rule out of security: give that too, security,-%s", without[0], without[0])
		}
		return rules, nil, nil
	}
	for _, s := range securityRules {
		r, err := ParseAlertRule(s)
		if err != nil {
			return nil, nil, err // no such rule: a mistake here
		}
		r.set = true
		set = append(set, r)
	}
	// One given takes the place of the same rule, of what it is a kind of,
	// vpc scans:inside that of vpc scans, and of a kind of it: cloudwatch
	// newlogins that of cloudwatch newlogins:countries.
	has := func(kind, metric string) bool {
		return slices.ContainsFunc(set, func(s AlertRule) bool { return s.Kind == kind && s.Metric == metric })
	}
	instead := func(r AlertRule) bool {
		return slices.ContainsFunc(given, func(g AlertRule) bool {
			if g.Kind != r.Kind {
				return false
			}
			more, _, ok := strings.Cut(g.Metric, ":")
			of, _, _ := strings.Cut(r.Metric, ":")
			return g.Metric == r.Metric || (ok && more == r.Metric || g.Metric == of) && !has(g.Kind, g.Metric)
		})
	}
	done := false
	for _, r := range rules {
		if r.Metric != "security" {
			out = append(out, r)
			continue
		}
		if r.without != "" || done {
			continue
		}
		done = true
		for _, r := range set {
			if instead(r) || slices.ContainsFunc(without, r.namedBy) {
				continue
			}
			if err := r.lacks(opts, hide); err != nil {
				left = append(left, LeftOut{r, err})
				continue
			}
			out = append(out, r)
		}
	}
	return out, left, nil
}

// lacks says which setting or list a rule can't do without.
func (r AlertRule) lacks(opts *Options, hide *hidepaths.Rules) error {
	if err := r.setting(opts, hide); err != nil {
		return err
	}
	if b := boardRules[r.Kind]; b != nil {
		if m := b.metric(r.Metric); m != nil && m.lists {
			if hide.Addresses() {
				return errAddressesHidden
			}
			if !opts.IPRanges.HasBad() {
				return ErrNoBadLists
			}
		}
	}
	return nil
}

// Rules are the alert rules as they are checked, security's own in its
// place.
func (e *Engine) Rules() []AlertRule { return slices.Clone(e.opts.Alerts) }

// Security says what the security setting comes to with the logs loaded:
// the rules that watch them, and a line for each thing others would need.
// Both are empty without it.
func (e *Engine) Security() (on, left []string) {
	for _, r := range e.opts.Alerts {
		if r.set && e.watched(r) {
			on = append(on, r.Text)
		}
	}
	var whys []error
	by := map[error][]string{}
	for _, l := range e.securityLeft {
		if !e.watched(l.Rule) {
			continue
		}
		if by[l.Why] == nil {
			whys = append(whys, l.Why)
		}
		by[l.Why] = append(by[l.Why], l.Rule.Text)
	}
	for _, why := range whys {
		left = append(left, listAnd(by[why])+": "+why.Error())
	}
	return on, left
}

// parseSecurityTest reads the setting as a rule to test, with what is left
// out of it. The rules that need something say so when they are tested, as
// they do on their own.
func (e *Engine) parseSecurityTest(s string) ([]AlertRule, error) {
	var rules []AlertRule
	for _, part := range strings.Split(s, ",") {
		r, err := ParseAlertRule(part)
		if err != nil {
			return nil, err
		}
		if r.Metric != "security" {
			return nil, errors.New("test the rule after security on its own; only what is left out goes with it: security,-bulk")
		}
		rules = append(rules, r)
	}
	out, left, err := expandSecurity(rules, &e.opts, e.hide.Load())
	for _, l := range left {
		out = append(out, l.Rule)
	}
	return out, err
}
