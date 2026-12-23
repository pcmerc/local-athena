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

// A cost rule, cost>2/h, fires when one load balancer, distribution, API,
// web ACL, log group (with its Lambda function), transit gateway or other
// line of the cost estimate costs more than $2 an hour: its estimate (as the
// cost panel and the cost command work it out) over the rule's window, the
// newest hour of logs unless it says otherwise (cost>2/h/30m), as an hourly
// rate. It watches the logs of CostLogs; the alert names the costliest one,
// and how many more are over.

var (
	costRulePrefix = regexp.MustCompile(`(?i)^\s*cost\s*[<>]`)
	costRuleRe     = regexp.MustCompile(`(?i)^\s*cost\s*>\s*\$?\s*([0-9]{1,9}(?:\.[0-9]{1,6})?|\.[0-9]{1,6})\s*/\s*h\s*(?:/\s*([0-9]+)\s*(m|h))?\s*$`)
)

const (
	defaultCostWindow = time.Hour
	// costListed: the load balancers an alert names past the costliest.
	costListed = 3
)

// parseCostRule reads cost>2/h, cost>$0.50/h, cost>2/h/30m; ok says
// whether s is a cost rule at all.
func parseCostRule(s string) (r AlertRule, ok bool, err error) {
	if !costRulePrefix.MatchString(s) {
		return AlertRule{}, false, nil
	}
	m := costRuleRe.FindStringSubmatch(s)
	if m == nil {
		return AlertRule{}, true, fmt.Errorf("alert %q: write it as cost>2/h: a load balancer, distribution, API, transit gateway or other line of the cost estimate over $2 an hour, over the newest hour of logs (cost>2/h/30m, over the newest 30 minutes)", strings.TrimSpace(s))
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || v <= 0 || math.IsInf(v, 0) {
		return AlertRule{}, true, fmt.Errorf("alert %q: give a cost over $0 an hour", strings.TrimSpace(s))
	}
	r = AlertRule{Metric: "cost", Above: true, Threshold: v, Window: defaultCostWindow}
	r.Text = "cost>" + strconv.FormatFloat(v, 'f', -1, 64) + "/h"
	if m[2] != "" {
		if r.Window, ok = ruleWindow(m[2], m[3]); !ok {
			return AlertRule{}, true, fmt.Errorf("alert %q: the window is from 1m to 24h", strings.TrimSpace(s))
		}
		if r.Window != defaultCostWindow {
			r.Text += "/" + m[2] + strings.ToLower(m[3])
		}
	}
	return r, true, nil
}

// costWindow is the estimate for what about picks of t's logs in [to-w, to).
func (e *Engine) costWindow(ctx context.Context, t *tableSet, to time.Time, w time.Duration, about DashboardFilter) (*Cost, error) {
	var args sqlArgs
	conds, err := e.costConds(t, about, args.bind)
	if err != nil {
		return nil, err
	}
	return e.costOf(ctx, &costTarget{tbl: t, spec: t.format.Dash, from: to.Add(-w), to: to, filter: about}, conds, args)
}

// costNow is the estimate for the newest window of t's logs, with when
// that window ends (the newest log line), or a reason it can't be had:
// no logs, or less of them than the window.
func (e *Engine) costNow(ctx context.Context, t *tableSet, w time.Duration, about DashboardFilter) (c *Cost, newest time.Time, unknown string, err error) {
	var lo, hi *time.Time
	if err := e.db.QueryRowContext(ctx, "SELECT min(time), max(time) FROM "+t.name).Scan(&lo, &hi); err != nil {
		return nil, time.Time{}, "", err
	}
	if lo == nil || hi == nil {
		return nil, time.Time{}, "no logs yet", nil
	}
	newest = hi.UTC()
	if span := newest.Sub(lo.UTC()); span < w {
		return nil, newest, fmt.Sprintf("the logs cover %s, less than the %s the rule's rate is taken over", fmtLasted(span), fmtWindow(w)), nil
	}
	c, err = e.costWindow(ctx, t, newest.Add(time.Microsecond), w, about)
	return c, newest, "", err
}

// measureCost is a cost rule's measurement of an estimate: the hourly rate
// of the costliest of its items, and what it says.
func (r AlertRule) measureCost(c *Cost) (v float64, text, detail string) {
	what := c.What()
	whats := what + "s"
	if c.Kind == "resolver" {
		whats = "VPCs and resolver endpoints"
	}
	if c.Kind == "nat" && len(c.Items) == 0 {
		return 0, "$0 an hour", fmt.Sprintf("no NAT gateway shows%s in the newest %s of logs", r.of(), fmtWindow(r.Window))
	}
	if len(c.Items) == 0 || c.Hours <= 0 {
		return 0, "$0 an hour", fmt.Sprintf("no traffic%s in the newest %s of logs", r.of(), fmtWindow(r.Window))
	}
	// c.Items is costliest first.
	top := c.Items[0]
	v = top.Total / c.Hours
	text = costName(top.Name) + " at " + Dollars(v) + " an hour"
	var over []string
	for _, it := range c.Items {
		if it.Total/c.Hours > r.Threshold {
			over = append(over, costName(it.Name))
		}
	}
	of := fmt.Sprintf("the costliest %s", what)
	switch {
	case len(c.Items) > 1:
		of = fmt.Sprintf("the costliest of %d %s", len(c.Items), whats)
	case r.Filter.Group != "" && c.Kind == "nat":
		of = "the only " + what + " of flow log " + costName(r.Filter.Group)
	case r.Filter.Group != "":
		of = "the " + what + " the rule is for"
	}
	if r.Filter.Source != "" {
		of += " of source " + r.Filter.Source
	}
	detail = fmt.Sprintf("%s in the newest %s of logs", of, fmtWindow(r.Window))
	if top.Driver != "" && top.LCUHours > 0 {
		detail += "; its " + map[bool]string{true: "NLCUs", false: "LCUs"}[c.Kind == "nlb"] + " set by " + top.Driver
	}
	if len(over) > 1 {
		listed := over
		more := ""
		if len(listed) > costListed {
			listed, more = listed[:costListed], fmt.Sprintf(" and %d more", len(over)-costListed)
		}
		detail += fmt.Sprintf("; %d are over %s an hour: %s%s", len(over), Dollars(r.Threshold), strings.Join(listed, ", "), more)
	}
	return v, text, detail
}

// What is what one of c's items is: a load balancer, a distribution, an
// API and so on.
func (c *Cost) What() string {
	switch c.Kind {
	case "cloudfront":
		return "distribution"
	case "apigw":
		return "API"
	case "waf":
		return "web ACL"
	case "cloudwatch":
		return "log group"
	case "tgw":
		return "transit gateway"
	case "lattice":
		return "service"
	case "netfw":
		return "firewall"
	case "resolver":
		return "VPC or resolver endpoint"
	case "nat":
		return "NAT gateway"
	}
	return "load balancer"
}

// costName is a load balancer's or distribution's name, from the logs, fit
// to put in an alert: no control characters or backticks, and not too long.
func costName(s string) string {
	if s == "" {
		return "(no name)"
	}
	return plainPath(s)
}
