package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// AWS WAF bills each request a web ACL inspects, by the million, those it
// blocks too, and, until 31 January 2027, each web ACL and each of its
// rules by the month. From 1 February 2027 web ACLs and rules cost
// nothing, and each resource a web ACL protects is billed by the hour
// instead (wafNewPricing). Each hour of a range is priced by the model of
// its day. The logs hold every request inspected, the web ACL and the
// resource; they don't say how many rules a web ACL has, its capacity
// units, or how many of the CAPTCHAs it gave were tried, so those charges
// are named and not counted.

// wafNewPricing is when AWS WAF's prices change.
var wafNewPricing = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)

// WAFPrice is what AWS WAF costs in a region: a million requests; each web
// ACL a month, until wafNewPricing; and each protected resource an hour,
// from then on.
type WAFPrice struct {
	Requests float64 `json:"requests"`
	WebACL   float64 `json:"web_acl"`
	Resource float64 `json:"resource"`
}

// The list prices of WAF: a million requests, but for the regions in
// wafRequestPrices, and of what costs the same everywhere.
const (
	wafRequests  = 0.60
	wafWebACL    = 5.00 // a month, until wafNewPricing
	wafRule      = 1.00 // a month, until wafNewPricing
	wafCaptcha   = 0.40 // a thousand attempts, until wafNewPricing
	wafChallenge = 0.40 // a million served, until wafNewPricing
	wafResource  = 0.01 // an hour, from wafNewPricing
	wafPremium   = 5.00 // a million requests, from wafNewPricing
	// wafGlobal is the region of a web ACL for CloudFront.
	wafGlobal = "global"
)

// wafRequestPrices are the regions whose requests cost otherwise until
// wafNewPricing; from then on, wafRequests is every region's.
var wafRequestPrices = map[string]float64{"eu-central-2": 0.65, "eu-south-2": 0.70, "il-central-1": 0.70}

const (
	// wafRegion is where a web ACL is, from its ARN: a region, or
	// wafGlobal for one of CloudFront's.
	wafRegion = `CASE WHEN regexp_matches(webaclid, '^arn:[a-z-]+:wafv2:[a-z0-9-]+:[0-9]*:global/') THEN '` + wafGlobal + `'
            ELSE NULLIF(regexp_extract(webaclid, '^arn:[a-z-]+:waf[a-z0-9-]*:([a-z]{2}(-[a-z]+)+-[0-9]+):', 1), '') END`
	// wafResourceID is the resource a request came to, NULL when the log
	// doesn't say.
	wafResourceID = `CASE WHEN httpsourceid NOT IN ('', '-') THEN concat_ws(' ', httpsourcename, httpsourceid) END`
	// wafFreeBlock: blocked by the DDoS protection rule group, which isn't
	// billed.
	wafFreeBlock = `CASE WHEN action = 'BLOCK' AND contains(CAST(rulegrouplist AS VARCHAR), 'AWSManagedRulesAntiDDoSRuleSet')
            THEN len(list_filter(CAST(rulegrouplist AS JSON[]), lambda g: contains(g->>'ruleGroupId', 'AWSManagedRulesAntiDDoSRuleSet') AND g->>'$.terminatingRule.ruleId' IS NOT NULL)) > 0
            ELSE false END`
	// wafPaidGroups: went through a managed rule group with a fee of its
	// own: Bot Control, or fraud control's account takeover and account
	// creation ones.
	wafPaidGroups = `coalesce(regexp_matches(CAST(rulegrouplist AS VARCHAR), 'AWSManagedRules(BotControl|ATP|ACFP)RuleSet'), false)`
)

// wafCost fills c in for a WAF table.
func (e *Engine) wafCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	group := "coalesce(" + boards["waf"].group + ", '')"
	q := fmt.Sprintf(`WITH w AS (
  SELECT %[3]s AS acl, coalesce(webaclid, '') AS arn, %[4]s AS region, time_bucket(INTERVAL 1 HOUR, time) AS hour,
         action, %[5]s AS resource, %[6]s AS free, %[7]s AS paid
  FROM %[1]s
  WHERE %[2]s
), r AS (
  SELECT acl, arn, count(DISTINCT resource) AS resources FROM w GROUP BY ALL
)
SELECT w.acl, w.arn, any_value(w.region), w.hour, count(*),
       count(*) FILTER (WHERE free), count(*) FILTER (WHERE paid),
       count(*) FILTER (WHERE action = 'CHALLENGE'), count(*) FILTER (WHERE action = 'CAPTCHA'),
       any_value(r.resources)
FROM w JOIN r USING (acl, arn)
GROUP BY w.acl, w.arn, w.hour
ORDER BY 1, 2, 4`, sc.tbl.name, where, group, wafRegion, wafResourceID, wafFreeBlock, wafPaidGroups)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct{ requests, free, paid, challenges, captchas int64 }
	// webACL is one web ACL; two of a name, in two regions or accounts, are
	// one item.
	type webACL struct {
		region    string
		resources int64
		hours     map[int64]hourly
	}
	acls := map[string]map[string]*webACL{}
	for rows.Next() {
		var name, arn string
		var region *string
		var hour time.Time
		var h hourly
		var resources int64
		if err := rows.Scan(&name, &arn, &region, &hour, &h.requests, &h.free, &h.paid, &h.challenges, &h.captchas, &resources); err != nil {
			return err
		}
		if acls[name] == nil {
			acls[name] = map[string]*webACL{}
		}
		a := acls[name][arn]
		if a == nil {
			a = &webACL{resources: resources, hours: map[int64]hourly{}}
			acls[name][arn] = a
		}
		if region != nil {
			a.region = *region
		}
		a.hours[hour.Unix()] = h
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var override *WAFPrice
	if e.opts.CostPrices != nil {
		override = e.opts.CostPrices.WAF
	}
	// price is the price of a region for an hour of the old model or the new.
	price := func(region string, after bool) WAFPrice {
		if override != nil {
			return *override
		}
		p := WAFPrice{Requests: wafRequests, WebACL: wafWebACL, Resource: wafResource}
		if v, ok := wafRequestPrices[region]; ok && !after {
			p.Requests = v
		}
		return p
	}
	span := rangeHours(sc.from, sc.to)
	series := make([]float64, len(span))
	before, after := sc.from.Before(wafNewPricing), sc.to.After(wafNewPricing)
	guessed := false
	unknown := 0 // web ACLs whose logs don't name what they protect
	var total hourly
	for _, name := range sortedKeys(acls) {
		it := CostItem{Name: name}
		regions := map[string]bool{}
		for _, arn := range sortedKeys(acls[name]) {
			a := acls[name][arn]
			region := a.region
			if region == "" {
				region, guessed = albDefaultRegion, true
			}
			regions[region] = true
			if a.resources == 0 {
				// What it protects isn't named, but there is one at least.
				a.resources = 1
				unknown++
			}
			it.WebACLs++
			it.Resources += a.resources
			for i, hr := range span {
				isNew := !hr.Before(wafNewPricing)
				p := price(region, isNew)
				f := hourSpan(hr, sc.from, sc.to)
				fee := f * p.WebACL / monthHrs
				if isNew {
					fee = f * p.Resource * float64(a.resources)
				}
				h := a.hours[hr.Unix()]
				req := float64(h.requests-h.free) / 1e6 * p.Requests
				challenge := 0.0
				if !isNew {
					challenge = float64(h.challenges) / 1e6 * wafChallenge
					total.captchas += h.captchas
				}
				it.Requests += h.requests
				it.Billed += h.requests - h.free
				it.FeeCost += fee
				it.RequestCost += req
				it.ChallengeCost += challenge
				series[i] += fee + req + challenge
				total.free += h.free
				total.paid += h.paid
			}
		}
		it.Region = strings.Join(sortedKeys(regions), ", ")
		it.Total = it.FeeCost + it.RequestCost + it.ChallengeCost
		c.Items = append(c.Items, it)
	}
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	if override != nil {
		c.Prices = fmt.Sprintf("--waf-price: $%s a million requests", priceText(override.Requests))
		if before {
			c.Prices += fmt.Sprintf(", $%s a web ACL a month", priceText(override.WebACL))
		}
		if after {
			c.Prices += fmt.Sprintf(", $%s a protected resource an hour from 1 February 2027", priceText(override.Resource))
		}
	} else {
		c.Prices = "AWS list prices of " + CostPricesAsOf + ", by each web ACL's region (--waf-price for your own)"
	}
	c.Assumptions = wafNotes(before, after)
	if total.free > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s blocked by the DDoS protection rule group (AWSManagedRulesAntiDDoSRuleSet) %s billed, so %s left out.",
			plural(total.free, "request"), isAre(total.free, "isn't", "aren't"), isAre(total.free, "it is", "they are")))
	}
	if total.captchas > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("Each CAPTCHA someone tries costs $%.2f a thousand until 31 January 2027. The logs show %s given, not how many were tried: up to %s if each was tried once, not counted.",
			wafCaptcha, plural(total.captchas, "CAPTCHA"), Dollars(float64(total.captchas)/1000*wafCaptcha)))
	}
	if total.paid > 0 {
		n := fmt.Sprintf("%s went through Bot Control or a fraud control rule group, which have fees of their own, not counted", plural(total.paid, "request"))
		if after {
			n += fmt.Sprintf(": from 1 February 2027, $%.0f a million for fraud control's and for Bot Control's targeted level, and nothing for its common level", wafPremium)
		}
		c.Assumptions = append(c.Assumptions, n+".")
	}
	if unknown > 0 && after {
		c.Assumptions = append(c.Assumptions, "The logs don't name what every web ACL protects: those count as protecting one resource.")
	}
	if guessed {
		c.Assumptions = append(c.Assumptions, "The logs don't give every web ACL's region: those are priced as "+albDefaultRegion+".")
	}
	return nil
}

// wafNotes are what a WAF estimate takes as given, for a range before the
// prices change, after, or both.
func wafNotes(before, after bool) []string {
	bills := "AWS WAF bills each request a web ACL inspects, by the million, those it blocks too"
	acl := fmt.Sprintf(", and until 31 January 2027 each web ACL, $%.0f a month, here by the hour", wafWebACL)
	res := fmt.Sprintf(" each resource a web ACL protects $%.2f an hour, and web ACLs and rules nothing", wafResource)
	var out []string
	switch {
	case before && after:
		out = append(out, bills+acl+". From 1 February 2027 AWS bills"+res+". Each hour is priced by the model of its day.")
	case before:
		out = append(out, bills+acl+".")
	default:
		out = append(out, bills+", and since 1 February 2027"+res+".")
	}
	if after {
		out = append(out, "The resources a web ACL protects are those the logs show requests to: one with no requests in the range costs the same, but isn't seen.")
	}
	out = append(out, "Requests are the logs' lines: if the web ACL's logging has a filter, those it leaves out are billed but not counted here.")
	var not []string
	if before {
		not = append(not, fmt.Sprintf("the web ACLs' rules and rule groups ($%.0f a month each until 31 January 2027; the logs don't say how many there are)", wafRule),
			"web ACL capacity over 1,500 units", "inspecting larger bodies")
	}
	not = append(not, "rule groups bought on AWS Marketplace", "the logs' own cost")
	return append(out, "Not counted: "+strings.Join(not[:len(not)-1], ", ")+" and "+not[len(not)-1]+
		". A Shield Advanced subscription or a CloudFront flat-rate plan may include all of this.")
}

// isAre is one for a count of 1, else many.
func isAre(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// sortedKeys are m's keys, in order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
