package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// What the logs' traffic costs on AWS: an Application Load Balancer's hours
// and LCUs, or CloudFront's data out and requests, at list prices (see
// costprices.go), worked out from the access logs alone. It is an estimate:
// the logs don't say everything a bill counts, and what they leave out is
// said with the figures.
//
// An ALB is billed every hour it runs, and for the LCUs (load balancer
// capacity units) it uses each hour: the most of four dimensions, each a
// rate an LCU covers. From the logs:
//
//   - new connections, 25 a second an LCU: the client address and port
//     pairs seen in the hour (the requests a keep-alive connection carries
//     share its pair);
//   - active connections, 3,000 a minute an LCU: each of those connections
//     open from its first request to its last, and the idle timeout's
//     default 60 seconds after;
//   - processed bytes, 1 GB an hour an LCU (0.4 GB for Lambda targets): the
//     bytes received and sent;
//   - rule evaluations, 1,000 a second an LCU after the first 10 of each
//     request free: the listener rules a request went through, in priority
//     order, to the one that matched, of those the logs show matching.
//
// CloudFront bills the bytes it sends to viewers, at the price of the edge
// location's region and in tiers by the month's volume, and every HTTP and
// HTTPS request.

// costKinds are the tables a cost estimate knows, by format.
var costKinds = map[string]string{"alb": "alb", "cloudfront": "cloudfront"}

// CostKind is the estimate a table of this format gets ("alb" or
// "cloudfront"), or "".
func CostKind(format string) string { return costKinds[format] }

// CostTables are the tables a cost estimate is made for: ALB and
// CloudFront logs.
func (e *Engine) CostTables() []string {
	var out []string
	for _, t := range e.tablesNow() {
		if CostKind(t.format.Name) != "" && t.format.Dash != nil {
			out = append(out, t.name)
		}
	}
	return out
}

// albIdle is the idle timeout a connection stays open for after its last
// request, the default; albFree the rule evaluations a request gets free.
const (
	albIdle  = 60 * time.Second
	albFree  = 10
	gib      = 1 << 30
	monthHrs = 730 // AWS prices a month as 730 hours
)

// Cost is an estimate of what the traffic in a range cost.
type Cost struct {
	Kind  string `json:"kind"` // alb or cloudfront
	Table string `json:"table"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Hours is how long the range is; Total what it cost, PerHour that an
	// hour, and PerMonth at this rate for a month.
	Hours    float64 `json:"hours"`
	Total    float64 `json:"total"`
	PerHour  float64 `json:"per_hour"`
	PerMonth float64 `json:"per_month"`
	// Items are the load balancers or distributions, costliest first.
	Items []CostItem `json:"items"`
	// Series is the cost of each hour of the range.
	Series []CostHour `json:"series"`
	// Prices says where the prices came from; Assumptions what the
	// estimate takes as given, and leaves out.
	Prices      string   `json:"prices"`
	Assumptions []string `json:"assumptions"`
	// Ignored are filters the estimate leaves out: a load balancer is
	// billed for all it carries.
	Ignored []string `json:"ignored,omitempty"`
}

// CostItem is one load balancer's or distribution's cost.
type CostItem struct {
	Name     string  `json:"name"`
	Region   string  `json:"region"` // ALB: its region; CloudFront: the pricing regions, most bytes first
	Total    float64 `json:"total"`
	Requests int64   `json:"requests"`
	Bytes    int64   `json:"bytes"`

	// ALB: its hours and their cost, its LCU-hours and theirs, the most
	// LCUs an hour, and the dimension that set the LCUs (Driver, most
	// LCU-hours) with each one's share of them, and the LCUs each
	// dimension came to on average.
	Hours    float64            `json:"hours,omitempty"`
	HourCost float64            `json:"hour_cost,omitempty"`
	LCUHours float64            `json:"lcu_hours,omitempty"`
	LCUCost  float64            `json:"lcu_cost,omitempty"`
	PeakLCU  float64            `json:"peak_lcu,omitempty"`
	Driver   string             `json:"driver,omitempty"`
	Drivers  map[string]float64 `json:"drivers,omitempty"`
	AvgLCU   map[string]float64 `json:"avg_lcu,omitempty"`
	Price    *ALBPrice          `json:"price,omitempty"`

	// CloudFront: data out and its cost, the requests (HTTPS of them) and
	// theirs, by pricing region too.
	HTTPS        int64        `json:"https,omitempty"`
	TransferCost float64      `json:"transfer_cost,omitempty"`
	RequestCost  float64      `json:"request_cost,omitempty"`
	Regions      []CostRegion `json:"regions,omitempty"`
}

// CostRegion is a distribution's traffic from one CloudFront pricing region.
type CostRegion struct {
	Code         string  `json:"code"`
	Name         string  `json:"name"`
	Requests     int64   `json:"requests"`
	HTTPS        int64   `json:"https"`
	Bytes        int64   `json:"bytes"`
	PerGB        float64 `json:"per_gb"`
	TransferCost float64 `json:"transfer_cost"`
	RequestCost  float64 `json:"request_cost"`
}

// CostHour is one hour's cost; the first and last hours may be part of one.
type CostHour struct {
	Hour string  `json:"hour"`
	Cost float64 `json:"cost"`
}

// The LCU dimensions, as the estimate names them.
const (
	dimNewConns = "new connections"
	dimActive   = "active connections"
	dimBytes    = "processed bytes"
	dimRules    = "rule evaluations"
)

var lcuDims = []string{dimNewConns, dimActive, dimBytes, dimRules}

// Cost estimates what the traffic of req's table cost in req's range: of
// the load balancer or distribution its filter picks, or all of them. Only
// that filter (and the source) is applied: the rest are named in Ignored.
// It is nil, with no error, for a table with no estimate.
func (e *Engine) Cost(ctx context.Context, req DashboardRequest) (*Cost, error) {
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, err
	}
	kind := CostKind(sc.tbl.format.Name)
	if kind == "" || sc.spec == nil {
		return nil, nil
	}
	keep := DashboardFilter{Group: sc.filter.Group, Source: sc.filter.Source}
	conds, err := e.filterConds(sc.spec, nil, sc.tbl.name, keep, quote)
	if err != nil {
		return nil, err
	}
	c := &Cost{Kind: kind, Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339),
		Hours: sc.to.Sub(sc.from).Hours(), Ignored: ignoredFilters(sc.filter)}
	where := strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))}, conds...), "\n  AND ")
	switch kind {
	case "alb":
		err = e.albCost(ctx, c, sc, where)
	case "cloudfront":
		err = e.cloudFrontCost(ctx, c, sc, where)
	}
	if err != nil {
		return nil, err
	}
	sort.SliceStable(c.Items, func(i, j int) bool { return c.Items[i].Total > c.Items[j].Total })
	for _, it := range c.Items {
		c.Total += it.Total
	}
	if c.Hours > 0 {
		c.PerHour = c.Total / c.Hours
		c.PerMonth = c.PerHour * monthHrs
	}
	return c, nil
}

// ignoredFilters names the filters set in f other than the group and the
// source, which a cost estimate leaves out.
func ignoredFilters(f DashboardFilter) []string {
	f.Group, f.Source = "", ""
	if f == (DashboardFilter{}) {
		return nil
	}
	b, _ := json.Marshal(f)
	var set map[string]string
	_ = json.Unmarshal(b, &set)
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// hourSpan is the part of [h, h+1h) in [from, to), as a fraction of an hour.
func hourSpan(h, from, to time.Time) float64 {
	start, end := h, h.Add(time.Hour)
	if start.Before(from) {
		start = from
	}
	if end.After(to) {
		end = to
	}
	if !end.After(start) {
		return 0
	}
	return end.Sub(start).Hours()
}

// rangeHours lists the hours [from, to) touches.
func rangeHours(from, to time.Time) []time.Time {
	var out []time.Time
	for h := from.Truncate(time.Hour); h.Before(to); h = h.Add(time.Hour) {
		out = append(out, h)
	}
	return out
}

// albCost fills c in for an ALB table.
func (e *Engine) albCost(ctx context.Context, c *Cost, sc *dashScope, where string) error {
	t := sc.tbl.name
	// Each hour of each load balancer: its requests, bytes (to targets
	// other than Lambda, and to Lambda), the rule evaluations past the free
	// ones, its connections and how long they were open. A listener's
	// rules are taken in priority order, the default rule (0) last.
	q := fmt.Sprintf(`WITH r AS (
  SELECT elb, time_bucket(INTERVAL 1 HOUR, time) AS hour, time, client_ip, client_port,
         coalesce(received_bytes, 0) + coalesce(sent_bytes, 0) AS bytes,
         target_ip IS NULL AND coalesce(target_processing_time, -1) >= 0 AS lambda,
         TRY_CAST(matched_rule_priority AS INTEGER) AS rule,
         coalesce(NULLIF(regexp_extract(target_group_arn, '^arn:[a-z-]+:elasticloadbalancing:([a-z0-9-]+):', 1), ''),
                  NULLIF(regexp_extract(chosen_cert_arn, '^arn:[a-z-]+:acm:([a-z0-9-]+):', 1), ''),
                  NULLIF(regexp_extract(source_file, '/elasticloadbalancing/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), '')) AS region
  FROM %[1]s
  WHERE %[2]s AND elb IS NOT NULL
),
ranks AS (
  SELECT elb, rule, row_number() OVER (PARTITION BY elb ORDER BY CASE WHEN rule = 0 THEN 2147483647 ELSE rule END) AS n
  FROM (SELECT DISTINCT elb, rule FROM r WHERE rule IS NOT NULL)
),
conns AS (
  SELECT elb, hour, count(*) AS conns,
         sum(least(epoch(max_t - min_t) + %[3]d, 3600)) AS open_s
  FROM (SELECT elb, hour, client_ip, client_port, min(time) AS min_t, max(time) AS max_t
        FROM r WHERE client_port IS NOT NULL GROUP BY ALL)
  GROUP BY ALL
)
SELECT r.elb, r.hour, mode(r.region) AS region, count(*) AS requests,
       coalesce(sum(r.bytes) FILTER (WHERE NOT r.lambda), 0)::BIGINT AS bytes,
       coalesce(sum(r.bytes) FILTER (WHERE r.lambda), 0)::BIGINT AS lambda_bytes,
       coalesce(sum(greatest(coalesce(ranks.n, 1) - %[4]d, 0)), 0)::BIGINT AS rule_evals,
       coalesce(any_value(conns.conns), 0)::BIGINT AS conns,
       coalesce(any_value(conns.open_s), 0)::DOUBLE AS open_s
FROM r
LEFT JOIN ranks USING (elb, rule)
LEFT JOIN conns USING (elb, hour)
GROUP BY r.elb, r.hour
ORDER BY r.elb, r.hour`, t, where, int(albIdle.Seconds()), albFree)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour                                  time.Time
		requests, bytes, lambda, evals, conns int64
		openS                                 float64
	}
	by := map[string][]hourly{}
	regions := map[string]string{}
	var order []string
	for rows.Next() {
		var name string
		var region *string
		var h hourly
		if err := rows.Scan(&name, &h.hour, &region, &h.requests, &h.bytes, &h.lambda, &h.evals, &h.conns, &h.openS); err != nil {
			return err
		}
		if _, ok := by[name]; !ok {
			order = append(order, name)
		}
		by[name] = append(by[name], h)
		if region != nil && regions[name] == "" {
			regions[name] = *region
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	override := e.opts.CostPrices != nil && e.opts.CostPrices.ALB != nil
	hours := rangeHours(sc.from, sc.to)
	series := make([]float64, len(hours))
	guessed, unpriced := false, map[string]bool{}
	for _, name := range order {
		region := regions[name]
		if region == "" {
			region, guessed = albDefaultRegion, true
		}
		price, ok := albPrices[region]
		if override {
			price, ok = *e.opts.CostPrices.ALB, true
		}
		if !ok {
			price, unpriced[region] = albPrices[albDefaultRegion], true
		}
		it := CostItem{Name: name, Region: region, Hours: c.Hours, Drivers: map[string]float64{}, AvgLCU: map[string]float64{}, Price: &price}
		it.HourCost = c.Hours * price.Hour
		at := map[int64]hourly{}
		for _, h := range by[name] {
			at[h.hour.Unix()] = h
			it.Requests += h.requests
			it.Bytes += h.bytes + h.lambda
		}
		for i, hr := range hours {
			f := hourSpan(hr, sc.from, sc.to)
			series[i] += f * price.Hour
			h, ok := at[hr.Unix()]
			if !ok || f <= 0 {
				continue
			}
			// The logs cover f of the hour: rates are per hour of that.
			lcu := map[string]float64{
				dimNewConns: float64(h.conns) / f / (25 * 3600),
				dimActive:   h.openS / f / 3600 / 3000,
				dimBytes:    (float64(h.bytes) + float64(h.lambda)/0.4) / f / gib,
				dimRules:    float64(h.evals) / f / 3600 / 1000,
			}
			top, most := dimNewConns, -1.0
			for _, d := range lcuDims {
				it.AvgLCU[d] += lcu[d] * f
				if lcu[d] > most {
					top, most = d, lcu[d]
				}
			}
			it.LCUHours += most * f
			it.Drivers[top] += most * f
			it.PeakLCU = math.Max(it.PeakLCU, most)
			series[i] += most * f * price.LCU
		}
		it.LCUCost = it.LCUHours * price.LCU
		it.Total = it.HourCost + it.LCUCost
		best := -1.0
		for _, d := range lcuDims {
			if c.Hours > 0 {
				it.AvgLCU[d] /= c.Hours
			}
			if it.LCUHours > 0 {
				it.Drivers[d] /= it.LCUHours
			}
			if it.Drivers[d] > best {
				it.Driver, best = d, it.Drivers[d]
			}
		}
		c.Items = append(c.Items, it)
	}
	for i, hr := range hours {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}

	if override {
		c.Prices = fmt.Sprintf("--alb-price: $%s an hour and $%s an LCU-hour", priceText(e.opts.CostPrices.ALB.Hour), priceText(e.opts.CostPrices.ALB.LCU))
	} else {
		c.Prices = "AWS list prices of " + CostPricesAsOf + ", by each load balancer's region (--alb-price for your own)"
	}
	c.Assumptions = []string{
		"New connections are the client address and port pairs of each hour: the requests a keep-alive connection carries share one.",
		fmt.Sprintf("A connection is open from its first request to its last, and %d seconds after (the default idle timeout).", int(albIdle.Seconds())),
		"Processed bytes are those received and sent; requests a target answered with no target address went to Lambda, 0.4 GB an LCU.",
		fmt.Sprintf("Rule evaluations count the rules a request went through to the one that matched, of those the logs show matching, past the first %d free.", albFree),
		"Hours are counted for the range, part hours in part; AWS bills each hour or part of one, those without logs too.",
		"Not counted: the free tier, LCU reservations, data transfer out of the region (billed apart), and AWS WAF.",
	}
	if guessed {
		c.Assumptions = append(c.Assumptions, "The logs don't say every load balancer's region: those are priced as "+albDefaultRegion+".")
	}
	if len(unpriced) > 0 {
		var rs []string
		for r := range unpriced {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		c.Assumptions = append(c.Assumptions, "No list price is built in for "+strings.Join(rs, ", ")+": priced as "+albDefaultRegion+".")
	}
	return nil
}

// cloudFrontCost fills c in for a CloudFront table.
func (e *Engine) cloudFrontCost(ctx context.Context, c *Cost, sc *dashScope, where string) error {
	t := sc.tbl.name
	group := sc.spec.Group
	q := fmt.Sprintf(`SELECT coalesce(CAST(%[3]s AS VARCHAR), '') AS dist, upper(left(location, 3)) AS edge,
       time_bucket(INTERVAL 1 HOUR, time) AS hour,
       count(*) AS requests,
       count(*) FILTER (WHERE lower(request_protocol) IN ('https', 'wss')) AS https,
       coalesce(sum(bytes), 0)::BIGINT AS bytes
FROM %[1]s
WHERE %[2]s
GROUP BY ALL`, t, where, group)
	rows, err := e.db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	type key struct{ dist, region string }
	type hourKey struct {
		key
		hour int64 // Unix seconds
	}
	totals := map[key]*cfAgg{}
	perHour := map[hourKey]*cfAgg{}
	unknown := int64(0)
	var unknownEdges []string
	seenEdge := map[string]bool{}
	for rows.Next() {
		var dist string
		var edge *string
		var hour time.Time
		var a cfAgg
		if err := rows.Scan(&dist, &edge, &hour, &a.requests, &a.https, &a.bytes); err != nil {
			return err
		}
		code := ""
		if edge != nil {
			code = cfEdges[*edge]
		}
		if code == "" {
			code = cfDefaultRegion
			unknown += a.requests
			if edge != nil && *edge != "" && !seenEdge[*edge] && len(unknownEdges) < 10 {
				seenEdge[*edge] = true
				unknownEdges = append(unknownEdges, *edge)
			}
		}
		k := key{dist, code}
		for _, m := range []*cfAgg{get(totals, k), get(perHour, hourKey{k, hour.Unix()})} {
			m.requests += a.requests
			m.https += a.https
			m.bytes += a.bytes
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	override := e.opts.CostPrices != nil && e.opts.CostPrices.CloudFront != nil
	price := func(code string) *CloudFrontPrice {
		if override {
			return e.opts.CostPrices.CloudFront
		}
		return cfPrices[code]
	}
	// The tier each region's data out is priced at: its rate here, kept up
	// for a month.
	monthGB := map[string]float64{}
	for k, a := range totals {
		if c.Hours > 0 {
			monthGB[k.region] += float64(a.bytes) / gib * monthHrs / c.Hours
		}
	}
	perGB := map[string]float64{}
	for code, gb := range monthGB {
		perGB[code] = price(code).perGB(gb)
	}
	cost := func(code string, a *cfAgg) (transfer, requests float64) {
		p := price(code)
		transfer = float64(a.bytes) / gib * perGB[code]
		requests = float64(a.https)/1e4*p.HTTPS + float64(a.requests-a.https)/1e4*p.HTTP
		return
	}
	items := map[string]*CostItem{}
	var order []string
	for k, a := range totals {
		it := items[k.dist]
		if it == nil {
			it = &CostItem{Name: k.dist}
			items[k.dist] = it
			order = append(order, k.dist)
		}
		tr, rq := cost(k.region, a)
		p := price(k.region)
		name := p.Name
		if !override {
			name = cfPrices[k.region].Name
		}
		it.Regions = append(it.Regions, CostRegion{Code: k.region, Name: name, Requests: a.requests, HTTPS: a.https, Bytes: a.bytes,
			PerGB: perGB[k.region], TransferCost: tr, RequestCost: rq})
		it.Requests += a.requests
		it.HTTPS += a.https
		it.Bytes += a.bytes
		it.TransferCost += tr
		it.RequestCost += rq
		it.Total += tr + rq
	}
	sort.Strings(order)
	for _, d := range order {
		it := items[d]
		sort.Slice(it.Regions, func(i, j int) bool { return it.Regions[i].Bytes > it.Regions[j].Bytes })
		var names []string
		for _, r := range it.Regions {
			names = append(names, r.Name)
		}
		it.Region = strings.Join(names, ", ")
		c.Items = append(c.Items, *it)
	}
	hours := rangeHours(sc.from, sc.to)
	idx := map[int64]int{}
	for i, h := range hours {
		idx[h.Unix()] = i
		c.Series = append(c.Series, CostHour{Hour: h.Format(time.RFC3339)})
	}
	for k, a := range perHour {
		if i, ok := idx[k.hour]; ok {
			tr, rq := cost(k.region, a)
			c.Series[i].Cost += tr + rq
		}
	}

	if override {
		p := e.opts.CostPrices.CloudFront
		c.Prices = fmt.Sprintf("--cloudfront-price: $%s a GB, $%s for 10,000 HTTPS requests and $%s for 10,000 HTTP", priceText(p.Tiers[0].PerGB), priceText(p.HTTPS), priceText(p.HTTP))
	} else {
		c.Prices = "AWS pay-as-you-go list prices of " + CostPricesAsOf + ", by each edge location's region (--cloudfront-price for your own)"
	}
	c.Assumptions = []string{
		"Data out is the bytes sent to viewers, priced by the region of the edge location that sent them.",
		"The volume tier is the one this rate would reach in a month (730 hours) of one region's data out; with more traffic in the account, a GB costs less.",
		"WebSocket traffic (ws, wss) is priced as HTTP and HTTPS requests.",
		"Not counted: the free 1 TB and 10,000,000 requests a month, flat-rate plans and savings bundles, data to the origin, invalidations, functions, Lambda@Edge, Origin Shield, field-level encryption and real-time logs.",
	}
	if unknown > 0 {
		s := fmt.Sprintf("%d requests came from edge locations not in the built-in list (%s): priced as %s.", unknown, strings.Join(unknownEdges, ", "), cfPrices[cfDefaultRegion].Name)
		c.Assumptions = append(c.Assumptions, s)
	}
	return nil
}

// cfAgg is CloudFront traffic: requests, the HTTPS of them, bytes out.
type cfAgg struct{ requests, https, bytes int64 }

func get[K comparable](m map[K]*cfAgg, k K) *cfAgg {
	a := m[k]
	if a == nil {
		a = &cfAgg{}
		m[k] = a
	}
	return a
}

// priceText writes a price with the digits it has: 0.0225, 0.008.
func priceText(f float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.6f", f), "0"), ".")
}
