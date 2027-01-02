package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// What the logs' traffic costs on AWS: an Application or Network Load
// Balancer's hours and LCUs, a Classic Load Balancer's hours and bytes, or
// CloudFront's data out and requests, at list prices (see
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
// A Network Load Balancer is billed the same way, in NLCUs, whose rates
// depend on the listener. Its access logs are of TLS listeners alone, a
// line a connection, so only TLS traffic is estimated, by the TLS rates:
// 50 new connections a second, 3,000 active a minute, and 1 GB processed
// an hour. TCP and UDP listeners' traffic isn't logged, so isn't counted.
//
// A Classic Load Balancer is billed every hour it runs and for each GB it
// processes: the bytes received and sent.
//
// CloudFront bills the bytes it sends to viewers, at the price of the edge
// location's region and in tiers by the month's volume, and every HTTP and
// HTTPS request. Its real-time logs are estimated the same way, scaled up
// by --realtime-sampling, with the charge for each log line.
//
// API Gateway bills requests and WebSocket messages: see apigwCost. AWS
// WAF bills requests, web ACLs and what they protect: see wafCost. And
// CloudWatch Logs the events it takes in, with Lambda's invocations: see
// cwCost. Transit gateways, VPC Lattice, Network Firewall and Route 53
// Resolver bill what is there by the hour, and what it carries: see
// costnet.go. So do NAT gateways, which VPC flow logs may show: see
// costnat.go.

// costKinds are the tables a cost estimate knows, by format.
var costKinds = map[string]string{"alb": "alb", "nlb": "nlb", "elb": "elb", "cloudfront": "cloudfront",
	"cloudfront-realtime": "cloudfront", "apigw": "apigw", "waf": "waf", "cloudwatch": "cloudwatch",
	"tgw": "tgw", "lattice": "lattice", "netfw": "netfw", "resolver": "resolver", "vpc": "nat"}

// CostLogs are the logs with a cost estimate, for people.
const CostLogs = "ALB, NLB, Classic ELB, CloudFront, API Gateway, WAF, CloudWatch, Transit Gateway, VPC Lattice, Network Firewall, Route 53 Resolver and VPC flow (for NAT gateways)"

// CostKind is the estimate a table of this format gets, a value of
// costKinds, or "".
func CostKind(format string) string { return costKinds[format] }

// CostTables are the tables a cost estimate is made for: those of CostLogs,
// or of the kinds given alone.
func (e *Engine) CostTables(kinds ...string) []string {
	var out []string
	for _, t := range e.tablesNow() {
		if costable(t) && (len(kinds) == 0 || slices.Contains(kinds, CostKind(t.format.Name))) {
			out = append(out, t.name)
		}
	}
	return out
}

// costable says whether a table gets an estimate: one of a kind that has
// one, with the HTTP dashboard or a board.
func costable(t *tableSet) bool {
	return CostKind(t.format.Name) != "" && (t.format.Dash != nil || boards[t.format.Name] != nil)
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
	Kind  string `json:"kind"` // see costKinds
	Table string `json:"table"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Hours is how long the range is; Total what it cost, PerHour that an
	// hour, and PerMonth at this rate for a month.
	Hours    float64 `json:"hours"`
	Total    float64 `json:"total"`
	PerHour  float64 `json:"per_hour"`
	PerMonth float64 `json:"per_month"`
	// Items are the load balancers, distributions, APIs, web ACLs, log
	// groups and so on (see What), costliest first.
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
	// Realtime: from CloudFront's real-time logs; Sampling is the percent
	// of requests they hold, as --realtime-sampling gives it (0: all).
	Realtime bool `json:"realtime,omitempty"`
	Sampling int  `json:"sampling,omitempty"`
}

// CostItem is one load balancer's or distribution's cost.
type CostItem struct {
	Name     string  `json:"name"`
	Region   string  `json:"region"` // ALB: its region; CloudFront: the pricing regions, most bytes first
	Total    float64 `json:"total"`
	Requests int64   `json:"requests"`
	Bytes    int64   `json:"bytes"`

	// ALB and NLB: its hours and their cost, its LCU-hours (NLCU-hours)
	// and theirs, the most LCUs an hour, and the dimension that set the
	// LCUs (Driver, most LCU-hours) with each one's share of them, and the
	// LCUs each dimension came to on average. Classic: its hours and their
	// cost too.
	Hours    float64            `json:"hours,omitempty"`
	HourCost float64            `json:"hour_cost,omitempty"`
	LCUHours float64            `json:"lcu_hours,omitempty"`
	LCUCost  float64            `json:"lcu_cost,omitempty"`
	PeakLCU  float64            `json:"peak_lcu,omitempty"`
	Driver   string             `json:"driver,omitempty"`
	Drivers  map[string]float64 `json:"drivers,omitempty"`
	AvgLCU   map[string]float64 `json:"avg_lcu,omitempty"`
	Price    *ALBPrice          `json:"price,omitempty"`

	// Classic: the cost of the bytes it processed, and its prices.
	DataCost float64   `json:"data_cost,omitempty"`
	ELBPrice *ELBPrice `json:"elb_price,omitempty"`

	// CloudFront: data out and its cost, the requests (HTTPS of them) and
	// theirs, by pricing region too.
	HTTPS        int64        `json:"https,omitempty"`
	TransferCost float64      `json:"transfer_cost,omitempty"`
	RequestCost  float64      `json:"request_cost,omitempty"`
	Regions      []CostRegion `json:"regions,omitempty"`

	// CloudFront real-time logs: the log lines, and their cost.
	LogLines int64   `json:"log_lines,omitempty"`
	LogCost  float64 `json:"log_cost,omitempty"`

	// API Gateway: the kind of API (REST, HTTP or WebSocket), whether the
	// logs didn't say and it is priced as REST, what is billed (requests,
	// or a WebSocket API's messages) and its price a million, on average,
	// and the cost of that, RequestCost.
	APIType     string  `json:"api_type,omitempty"`
	KindGuessed bool    `json:"kind_guessed,omitempty"`
	Billed      int64   `json:"billed,omitempty"`
	PerMillion  float64 `json:"per_million,omitempty"`
	// API Gateway also: Bytes is the responses' bytes to the internet and
	// TransferCost theirs; a WebSocket API's connections, the minutes
	// they were open, and their cost.
	Connections int64   `json:"connections,omitempty"`
	ConnMinutes float64 `json:"connection_minutes,omitempty"`
	MinuteCost  float64 `json:"minute_cost,omitempty"`

	// WAF: the web ACLs of the name and the resources they protect, and
	// what those cost by the hour (FeeCost); the requests billed (Billed)
	// and their cost (RequestCost), and that of the challenges served.
	WebACLs       int     `json:"web_acls,omitempty"`
	Resources     int64   `json:"resources,omitempty"`
	FeeCost       float64 `json:"fee_cost,omitempty"`
	ChallengeCost float64 `json:"challenge_cost,omitempty"`

	// CloudWatch: a log group's events, their Bytes and LogCost; and when
	// it is a Lambda function's, its invocations, their GB-seconds, and
	// what the two cost, RequestCost and ComputeCost.
	Events      int64   `json:"events,omitempty"`
	Invocations int64   `json:"invocations,omitempty"`
	GBSeconds   float64 `json:"gb_seconds,omitempty"`
	ComputeCost float64 `json:"compute_cost,omitempty"`

	// Transit Gateway, Network Firewall and Resolver's endpoints: the
	// attachments, endpoints or network interfaces, billed by the hour
	// (HourCost); InspectCost is what those of a firewall that inspects
	// TLS cost on top. Endpoint: this line is a Resolver endpoint, not a
	// VPC, so no filter picks it.
	Units       int64   `json:"units,omitempty"`
	InspectCost float64 `json:"inspect_cost,omitempty"`
	Endpoint    bool    `json:"endpoint,omitempty"`

	// NAT gateways: Units is 1, or the Availability Zones a regional one is
	// in; CrossBytes went to it or from it in another Availability Zone, at
	// CrossCost. NextHop: other interfaces' flows give its Name as their next
	// hop, so that filter picks it.
	Regional   bool    `json:"regional,omitempty"`
	CrossBytes int64   `json:"cross_bytes,omitempty"`
	CrossCost  float64 `json:"cross_cost,omitempty"`
	NextHop    bool    `json:"next_hop,omitempty"`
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

// nlbDims are an NLB's, for TLS listeners: no rules.
var nlbDims = []string{dimNewConns, dimActive, dimBytes}

// costTarget is what an estimate reads: its table and range, and the
// filters asked for.
type costTarget struct {
	tbl      *tableSet
	spec     *logformat.Dash // nil for a board's logs
	from, to time.Time
	filter   DashboardFilter
}

// costScope works out req's table and range, and the load balancer (or
// distribution) and source filters as conditions on the table, those an
// estimate applies, with their values bound as parameters in args.
func (e *Engine) costScope(ctx context.Context, req DashboardRequest, args *sqlArgs) (*costTarget, []string, error) {
	// A board's logs: their own range, and only the filters that pick what
	// is billed, the board's group (or a Lambda function), and the source.
	for _, t := range e.tablesNow() {
		if req.Table == "" || !strings.EqualFold(req.Table, t.name) || t.format.Dash != nil || !costable(t) {
			continue
		}
		if err := req.Filter.check(); err != nil {
			return nil, nil, err
		}
		_, _, from, to, err := e.dashRange(ctx, t.name, req)
		if err != nil {
			return nil, nil, err
		}
		var conds []string
		if req.Filter.Group != "" {
			conds = append(conds, boards[t.format.Name].group+" = "+args.bind(req.Filter.Group))
		}
		if fn := boards[t.format.Name].filters["function"]; fn != "" && req.Filter.Function != "" {
			conds = append(conds, fn+" = "+args.bind(req.Filter.Function))
			// Applied, so not one of those left out.
			req.Filter.Function = ""
		}
		if conds, err = e.sourceCond(conds, req.Filter.Source, args.bind); err != nil {
			return nil, nil, err
		}
		return &costTarget{tbl: t, from: from, to: to, filter: req.Filter}, conds, nil
	}
	sc, err := e.scope(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if !costable(sc.tbl) || sc.spec == nil {
		return nil, nil, nil
	}
	keep := DashboardFilter{Group: sc.filter.Group, Source: sc.filter.Source}
	conds, err := e.costConds(sc.tbl, keep, args.bind)
	if err != nil {
		return nil, nil, err
	}
	return &costTarget{tbl: sc.tbl, spec: sc.spec, from: sc.from, to: sc.to, filter: sc.filter}, conds, nil
}

// costConds are the conditions for the part of a table that about picks, a
// group, a source or a function. A VPC Lattice service is billed once,
// whatever names it is called by, so one of them picks all of it.
func (e *Engine) costConds(t *tableSet, about DashboardFilter, lit func(string) string) ([]string, error) {
	group := ""
	if t.format.Name == "lattice" {
		group, about.Group = about.Group, ""
	}
	conds, err := e.aboutConds(t, about, lit)
	if err != nil || group == "" {
		return conds, err
	}
	name := t.format.Dash.Group
	service := latticeService(name)
	return append(conds, fmt.Sprintf("%s IN (SELECT %s FROM %s WHERE %s = %s)", service, service, t.name, name, lit(group))), nil
}

// Cost estimates what the traffic of req's table cost in req's range: of
// the load balancer, distribution or other its filter picks, or all of them. Only
// that filter (and the source) is applied: the rest are named in Ignored.
// It is nil, with no error, for a table with no estimate.
func (e *Engine) Cost(ctx context.Context, req DashboardRequest) (*Cost, error) {
	var args sqlArgs
	sc, conds, err := e.costScope(ctx, req, &args)
	if err != nil || sc == nil {
		return nil, err
	}
	return e.costOf(ctx, sc, conds, args)
}

// costOf is the estimate for sc's table and range, of the rows conds keep;
// args are the values conds bind, in order.
func (e *Engine) costOf(ctx context.Context, sc *costTarget, conds []string, args sqlArgs) (*Cost, error) {
	kind := CostKind(sc.tbl.format.Name)
	c := &Cost{Kind: kind, Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339),
		Hours: sc.to.Sub(sc.from).Hours(), Ignored: ignoredFilters(kind, sc.filter)}
	where := strings.Join(append([]string{fmt.Sprintf("time >= %s AND time < %s", tsLiteral(sc.from), tsLiteral(sc.to))}, conds...), "\n  AND ")
	var err error
	switch kind {
	case "alb":
		err = e.albCost(ctx, c, sc, where, args)
	case "nlb":
		err = e.nlbCost(ctx, c, sc, where, args)
	case "elb":
		err = e.elbCost(ctx, c, sc, where, args)
	case "cloudfront":
		err = e.cloudFrontCost(ctx, c, sc, where, args)
	case "apigw":
		err = e.apigwCost(ctx, c, sc, where, args)
	case "waf":
		err = e.wafCost(ctx, c, sc, where, args)
	case "cloudwatch":
		err = e.cwCost(ctx, c, sc, where, args)
	case "tgw":
		err = e.tgwCost(ctx, c, sc, where, args)
	case "lattice":
		err = e.latticeCost(ctx, c, sc, where, args)
	case "netfw":
		err = e.netfwCost(ctx, c, sc, where, args)
	case "resolver":
		err = e.resolverCost(ctx, c, sc, where, args)
	case "nat":
		err = e.natCost(ctx, c, sc, where, args)
	}
	if err != nil {
		return nil, err
	}
	// Empty lists, not nulls, for a range with nothing in it.
	if c.Items == nil {
		c.Items = []CostItem{}
	}
	if c.Series == nil {
		c.Series = []CostHour{}
	}
	if c.Assumptions == nil {
		c.Assumptions = []string{}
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
// source (and what picks a NAT gateway), which a cost estimate leaves out.
func ignoredFilters(kind string, f DashboardFilter) []string {
	f.Group, f.Source = "", ""
	if kind == "nat" {
		f.NextHop = "" // natCost keeps to it
	}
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
func (e *Engine) albCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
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
         %[5]s AS region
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
SELECT r.elb, r.hour, mode(r.region ORDER BY r.region) AS region, count(*) AS requests,
       coalesce(sum(r.bytes) FILTER (WHERE NOT r.lambda), 0)::BIGINT AS bytes,
       coalesce(sum(r.bytes) FILTER (WHERE r.lambda), 0)::BIGINT AS lambda_bytes,
       coalesce(sum(greatest(coalesce(ranks.n, 1) - %[4]d, 0)), 0)::BIGINT AS rule_evals,
       coalesce(any_value(conns.conns), 0)::BIGINT AS conns,
       coalesce(any_value(conns.open_s), 0)::DOUBLE AS open_s
FROM r
LEFT JOIN ranks USING (elb, rule)
LEFT JOIN conns USING (elb, hour)
GROUP BY r.elb, r.hour
ORDER BY r.elb, r.hour`, t, where, int(albIdle.Seconds()), albFree,
		lbRegion(`NULLIF(regexp_extract(target_group_arn, '^arn:[a-z-]+:elasticloadbalancing:([a-z0-9-]+):', 1), '')`,
			`NULLIF(regexp_extract(chosen_cert_arn, '^arn:[a-z-]+:acm:([a-z0-9-]+):', 1), '')`))
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var hours []lcuHour
	for rows.Next() {
		var h lcuHour
		var bytes, lambda, evals, conns int64
		var openS float64
		if err := rows.Scan(&h.name, &h.hour, &h.region, &h.requests, &bytes, &lambda, &evals, &conns, &openS); err != nil {
			return err
		}
		h.bytes = bytes + lambda
		h.lcu = map[string]float64{
			dimNewConns: float64(conns) / (25 * 3600),
			dimActive:   openS / 3600 / 3000,
			dimBytes:    (float64(bytes) + float64(lambda)/0.4) / gib,
			dimRules:    float64(evals) / 3600 / 1000,
		}
		hours = append(hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var override *ALBPrice
	if e.opts.CostPrices != nil {
		override = e.opts.CostPrices.ALB
	}
	guessed, unpriced := lcuEstimate(c, sc.from, sc.to, hours, lcuDims, albPrices, override)
	if override != nil {
		c.Prices = fmt.Sprintf("--alb-price: $%s an hour and $%s an LCU-hour", priceText(override.Hour), priceText(override.LCU))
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
	c.Assumptions = append(c.Assumptions, regionNotes(guessed, unpriced)...)
	return nil
}

// regionNotes say which load balancers were priced as the default region:
// those whose logs don't say theirs, and those with no built-in price.
func regionNotes(guessed bool, unpriced map[string]bool) []string {
	var out []string
	if guessed {
		out = append(out, "The logs don't say every load balancer's region: those are priced as "+albDefaultRegion+".")
	}
	if len(unpriced) > 0 {
		var rs []string
		for r := range unpriced {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		out = append(out, "No list price is built in for "+strings.Join(rs, ", ")+": priced as "+albDefaultRegion+".")
	}
	return out
}

// lcuHour is one hour of one load balancer billed by capacity units: its
// requests and bytes, and the units each dimension would come to were the
// logs to cover the whole hour.
type lcuHour struct {
	name     string
	hour     time.Time
	region   *string
	requests int64
	bytes    int64
	lcu      map[string]float64
}

// lcuEstimate fills c's items and series in from hours, in name order:
// each load balancer's hours, at its region's price in prices (override's,
// if given), and its LCUs, the most of dims each hour. It says whether
// some region was guessed, and the regions with no price.
func lcuEstimate(c *Cost, from, to time.Time, hours []lcuHour, dims []string, prices map[string]ALBPrice, override *ALBPrice) (bool, map[string]bool) {
	by := map[string][]lcuHour{}
	regions := map[string]string{}
	var order []string
	for _, h := range hours {
		if _, ok := by[h.name]; !ok {
			order = append(order, h.name)
		}
		by[h.name] = append(by[h.name], h)
		if h.region != nil && regions[h.name] == "" {
			regions[h.name] = *h.region
		}
	}
	span := rangeHours(from, to)
	series := make([]float64, len(span))
	guessed, unpriced := false, map[string]bool{}
	for _, name := range order {
		region := regions[name]
		if region == "" {
			region, guessed = albDefaultRegion, true
		}
		price, ok := prices[region]
		if override != nil {
			price, ok = *override, true
		}
		if !ok {
			price, unpriced[region] = prices[albDefaultRegion], true
		}
		it := CostItem{Name: name, Region: region, Hours: c.Hours, Drivers: map[string]float64{}, AvgLCU: map[string]float64{}, Price: &price}
		it.HourCost = c.Hours * price.Hour
		at := map[int64]lcuHour{}
		for _, h := range by[name] {
			at[h.hour.Unix()] = h
			it.Requests += h.requests
			it.Bytes += h.bytes
		}
		for i, hr := range span {
			f := hourSpan(hr, from, to)
			series[i] += f * price.Hour
			h, ok := at[hr.Unix()]
			if !ok || f <= 0 {
				continue
			}
			// The logs cover f of the hour: rates are per hour of that.
			top, most := dims[0], -1.0
			for _, d := range dims {
				lcu := h.lcu[d] / f
				it.AvgLCU[d] += lcu * f
				if lcu > most {
					top, most = d, lcu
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
		for _, d := range dims {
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
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	return guessed, unpriced
}

// lbRegion is SQL for a load balancer's region, from where its logs were
// (AWSLogs/…/elasticloadbalancing/REGION/…), after the ARNs in arns, if
// any say it.
func lbRegion(arns ...string) string {
	var parts []string
	for _, a := range arns {
		parts = append(parts, a)
	}
	parts = append(parts, `NULLIF(regexp_extract(source_file, '/elasticloadbalancing/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), '')`)
	return "coalesce(" + strings.Join(parts, ",\n                  ") + ")"
}

// nlbCost fills c in for an NLB table: its TLS listeners' connections, a
// log line each, written when the connection closed. Each is open from
// when it was made (tls_connection_creation_time, else its end less its
// duration) to then; each hour of the range gets the time it was open in
// it, and its bytes in that share of its whole time open.
func (e *Engine) nlbCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`WITH c AS (
  SELECT elb, time AS t1,
         coalesce(tls_connection_creation_time,
                  CASE WHEN tcp_connection_time_ms >= 0 THEN time - to_milliseconds(CAST(tcp_connection_time_ms AS BIGINT)) END,
                  time) AS t0,
         (coalesce(received_bytes, 0) + coalesce(sent_bytes, 0))::DOUBLE AS bytes,
         %[3]s AS region
  FROM %[1]s
  WHERE %[2]s AND elb IS NOT NULL
), s AS (
  SELECT *, greatest(least(t0, t1), %[4]s) AS a, least(t1, %[5]s) AS b FROM c
), h AS (
  SELECT *, unnest(range(time_bucket(INTERVAL 1 HOUR, a), greatest(b, a + INTERVAL 1 MICROSECOND), INTERVAL 1 HOUR)) AS hour
  FROM s
), o AS (
  SELECT *, greatest(epoch(least(b, hour + INTERVAL 1 HOUR) - greatest(a, hour)), 0) AS open_s,
         greatest(epoch(t1 - least(t0, t1)), 0) AS total_s
  FROM h
)
SELECT elb, hour, mode(region ORDER BY region) AS region,
       count(*) FILTER (WHERE t0 >= greatest(hour, %[4]s) AND t0 < hour + INTERVAL 1 HOUR) AS conns,
       coalesce(sum(open_s), 0)::DOUBLE AS open_s,
       coalesce(sum(CASE WHEN total_s > 0 THEN bytes * open_s / total_s ELSE bytes END), 0)::DOUBLE AS bytes,
       count(*) FILTER (WHERE t1 >= hour AND t1 < hour + INTERVAL 1 HOUR) AS closed
FROM o
GROUP BY elb, hour
ORDER BY elb, hour`, sc.tbl.name, where, lbRegion(`NULLIF(regexp_extract(cert_arn, '^arn:[a-z-]+:acm:([a-z0-9-]+):', 1), '')`),
		tsLiteral(sc.from), tsLiteral(sc.to))
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var hours []lcuHour
	for rows.Next() {
		var h lcuHour
		var conns int64
		var openS, bytes float64
		if err := rows.Scan(&h.name, &h.hour, &h.region, &conns, &openS, &bytes, &h.requests); err != nil {
			return err
		}
		h.bytes = int64(math.Round(bytes))
		h.lcu = map[string]float64{
			dimNewConns: float64(conns) / (50 * 3600),
			dimActive:   openS / 3600 / 3000,
			dimBytes:    bytes / gib,
		}
		hours = append(hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var override *ALBPrice
	if e.opts.CostPrices != nil {
		override = e.opts.CostPrices.NLB
	}
	guessed, unpriced := lcuEstimate(c, sc.from, sc.to, hours, nlbDims, nlbPrices, override)
	if override != nil {
		c.Prices = fmt.Sprintf("--nlb-price: $%s an hour and $%s an NLCU-hour", priceText(override.Hour), priceText(override.LCU))
	} else {
		c.Prices = "AWS list prices of " + CostPricesAsOf + ", by each load balancer's region (--nlb-price for your own)"
	}
	c.Assumptions = []string{
		"TLS listeners only: an NLB's access logs are of its TLS connections, so the traffic of its TCP and UDP listeners isn't in them, and isn't counted.",
		"Requests here are connections: a log line each, written when it closed. Those still open at the end of the range aren't in the logs yet.",
		"NLCUs are TLS's: 50 new connections a second, 3,000 active a minute, or 1 GB processed an hour, the most of the three each hour.",
		"A connection is open from when it was made to when it closed; its bytes, received and sent as the logs give them (before encryption), are spread over that time.",
		"Hours are counted for the range, part hours in part; AWS bills each hour or part of one, those without logs too.",
		"Not counted: the free tier, LCU reservations, data transfer out of the region or between zones (billed apart).",
	}
	c.Assumptions = append(c.Assumptions, regionNotes(guessed, unpriced)...)
	return nil
}

// elbCost fills c in for a Classic Load Balancer table: each load
// balancer's hours, and the GB it processed (received and sent).
func (e *Engine) elbCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`SELECT elb_name, time_bucket(INTERVAL 1 HOUR, time) AS hour, mode(%[3]s ORDER BY %[3]s) AS region, count(*) AS requests,
       coalesce(sum(coalesce(received_bytes, 0) + coalesce(sent_bytes, 0)), 0)::BIGINT AS bytes
FROM %[1]s
WHERE %[2]s AND elb_name IS NOT NULL
GROUP BY ALL
ORDER BY 1, 2`, sc.tbl.name, where, lbRegion())
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour            time.Time
		requests, bytes int64
	}
	by := map[string][]hourly{}
	regions := map[string]string{}
	var order []string
	for rows.Next() {
		var name string
		var region *string
		var h hourly
		if err := rows.Scan(&name, &h.hour, &region, &h.requests, &h.bytes); err != nil {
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
	var override *ELBPrice
	if e.opts.CostPrices != nil {
		override = e.opts.CostPrices.ELB
	}
	span := rangeHours(sc.from, sc.to)
	idx := map[int64]int{}
	series := make([]float64, len(span))
	for i, hr := range span {
		idx[hr.Unix()] = i
	}
	guessed, unpriced := false, map[string]bool{}
	for _, name := range order {
		region := regions[name]
		if region == "" {
			region, guessed = albDefaultRegion, true
		}
		price, ok := elbPrices[region]
		if override != nil {
			price, ok = *override, true
		}
		if !ok {
			price, unpriced[region] = elbPrices[albDefaultRegion], true
		}
		it := CostItem{Name: name, Region: region, Hours: c.Hours, ELBPrice: &price}
		it.HourCost = c.Hours * price.Hour
		for _, h := range by[name] {
			it.Requests += h.requests
			it.Bytes += h.bytes
			if i, ok := idx[h.hour.Unix()]; ok {
				series[i] += float64(h.bytes) / gib * price.GB
			}
		}
		for i, hr := range span {
			series[i] += hourSpan(hr, sc.from, sc.to) * price.Hour
		}
		it.DataCost = float64(it.Bytes) / gib * price.GB
		it.Total = it.HourCost + it.DataCost
		c.Items = append(c.Items, it)
	}
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	if override != nil {
		c.Prices = fmt.Sprintf("--elb-price: $%s an hour and $%s a GB", priceText(override.Hour), priceText(override.GB))
	} else {
		c.Prices = "AWS list prices of " + CostPricesAsOf + ", by each load balancer's region (--elb-price for your own)"
	}
	c.Assumptions = []string{
		"A Classic Load Balancer is billed for each hour it runs and each GB it processes: the bytes received and sent, as the logs give them (bodies, without headers, so a little low).",
		"Hours are counted for the range, part hours in part; AWS bills each hour or part of one, those without logs too.",
		"Not counted: the free tier, and data transfer out of the region (billed apart).",
	}
	if guessed {
		c.Assumptions = append(c.Assumptions, "The logs' folders don't say every load balancer's region: those are priced as "+albDefaultRegion+".")
		guessed = false
	}
	c.Assumptions = append(c.Assumptions, regionNotes(guessed, unpriced)...)
	return nil
}

// cloudFrontCost fills c in for a CloudFront table.
func (e *Engine) cloudFrontCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	t := sc.tbl.name
	group := sc.spec.Group
	// Real-time logs have the fields their configuration picked, NULL for
	// the rest: a request whose protocol isn't logged is priced as HTTPS.
	// The lines are a sample, at the rate --realtime-sampling gives.
	realtime := sc.tbl.format.Name == "cloudfront-realtime"
	https, scale := "lower(request_protocol) IN ('https', 'wss')", 1.0
	if realtime {
		https = "coalesce(lower(request_protocol), 'https') IN ('https', 'wss')"
		c.Realtime = true
		if n := e.opts.RealtimeSampling; n > 0 && n < 100 {
			c.Sampling, scale = n, 100/float64(n)
		}
	}
	q := fmt.Sprintf(`SELECT coalesce(CAST(%[3]s AS VARCHAR), '') AS dist, upper(left(location, 3)) AS edge,
       time_bucket(INTERVAL 1 HOUR, time) AS hour,
       count(*) AS requests,
       count(*) FILTER (WHERE %[4]s) AS https,
       coalesce(sum(bytes), 0)::BIGINT AS bytes,
       count(bytes) AS with_bytes, count(request_protocol) AS with_protocol
FROM %[1]s
WHERE %[2]s
GROUP BY ALL`, t, where, group, https)
	rows, err := e.db.QueryContext(ctx, q, args...)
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
	unknown, noEdge := int64(0), int64(0)
	var unknownEdges []string
	seenEdge := map[string]bool{}
	var lines, withBytes, withProtocol int64
	for rows.Next() {
		var dist string
		var edge *string
		var hour time.Time
		var a cfAgg
		var wb, wp int64
		if err := rows.Scan(&dist, &edge, &hour, &a.requests, &a.https, &a.bytes, &wb, &wp); err != nil {
			return err
		}
		lines, withBytes, withProtocol = lines+a.requests, withBytes+wb, withProtocol+wp
		if realtime {
			// Each line is 1/scale of the requests, and their bytes.
			a.lines = a.requests
			a.requests = int64(math.Round(float64(a.requests) * scale))
			a.https = int64(math.Round(float64(a.https) * scale))
			a.bytes = int64(math.Round(float64(a.bytes) * scale))
		}
		code := ""
		if edge != nil {
			code = cfEdges[*edge]
		}
		if code == "" {
			code = cfDefaultRegion
			if realtime && (edge == nil || *edge == "") {
				noEdge += a.lines
			} else {
				unknown += a.requests
			}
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
			m.lines += a.lines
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
		it.LogLines += a.lines
		it.LogCost += float64(a.lines) * cfLogLine
		it.Total += tr + rq + float64(a.lines)*cfLogLine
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
			c.Series[i].Cost += tr + rq + float64(a.lines)*cfLogLine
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
	}
	if !realtime {
		c.Assumptions = append(c.Assumptions, "Not counted: the free 1 TB and 10,000,000 requests a month, flat-rate plans and savings bundles, data to the origin, invalidations, functions, Lambda@Edge, Origin Shield, field-level encryption and real-time logs.")
	} else {
		c.Assumptions = append(c.Assumptions, realtimeNotes(c.Sampling, lines, withBytes, withProtocol, noEdge)...)
	}
	if unknown > 0 {
		s := fmt.Sprintf("%d requests came from edge locations not in the built-in list (%s): priced as %s.", unknown, strings.Join(unknownEdges, ", "), cfPrices[cfDefaultRegion].Name)
		c.Assumptions = append(c.Assumptions, s)
	}
	return nil
}

// cfLogLine is what CloudFront charges a real-time log line: $0.01 a
// million.
const cfLogLine = 0.01 / 1e6

// realtimeNotes are what an estimate from real-time logs takes as given:
// the sampling, what lines (of lines) had no bytes (with only withBytes
// having them), no protocol, or no edge location.
func realtimeNotes(sampling int, lines, withBytes, withProtocol, noEdge int64) []string {
	var out []string
	if sampling > 0 {
		out = append(out, fmt.Sprintf("--realtime-sampling %d: the real-time logs hold %d%% of the requests, so each line counts as %s requests, its bytes as many times.",
			sampling, sampling, strings.TrimSuffix(fmt.Sprintf("%.2f", 100/float64(sampling)), ".00")))
	} else {
		out = append(out, "Every request is taken to be in the real-time logs. If their configuration samples (a sampling rate under 100%), this is low: give the rate with --realtime-sampling.")
	}
	if lines > 0 && withBytes == 0 {
		out = append(out, "The real-time logs have no sc-bytes, so data out isn't counted: add sc-bytes to the real-time log configuration to count it.")
	} else if withBytes < lines {
		out = append(out, fmt.Sprintf("%s of the %s lines have no sc-bytes: their data out isn't counted.", commas(lines-withBytes), commas(lines)))
	}
	if withProtocol < lines {
		out = append(out, fmt.Sprintf("%s of the %s lines have no cs-protocol: priced as HTTPS, the costlier.", commas(lines-withProtocol), commas(lines)))
	}
	if noEdge > 0 {
		out = append(out, fmt.Sprintf("%s of the lines have no x-edge-location: priced as %s.", commas(noEdge), cfPrices[cfDefaultRegion].Name))
	}
	return append(out, "Real-time logs cost $0.01 a million lines, counted here. Not counted: the Kinesis data stream they go to, the free 1 TB and 10,000,000 requests a month, flat-rate plans and savings bundles, data to the origin, invalidations, functions, Lambda@Edge, Origin Shield and field-level encryption.")
}

// cfAgg is CloudFront traffic: requests, the HTTPS of them, bytes out;
// and for real-time logs, the lines they came to.
type cfAgg struct{ requests, https, bytes, lines int64 }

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
