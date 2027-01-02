package engine

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// What the network services cost, from their logs: transit gateways, VPC
// Lattice's services, Network Firewall's firewalls and Route 53 Resolver's
// endpoints and DNS Firewall. Each is billed for the hours of something
// that is there whether or not it has traffic (an attachment, a service, a
// firewall's endpoint, an endpoint's network interface), which the logs
// show by what went through it, and for what it carried.
//
// The prices are the AWS Price List's, in the offers AmazonVPC (of
// 2026-12-14), AWSNetworkFirewall (2026-11-23) and AmazonRoute53
// (2026-12-10).

// TGWPrice is what a transit gateway costs in a region: each attachment an
// hour, and each GB sent into it.
type TGWPrice struct {
	Attachment float64 `json:"attachment"`
	GB         float64 `json:"gb"`
}

// tgwPrices are the usage types TransitGateway-Hours and -Bytes, the same
// for every kind of attachment that has them.
var tgwPrices = byRegion(map[TGWPrice]string{
	{0.05, 0.02}:  "eu-west-1 us-east-1 us-east-2 us-west-2",
	{0.06, 0.02}:  "af-south-1 ap-southeast-5 ca-central-1 ca-west-1 eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-2 eu-west-3 us-gov-east-1 us-gov-west-1 us-west-1",
	{0.07, 0.02}:  "ap-east-1 ap-east-2 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-6 ap-southeast-7",
	{0.055, 0.02}: "il-central-1 me-central-1 me-south-1 mx-central-1 sa-west-1",
	{0.09, 0.02}:  "sa-east-1",
})

// LatticePrice is what VPC Lattice costs in a region: each service an
// hour, each GB to and from it, and a million requests past the free ones.
type LatticePrice struct {
	Service  float64 `json:"service"`
	GB       float64 `json:"gb"`
	Requests float64 `json:"requests"`
}

// latticeFree are the requests an hour to a service that cost nothing, and
// the connections to its TLS listeners.
const latticeFree = 300_000

// latticePrices are the usage types VPCLattice-Service-Hourly,
// -DataProcessing-Bytes and -RequestCount-Charged; a connection
// (-ConnectionCount-Charged) costs what a request does.
var latticePrices = byRegion(map[LatticePrice]string{
	{0.025, 0.025, 0.10}:         "us-east-1 us-east-2 us-west-2",
	{0.0263, 0.0263, 0.105}:      "mx-central-1",
	{0.0275, 0.0275, 0.11}:       "af-south-1 eu-west-1 me-south-1",
	{0.027625, 0.027625, 0.1105}: "ap-southeast-5",
	{0.03, 0.03, 0.12}:           "ca-central-1 ca-west-1 me-central-1 us-west-1",
	{0.0325, 0.0325, 0.13}: "ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 " +
		"eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-2 eu-west-3",
	{0.0375, 0.0375, 0.15}: "ap-east-1",
	{0.04, 0.04, 0.16}:     "sa-east-1",
})

// NetfwPrice is what Network Firewall costs in a region: each endpoint an
// hour, each GB it processes, and an hour more for each endpoint of a
// firewall that inspects TLS.
type NetfwPrice struct {
	Endpoint float64 `json:"endpoint"`
	GB       float64 `json:"gb"`
	Advanced float64 `json:"advanced"`
}

// netfwPrices are the usage types Endpoint-Hour, Traffic-GB-Processed and
// Advanced-Inspection-Endpoint-Hour.
var netfwPrices = byRegion(map[NetfwPrice]string{
	{0.395, 0.065, 0.38}:  "af-south-1 ap-south-1 eu-south-2 me-south-1 us-east-1 us-east-2 us-west-2",
	{0.395, 0.065, 0.489}: "eu-west-1",
	{0.395, 0.065, 0.511}: "eu-north-1",
	{0.395, 0.065, 0.55}:  "eu-west-3",
	{0.395, 0.065, 0.711}: "ap-southeast-2",
	{0.395, 0.065, 0.712}: "ca-central-1",
	{0.395, 0.065, 0.792}: "ap-northeast-2",
	{0.395, 0.065, 0.872}: "ap-southeast-1",
	{0.395, 0.065, 0.926}: "eu-central-1",
	{0.395, 0.065, 1.025}: "ap-east-1",
	{0.395, 0.065, 1.055}: "us-west-1",
	{0.395, 0.065, 1.095}: "ap-northeast-1 ap-northeast-3",
	{0.395, 0.065, 1.127}: "eu-west-2",
	{0.395, 0.065, 1.155}: "eu-south-1 sa-east-1",
	{0.415, 0.065, 0.36}:  "me-central-1",
	{0.474, 0.078, 0.937}: "us-gov-east-1",
	{0.474, 0.078, 0.759}: "us-gov-west-1",
	{0.485, 0.075, 0.548}: "ap-southeast-3",
	{0.535, 0.065, 0.38}:  "ap-south-2",
	{0.565, 0.065, 0.36}:  "il-central-1",
	{0.585, 0.065, 0.38}:  "mx-central-1",
	{0.66, 0.065, 0.64}:   "ap-east-2 ap-southeast-5 ap-southeast-7",
	{0.705, 0.065, 0.401}: "ap-southeast-4 ap-southeast-6",
	{0.705, 0.065, 0.43}:  "ca-west-1",
	{1.075, 0.075, 0.38}:  "eu-central-2",
})

// ResolverPrice is what Route 53 Resolver costs in a region: each network
// interface of an endpoint an hour, and a million queries through an
// endpoint, and a million that DNS Firewall inspects, up to a billion a
// month and past it.
type ResolverPrice struct {
	Interface    float64 `json:"interface"`
	Queries      float64 `json:"queries"`
	QueriesOver  float64 `json:"queries_over"`
	Firewall     float64 `json:"firewall"`
	FirewallOver float64 `json:"firewall_over"`
}

// resolverPrices are the usage types ResolverNetworkInterface, DNS-Queries
// and DNS-FirewallQueries.
var resolverPrices = byRegion(map[ResolverPrice]string{
	{0.125, 0.40, 0.20, 0.60, 0.40}: "af-south-1 ap-east-1 ap-east-2 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 " +
		"ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7 ca-central-1 ca-west-1 " +
		"eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-1 eu-west-2 eu-west-3 il-central-1 me-central-1 me-south-1 mx-central-1 " +
		"sa-east-1 us-east-1 us-east-2 us-gov-east-1 us-gov-west-1 us-west-1 us-west-2",
	{0.1375, 0.44, 0.22, 0.66, 0.44}: "sa-west-1",
})

const (
	// resolverTier is where a month's queries get cheaper, in millions.
	resolverTier = 1000
	// resolverMinInterfaces: an endpoint has at least two addresses, so
	// two network interfaces.
	resolverMinInterfaces = 2
)

func (p ResolverPrice) queryTiers() []APIGWTier {
	return []APIGWTier{{UpTo: resolverTier, PerMillion: p.Queries}, {PerMillion: p.QueriesOver}}
}

func (p ResolverPrice) firewallTiers() []APIGWTier {
	return []APIGWTier{{UpTo: resolverTier, PerMillion: p.Firewall}, {PerMillion: p.FirewallOver}}
}

// byRegion turns each price's regions, in a string, into each region's price.
func byRegion[P comparable](prices map[P]string) map[string]P {
	m := map[string]P{}
	for p, regions := range prices {
		for _, r := range strings.Fields(regions) {
			m[r] = p
		}
	}
	return m
}

// regionPricer finds a region's price: the one given with a flag, else the
// list's, else that of albDefaultRegion, remembering which had none.
type regionPricer[P any] struct {
	list     map[string]P
	override *P
	guessed  bool            // a region the logs don't say
	unpriced map[string]bool // regions with no list price
}

// at is region's price, and the region it is for: the default when the
// logs don't say.
func (p *regionPricer[P]) at(region string) (P, string) {
	if region == "" {
		region, p.guessed = albDefaultRegion, true
	}
	if p.override != nil {
		return *p.override, region
	}
	if v, ok := p.list[region]; ok {
		return v, region
	}
	if p.unpriced == nil {
		p.unpriced = map[string]bool{}
	}
	p.unpriced[region] = true
	return p.list[albDefaultRegion], region
}

// notes say which were priced as the default region.
func (p *regionPricer[P]) notes(what string) []string {
	var out []string
	if p.guessed {
		out = append(out, "The logs don't say every "+what+"'s region: those are priced as "+albDefaultRegion+".")
	}
	return append(out, regionNotes(false, p.unpriced)...)
}

// costHours adds up what each hour of a range cost.
type costHours struct {
	from, to time.Time
	span     []time.Time
	at       map[int64]int
	cost     []float64
}

func newCostHours(from, to time.Time) *costHours {
	h := &costHours{from: from, to: to, span: rangeHours(from, to), at: map[int64]int{}}
	h.cost = make([]float64, len(h.span))
	for i, hr := range h.span {
		h.at[hr.Unix()] = i
	}
	return h
}

// standing adds what costs perHour whether or not it has traffic, and
// returns its sum over the range.
func (h *costHours) standing(perHour float64) float64 {
	sum := 0.0
	for i, hr := range h.span {
		v := hourSpan(hr, h.from, h.to) * perHour
		h.cost[i] += v
		sum += v
	}
	return sum
}

// add adds v to the hour that starts at hour.
func (h *costHours) add(hour time.Time, v float64) {
	if i, ok := h.at[hour.Unix()]; ok {
		h.cost[i] += v
	}
}

func (h *costHours) series() []CostHour {
	out := make([]CostHour, len(h.span))
	for i, hr := range h.span {
		out[i] = CostHour{Hour: hr.Format(time.RFC3339), Cost: h.cost[i]}
	}
	return out
}

// hoursNote is how standing hours are counted, for the notes.
const hoursNote = "Hours are counted for the range, part hours in part; AWS bills each hour or part of one, those without logs too."

// listPrices says where prices by region came from.
func listPrices(each, flag string) string {
	return "AWS list prices of " + CostPricesAsOf + ", by each " + each + "'s region (" + flag + " for your own)"
}

// flowRegion is where a flow log is, a transit gateway's or a VPC's: its
// region field, else as its file's folder or its name says.
const flowRegion = `coalesce(region, NULLIF(regexp_extract(source_file, '[/_]vpcflowlogs[/_]([a-z]{2}(-[a-z]+)+-[0-9]+)[/_]', 1), ''))`

// tgwCost fills c in for a Transit Gateway table: each gateway's
// attachments by the hour, and the GB sent into it. A flow is logged at
// both of its attachments, into the gateway and out of it, or at one when
// the flow log is that attachment's alone: what an attachment sent is
// taken from its own logs, or when it has none, from those of where it
// went.
func (e *Engine) tgwCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`WITH f AS (
  SELECT coalesce(tgw_id, '') AS tgw, %[3]s AS region, time_bucket(INTERVAL 1 HOUR, time) AS hour, %[4]s AS away,
         coalesce(tgw_attachment_id, '') AS here, coalesce(tgw_pair_attachment_id, '') AS pair,
         tgw_src_vpc_id IS NULL AS no_vpc, tgw_src_vpc_id IS NOT NULL OR tgw_dst_vpc_id IS NOT NULL AS named,
         coalesce(bytes, 0) AS bytes, coalesce(log_status, 'OK') AS state
  FROM %[1]s
  WHERE %[2]s
), attached AS (
  SELECT tgw, count(DISTINCT a) AS n
  FROM (SELECT tgw, unnest([here, pair]) AS a FROM f)
  WHERE a <> ''
  GROUP BY tgw
), vpcs AS (
  -- Whether the flow log has the VPCs at all.
  SELECT bool_or(named) AS known FROM f
), sends AS (
  SELECT DISTINCT tgw, here FROM f WHERE NOT away AND state NOT IN ('NODATA', 'SKIPDATA')
)
SELECT f.tgw, mode(f.region ORDER BY f.region), f.hour, coalesce(any_value(attached.n), 0),
       coalesce(sum(f.bytes) FILTER (WHERE NOT away OR sends.here IS NULL), 0)::BIGINT,
       coalesce(sum(f.bytes) FILTER (WHERE (NOT away OR sends.here IS NULL) AND no_vpc AND vpcs.known), 0)::BIGINT,
       count(*) FILTER (WHERE state NOT IN ('NODATA', 'SKIPDATA')), count(*) FILTER (WHERE state = 'SKIPDATA')
FROM f CROSS JOIN vpcs
       LEFT JOIN attached ON attached.tgw = f.tgw
       LEFT JOIN sends ON f.away AND sends.tgw = f.tgw AND sends.here = f.pair
GROUP BY f.tgw, f.hour
ORDER BY 1, 3`, sc.tbl.name, where, flowRegion, tgwOut)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour          time.Time
		bytes, noVPC  int64
		flows, missed int64
	}
	type gateway struct {
		regions     map[string]int64
		attachments int64
		hours       []hourly
	}
	by := map[string]*gateway{}
	for rows.Next() {
		var name string
		var region *string
		var attachments int64
		var h hourly
		if err := rows.Scan(&name, &region, &h.hour, &attachments, &h.bytes, &h.noVPC, &h.flows, &h.missed); err != nil {
			return err
		}
		g := by[name]
		if g == nil {
			g = &gateway{regions: map[string]int64{}}
			by[name] = g
		}
		if region != nil {
			g.regions[*region]++
		}
		// One at least, in a flow log without the field.
		g.attachments = max(attachments, 1)
		g.hours = append(g.hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	price := &regionPricer[TGWPrice]{list: tgwPrices}
	if p := e.opts.CostPrices; p != nil {
		price.override = p.TGW
	}
	hours := newCostHours(sc.from, sc.to)
	var outside float64 // what the data from attachments with no VPC came to
	var missed int64
	for _, name := range sortedKeys(by) {
		g := by[name]
		p, region := price.at(mostOf(g.regions))
		it := CostItem{Name: name, Region: region, Units: g.attachments, Hours: c.Hours}
		it.HourCost = hours.standing(float64(g.attachments) * p.Attachment)
		for _, h := range g.hours {
			it.Requests += h.flows
			it.Bytes += h.bytes
			missed += h.missed
			hours.add(h.hour, float64(h.bytes)/gib*p.GB)
			outside += float64(h.noVPC) / gib * p.GB
		}
		it.DataCost = float64(it.Bytes) / gib * p.GB
		it.Total = it.HourCost + it.DataCost
		c.Items = append(c.Items, it)
	}
	c.Series = hours.series()
	c.Prices = listPrices("transit gateway", "--tgw-price")
	if p := price.override; p != nil {
		c.Prices = fmt.Sprintf("--tgw-price: $%s an attachment an hour and $%s a GB", priceText(p.Attachment), priceText(p.GB))
	}
	c.Assumptions = []string{
		"A transit gateway is billed for each hour of each attachment, and for each GB sent into it. A flow logged at both of its attachments is counted once, where it went in.",
		"The attachments are those the logs show: one with no traffic in the range costs the same, but isn't seen unless the flow log says it had none (NODATA).",
		"What the gateway dropped is counted too, as it was sent to it.",
		"This is what the gateway costs everyone together: the owner of a VPC pays for its attachment and, unless a metering policy says otherwise, for what the VPC sends.",
	}
	if outside > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s of it is data from attachments with no VPC: a VPN, a Direct Connect gateway, or a peered transit gateway or Connect attachment, whose data isn't billed. The logs don't say which it is.", Dollars(outside)))
	}
	c.Assumptions = append(c.Assumptions, hoursNote)
	if missed > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s of the flow log say that some flows weren't recorded (SKIPDATA): their GB aren't counted.", plural(missed, "line")))
	}
	c.Assumptions = append(c.Assumptions, "Not counted: data transfer between Availability Zones and regions, the VPN connections and Direct Connect themselves, and multicast.")
	c.Assumptions = append(c.Assumptions, price.notes("transit gateway")...)
	return nil
}

const (
	// latticeRegion is where a service is, from its ARN.
	latticeRegion = `NULLIF(regexp_extract(coalesce(service_arn, service_network_arn, target_group_arn), '^arn:[a-z-]+:vpc-lattice:([a-z]{2}(-[a-z]+)+-[0-9]+):', 1), '')`
	// latticePassed is a connection through a TLS listener, which has no
	// request in it.
	latticePassed = "(method IS NULL AND status IS NULL)"
)

// latticeService is what is billed: the service, whatever the names people
// call it by, or in logs that don't give it, the dashboard's group.
func latticeService(group string) string { return "coalesce(service_arn, service_id, " + group + ")" }

// latticeCost fills c in for a VPC Lattice table: each service by the
// hour, the GB to and from it, and the requests of each hour past the free
// ones.
func (e *Engine) latticeCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`WITH named AS (
  SELECT %[5]s AS service, %[3]s AS name, %[4]s AS region, time_bucket(INTERVAL 1 HOUR, time) AS hour, %[6]s AS passed,
         coalesce(bytes_sent, 0) + coalesce(bytes_received, 0) AS bytes
  FROM %[1]s
  WHERE %[2]s
), names AS (
  SELECT service, mode(name ORDER BY name) AS name, mode(region ORDER BY region) AS region FROM named GROUP BY service
)
SELECT names.name, names.region, named.hour, count(*) FILTER (WHERE NOT passed), count(*) FILTER (WHERE passed), coalesce(sum(bytes), 0)::BIGINT, named.service
FROM named JOIN names ON names.service = named.service
GROUP BY ALL
ORDER BY 1, 7, 3`, sc.tbl.name, where, sc.spec.Group, latticeRegion, latticeService(sc.spec.Group), latticePassed)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour                   time.Time
		requests, conns, bytes int64
	}
	type service struct {
		name, region string
		hours        []hourly
	}
	by := map[string]*service{}
	var order []string
	for rows.Next() {
		var name, id string
		var region *string
		var h hourly
		if err := rows.Scan(&name, &region, &h.hour, &h.requests, &h.conns, &h.bytes, &id); err != nil {
			return err
		}
		s := by[id]
		if s == nil {
			s = &service{name: name}
			by[id] = s
			order = append(order, id)
		}
		if region != nil {
			s.region = *region
		}
		s.hours = append(s.hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	price := &regionPricer[LatticePrice]{list: latticePrices}
	if p := e.opts.CostPrices; p != nil {
		price.override = p.Lattice
	}
	hours := newCostHours(sc.from, sc.to)
	partly := false // an hour cut short by the range, with its free requests in part
	conns := int64(0)
	for _, id := range order {
		s := by[id]
		p, region := price.at(s.region)
		it := CostItem{Name: s.name, Region: region, Hours: c.Hours}
		it.HourCost = hours.standing(p.Service)
		for _, h := range s.hours {
			// Free requests are by the hour: a part of one gets its share.
			free := int64(math.Round(latticeFree * hourSpan(h.hour, sc.from, sc.to)))
			billed := max(h.requests-free, 0) + max(h.conns-free, 0)
			if billed > 0 && free < latticeFree {
				partly = true
			}
			it.Requests += h.requests + h.conns
			it.Billed += billed
			it.Bytes += h.bytes
			conns += h.conns
			req, data := float64(billed)/1e6*p.Requests, float64(h.bytes)/gib*p.GB
			it.RequestCost += req
			it.DataCost += data
			hours.add(h.hour, req+data)
		}
		it.Total = it.HourCost + it.DataCost + it.RequestCost
		c.Items = append(c.Items, it)
	}
	c.Series = hours.series()
	c.Prices = listPrices("service", "--lattice-price")
	if p := price.override; p != nil {
		c.Prices = fmt.Sprintf("--lattice-price: $%s a service an hour, $%s a GB and $%s a million requests", priceText(p.Service), priceText(p.GB), priceText(p.Requests))
	}
	c.Assumptions = []string{
		"VPC Lattice bills a service for each hour it is there, each GB sent to and from it (here the bytes the logs give, headers and body), and each request past the first 300,000 of an hour, which are taken as free for each service.",
	}
	if conns > 0 {
		c.Assumptions = append(c.Assumptions, "A connection that a TLS listener passed through counts as a request does, with 300,000 an hour free of its own.")
	}
	if partly {
		c.Assumptions = append(c.Assumptions, "An hour that the range takes in part gets that part of its free requests.")
	}
	c.Assumptions = append(c.Assumptions,
		"A service with several names is one line, under the one called most. One with no requests in the range costs the same, but isn't seen.",
		hoursNote,
		"Not counted: resources shared through a service network, data transfer between Availability Zones, and what the targets cost.")
	c.Assumptions = append(c.Assumptions, price.notes("service")...)
	return nil
}

// netfwRegion is where a firewall is: its Availability Zone (or Local
// Zone) without what makes it one, else the folder its logs were in.
const netfwRegion = `coalesce(NULLIF(regexp_extract(availability_zone, '^([a-z]{2}(-[a-z]+)+-[0-9]+)', 1), ''),
         NULLIF(regexp_extract(source_file, '/network-firewall/[a-z]+/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), ''))`

// netfwCost fills c in for a Network Firewall table: each firewall's
// endpoints by the hour, one in each Availability Zone the logs show, and
// the GB of its flow logs, which have a line for each direction.
func (e *Engine) netfwCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`WITH f AS (
  SELECT coalesce(firewall_name, '') AS firewall, %[3]s AS region, availability_zone AS zone, time_bucket(INTERVAL 1 HOUR, time) AS hour,
         log_type, coalesce(bytes, 0) AS bytes
  FROM %[1]s
  WHERE %[2]s
), ends AS (
  SELECT firewall, count(DISTINCT zone) AS endpoints FROM f GROUP BY firewall
), inspects AS (
  -- By all of the logs: it is on or off whatever this range's traffic was.
  SELECT DISTINCT coalesce(firewall_name, '') AS firewall FROM %[1]s WHERE log_type = 'tls'
)
SELECT f.firewall, mode(f.region ORDER BY f.region), f.hour, any_value(ends.endpoints), any_value(inspects.firewall) IS NOT NULL,
       count(*), count(*) FILTER (WHERE log_type = 'flow'), coalesce(sum(f.bytes) FILTER (WHERE log_type = 'flow'), 0)::BIGINT
FROM f JOIN ends ON ends.firewall = f.firewall
       LEFT JOIN inspects ON inspects.firewall = f.firewall
GROUP BY f.firewall, f.hour
ORDER BY 1, 3`, sc.tbl.name, where, netfwRegion)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour                 time.Time
		events, flows, bytes int64
	}
	type firewall struct {
		regions   map[string]int64
		endpoints int64
		tls       bool
		hours     []hourly
	}
	by := map[string]*firewall{}
	for rows.Next() {
		var name string
		var region *string
		var endpoints int64
		var tls bool
		var h hourly
		if err := rows.Scan(&name, &region, &h.hour, &endpoints, &tls, &h.events, &h.flows, &h.bytes); err != nil {
			return err
		}
		f := by[name]
		if f == nil {
			f = &firewall{regions: map[string]int64{}, endpoints: max(endpoints, 1), tls: tls}
			by[name] = f
		}
		if region != nil {
			f.regions[*region]++
		}
		f.hours = append(f.hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	price := &regionPricer[NetfwPrice]{list: netfwPrices}
	if p := e.opts.CostPrices; p != nil {
		price.override = p.Netfw
	}
	hours := newCostHours(sc.from, sc.to)
	var noFlows, inspect []string
	for _, name := range sortedKeys(by) {
		f := by[name]
		p, region := price.at(mostOf(f.regions))
		it := CostItem{Name: name, Region: region, Units: f.endpoints, Hours: c.Hours}
		it.HourCost = hours.standing(float64(f.endpoints) * p.Endpoint)
		if f.tls {
			it.InspectCost = hours.standing(float64(f.endpoints) * p.Advanced)
			inspect = append(inspect, name)
		}
		flows := int64(0)
		for _, h := range f.hours {
			it.Requests += h.events
			it.Bytes += h.bytes
			flows += h.flows
			hours.add(h.hour, float64(h.bytes)/gib*p.GB)
		}
		if flows == 0 {
			noFlows = append(noFlows, name)
		}
		it.DataCost = float64(it.Bytes) / gib * p.GB
		it.Total = it.HourCost + it.InspectCost + it.DataCost
		c.Items = append(c.Items, it)
	}
	c.Series = hours.series()
	c.Prices = listPrices("firewall", "--netfw-price")
	if p := price.override; p != nil {
		c.Prices = fmt.Sprintf("--netfw-price: $%s an endpoint an hour and $%s a GB", priceText(p.Endpoint), priceText(p.GB))
		if len(inspect) > 0 {
			c.Prices += fmt.Sprintf(", and $%s an endpoint an hour for TLS inspection", priceText(p.Advanced))
		}
	}
	c.Assumptions = []string{
		"Network Firewall bills each endpoint for each hour, and each GB it processes. A firewall's endpoints are taken as one in each Availability Zone its logs show: one with nothing logged in the range costs the same, but isn't seen.",
		"The GB are those of the flow logs, both ways. Only the stateful engine writes them: what the stateless rules pass or drop is billed, but isn't in the logs.",
	}
	if len(noFlows) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("There are no flow logs of %s in the range, only alerts or TLS logs, so the GB %s processed aren't counted.",
			listed(noFlows), isAre(int64(len(noFlows)), "it", "they")))
	}
	if len(inspect) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s %s TLS logs, in this range or not, which only TLS inspection writes: each endpoint is billed for that by the hour too.",
			listed(inspect), isAre(int64(len(inspect)), "has", "have")))
	}
	c.Assumptions = append(c.Assumptions, hoursNote,
		"Not counted: secondary endpoints, advanced threat protection, rule groups bought on AWS Marketplace, and data transfer between Availability Zones.")
	c.Assumptions = append(c.Assumptions, price.notes("firewall")...)
	return nil
}

// resolverCost fills c in for a Route 53 Resolver table. What a VPC asks
// its own resolver costs nothing; what is billed is an endpoint, by its
// network interfaces' hours and the queries through it, and DNS Firewall,
// by the queries it inspects. An endpoint serves any number of VPCs, so
// each is a line of its own, beside those of the VPCs.
func (e *Engine) resolverCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`WITH f AS (
  SELECT coalesce(vpc_id, '') AS vpc, region, time_bucket(INTERVAL 1 HOUR, time) AS hour,
         NULLIF(srcids.resolver_endpoint, '') AS endpoint, NULLIF(srcids.resolver_network_interface, '') AS ni
  FROM %[1]s
  WHERE %[2]s
), walled AS (
  -- By all of the logs: it is on or off whatever this range's queries met.
  SELECT DISTINCT coalesce(vpc_id, '') AS vpc FROM %[1]s WHERE coalesce(firewall_rule_group_id, firewall_rule_action) IS NOT NULL
), ends AS (
  SELECT endpoint, count(DISTINCT ni) AS interfaces FROM f WHERE endpoint IS NOT NULL GROUP BY endpoint
)
SELECT false, f.vpc, mode(f.region ORDER BY f.region), f.hour, count(*), count(walled.vpc), 0
FROM f LEFT JOIN walled ON walled.vpc = f.vpc
GROUP BY f.vpc, f.hour
UNION ALL
SELECT true, f.endpoint, mode(f.region ORDER BY f.region), f.hour, count(*), 0, any_value(ends.interfaces)
FROM f JOIN ends ON ends.endpoint = f.endpoint
GROUP BY f.endpoint, f.hour
ORDER BY 1, 2, 4`, sc.tbl.name, where)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		hour               time.Time
		queries, inspected int64
	}
	type part struct {
		name       string
		endpoint   bool
		regions    map[string]int64
		interfaces int64
		hours      []hourly
	}
	var parts []*part
	for rows.Next() {
		var endpoint bool
		var name string
		var region *string
		var interfaces int64
		var h hourly
		if err := rows.Scan(&endpoint, &name, &region, &h.hour, &h.queries, &h.inspected, &interfaces); err != nil {
			return err
		}
		if n := len(parts); n == 0 || parts[n-1].name != name || parts[n-1].endpoint != endpoint {
			parts = append(parts, &part{name: name, endpoint: endpoint, interfaces: interfaces, regions: map[string]int64{}})
		}
		p := parts[len(parts)-1]
		if region != nil {
			p.regions[*region] += h.queries
		}
		p.hours = append(p.hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	price := &regionPricer[ResolverPrice]{list: resolverPrices}
	if p := e.opts.CostPrices; p != nil {
		price.override = p.Resolver
	}
	// The month's queries in each region, in millions, for their tiers.
	monthThrough, monthInspected := map[string]float64{}, map[string]float64{}
	for _, p := range parts {
		_, r := price.at(mostOf(p.regions))
		for _, h := range p.hours {
			if c.Hours <= 0 {
				continue
			}
			if p.endpoint {
				monthThrough[r] += float64(h.queries) / 1e6 * monthHrs / c.Hours
			}
			monthInspected[r] += float64(h.inspected) / 1e6 * monthHrs / c.Hours
		}
	}
	hours := newCostHours(sc.from, sc.to)
	var walled, open int
	taken := false // endpoints with fewer interfaces seen than they must have
	endpoints := false
	for _, p := range parts {
		pr, region := price.at(mostOf(p.regions))
		it := CostItem{Name: p.name, Region: region, Endpoint: p.endpoint}
		var perM float64
		if p.endpoint {
			endpoints = true
			it.Units, it.Hours = p.interfaces, c.Hours
			if it.Units < resolverMinInterfaces {
				it.Units, taken = resolverMinInterfaces, true
			}
			it.HourCost = hours.standing(float64(it.Units) * pr.Interface)
			perM = perMillion(pr.queryTiers(), monthThrough[region])
		} else {
			perM = perMillion(pr.firewallTiers(), monthInspected[region])
		}
		for _, h := range p.hours {
			it.Requests += h.queries
			billed := h.inspected
			if p.endpoint {
				billed = h.queries
			}
			it.Billed += billed
			it.RequestCost += float64(billed) / 1e6 * perM
			hours.add(h.hour, float64(billed)/1e6*perM)
		}
		if !p.endpoint {
			if it.Billed > 0 {
				walled++
			} else {
				open++
			}
		}
		it.Total = it.HourCost + it.RequestCost
		c.Items = append(c.Items, it)
	}
	c.Series = hours.series()
	c.Prices = listPrices("VPC", "--resolver-price")
	if p := price.override; p != nil {
		c.Prices = fmt.Sprintf("--resolver-price: $%s an endpoint's network interface an hour, $%s a million queries through one and $%s a million that DNS Firewall inspects",
			priceText(p.Interface), priceText(p.Queries), priceText(p.Firewall))
	}
	c.Assumptions = []string{
		"What a VPC asks its own resolver costs nothing. Route 53 Resolver bills its endpoints, for each hour of each network interface and for the queries through them, and DNS Firewall, for the queries it inspects.",
	}
	if endpoints {
		n := "An endpoint is a line of its own, as it serves every VPC that uses it: with one VPC picked, the endpoints its queries went through count in full. One with no queries in the range costs the same, but isn't seen."
		if taken {
			n += " An endpoint has two network interfaces at least, so one the logs show fewer of counts as two."
		}
		c.Assumptions = append(c.Assumptions, n)
	}
	if walled > 0 {
		c.Assumptions = append(c.Assumptions, "The logs name DNS Firewall only where a rule matched: a VPC with a match anywhere in the logs, in this range or not, is taken to have it on, and all of its queries to be inspected.")
	}
	if open > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s had no match in any of the logs, so nothing is counted for DNS Firewall there, though it may be on.", plural(int64(open), "VPC")))
	}
	c.Assumptions = append(c.Assumptions,
		"A query answered from the resolver's cache isn't logged, so isn't counted: with DNS Firewall on, the bill may be higher.",
		"Queries are priced by the count a month in a region: here, what this range's rate would reach.")
	if endpoints {
		c.Assumptions = append(c.Assumptions, hoursNote)
	}
	c.Assumptions = append(c.Assumptions, "Not counted: DNS Firewall Advanced, the names in your own domain lists, Route 53 Profiles, hosted zones, and the logs' own cost.")
	c.Assumptions = append(c.Assumptions, price.notes("VPC")...)
	// The costliest first, and of those that cost nothing the busiest.
	sort.SliceStable(c.Items, func(i, j int) bool { return c.Items[i].Requests > c.Items[j].Requests })
	return nil
}
