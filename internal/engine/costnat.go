package engine

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// What the NAT gateways cost, from VPC flow logs: each by the hour, each GB
// it processes both ways, and what crosses into another Availability Zone
// to get to it. The flow log says which is a NAT gateway with interface-type
// (the gateway's own lines) or next-hop-interface-type (those of what is
// behind it), of version 11, or for a regional gateway's own lines with
// resource-id, of version 9.
//
// A gateway's own interface logs every GB twice, on its way in and on its
// way out, so what it sent on is what it processed. The interfaces behind
// it log each once, sent to it or back from it. With both in the logs the
// gateway's own are used, which also have what came to it another way.
//
// The prices are the AWS Price List's, in the offers AmazonEC2 (of
// 2026-12-22) and, for the data between Availability Zones,
// AWSDataTransfer (2026-12-16).

// NATPrice is what a NAT gateway costs in a region: each hour, for a
// regional one in each Availability Zone it is in, each GB it processes,
// and each GB sent to another Availability Zone or taken from one, which a
// GB that crosses is charged for twice.
type NATPrice struct {
	Hour  float64 `json:"hour"`
	GB    float64 `json:"gb"`
	Cross float64 `json:"cross"`
}

// natCross is the usage type DataTransfer-Regional-Bytes, the same in every
// region.
const natCross = 0.01

// natPrices are the usage types NatGateway-Hours and -Bytes, which are the
// same amount as each other in every region, and as RegionalNatGateway's.
var natPrices = func() map[string]NATPrice {
	m := map[string]NATPrice{}
	for region, p := range byRegion(map[float64]string{
		0.045:   "us-east-1 us-east-2 us-west-2",
		0.046:   "eu-north-1",
		0.04725: "mx-central-1",
		0.048:   "eu-south-2 eu-west-1 us-west-1",
		0.05:    "ca-central-1 ca-west-1 eu-south-1 eu-west-2 eu-west-3",
		0.05015: "ap-southeast-5 ap-southeast-7",
		0.0504:  "il-central-1",
		0.052:   "eu-central-1",
		0.0528:  "me-central-1 me-south-1",
		0.054:   "us-gov-east-1 us-gov-west-1",
		0.0558:  "ap-east-2",
		0.056:   "ap-south-1 ap-south-2",
		0.057:   "af-south-1",
		0.0572:  "eu-central-2",
		0.059:   "ap-northeast-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4",
		0.06195: "ap-southeast-6",
		0.062:   "ap-northeast-1 ap-northeast-3",
		0.065:   "ap-east-1",
		0.093:   "sa-east-1",
	}) {
		m[region] = NATPrice{Hour: p, GB: p, Cross: natCross}
	}
	return m
}()

const (
	// natKinds are the interface types of NAT gateways, as SQL.
	natKinds = "('nat_gateway', 'regional_nat_gateway')"
	// natCrosses: a line's traffic went to or came from another
	// Availability Zone. AWS charges nothing for that to and from a transit
	// gateway or an interface endpoint.
	natCrosses = "(az <> hop_az AND coalesce(kind, '') NOT IN ('transit_gateway', 'vpc_endpoint') AND coalesce(hop_kind, '') NOT IN ('transit_gateway', 'vpc_endpoint'))"
)

// natLines are the flow log's lines of a range, added up by the hour, the
// interface and where they went or came from; {where} is its conditions.
const natLines = `lines AS (
  SELECT time_bucket(INTERVAL 1 HOUR, time) AS hour, ` + flowRegion + ` AS region, interface_id AS eni, interface_type AS kind,
         CASE WHEN resource_id LIKE 'nat-%' THEN resource_id END AS res, vpc_id AS vpc, az_id AS az, flow_direction AS dir,
         next_hop_interface_id AS hop, next_hop_interface_type AS hop_kind, next_hop_az_id AS hop_az, next_hop_vpc_id AS hop_vpc,
         coalesce(sum(bytes) FILTER (WHERE action = 'ACCEPT'), 0)::BIGINT AS bytes,
         count(*) FILTER (WHERE action = 'ACCEPT') AS flows, count(*) FILTER (WHERE log_status = 'SKIPDATA') AS missed
  FROM {t}
  WHERE {where}
  GROUP BY ALL
)`

// natNamed is a NAT gateway's name where the flow log has no ID for it: by
// its zone or its VPC, which is as well as they can be told apart.
func natNamed(regional, id, az, vpc string) string {
	return "coalesce(" + id + ", CASE WHEN " + regional + " THEN 'Regional NAT gateway' || coalesce(' in ' || " + vpc + ", '') ELSE 'NAT gateway' || coalesce(' in ' || coalesce(" + az + ", " + vpc + "), '') END)"
}

// natQuery is each NAT gateway's hours: what it processed, by its own lines
// or else by those of the interfaces behind it, and what crossed zones.
var natQuery = `WITH ` + natLines + `, gateways AS (
  -- The interfaces of zonal gateways, by their own word or another's.
  SELECT DISTINCT eni AS id FROM lines WHERE kind = 'nat_gateway' AND eni IS NOT NULL
  UNION
  SELECT DISTINCT hop FROM lines WHERE hop_kind = 'nat_gateway' AND hop IS NOT NULL
), told AS (
  SELECT lines.*, coalesce(res IS NOT NULL OR kind = 'regional_nat_gateway', false) AS regional,
         coalesce(res IS NOT NULL OR kind IN ` + natKinds + `, false) OR gateways.id IS NOT NULL AS own
  FROM lines LEFT JOIN gateways ON gateways.id = lines.eni
), own AS (
  SELECT ` + natNamed("regional", "coalesce(res, eni)", "az", "vpc") + ` AS nat, regional, hour, region, vpc, az, flows,
         -- With no direction, half of what goes in and out again.
         CASE dir WHEN 'egress' THEN bytes WHEN 'ingress' THEN 0 ELSE bytes // 2 END AS bytes,
         CASE WHEN ` + natCrosses + ` THEN bytes ELSE 0 END AS crossed
  FROM told WHERE own
), via AS (
  SELECT ` + natNamed("hop_kind = 'regional_nat_gateway'", "hop", "hop_az", "hop_vpc") + ` AS nat, hop_kind = 'regional_nat_gateway' AS regional,
         hour, region, hop_vpc AS vpc, hop_az AS az, flows, bytes, dir, hop IS NULL AS unnamed,
         CASE WHEN ` + natCrosses + ` THEN bytes ELSE 0 END AS crossed
  FROM told WHERE NOT own AND hop_kind IN ` + natKinds + `
), heard AS (
  -- The gateways whose own lines say what they carried.
  SELECT nat, bool_or(regional) AS regional, any_value(vpc) AS vpc FROM own GROUP BY nat HAVING sum(flows) > 0
), heard_in AS (
  SELECT vpc, min(nat) AS nat FROM heard WHERE regional AND vpc IS NOT NULL GROUP BY vpc
), heard_any AS (
  SELECT min(nat) AS nat, coalesce(bool_or(vpc IS NULL), false) AS blind FROM heard WHERE regional
), matched AS (
  -- What goes to a gateway with lines of its own is in those already. The
  -- interfaces behind a regional gateway may give another ID than its own
  -- lines do, or none, so it is matched by its VPC too.
  SELECT via.*, coalesce(heard.nat, heard_in.nat, CASE WHEN via.regional AND (heard_any.blind OR via.vpc IS NULL) THEN heard_any.nat END) AS heard_as
  FROM via LEFT JOIN heard ON heard.nat = via.nat
           LEFT JOIN heard_in ON via.regional AND heard_in.vpc = via.vpc
           CROSS JOIN heard_any
), kept AS (
  SELECT nat, regional, hour, region, az, flows, bytes, crossed, 0 AS sent, 0 AS back, true AS own, false AS named, false AS unnamed FROM own
  UNION ALL
  SELECT nat, regional, hour, region, az, flows, bytes, crossed, CASE WHEN dir = 'egress' THEN bytes ELSE 0 END, CASE WHEN dir = 'ingress' THEN bytes ELSE 0 END,
         false, NOT unnamed, unnamed
  FROM matched WHERE heard_as IS NULL
  UNION ALL
  SELECT heard_as, regional, hour, region, az, 0, 0, 0, 0, 0, false, NOT unnamed AND heard_as = nat, false FROM matched WHERE heard_as IS NOT NULL
), whole AS (
  SELECT nat, bool_or(regional) AS regional, coalesce(NULLIF(count(DISTINCT az) FILTER (WHERE own), 0), count(DISTINCT az)) AS zones,
         bool_or(own AND flows > 0) AS own, bool_or(named) AS named,
         bool_or(unnamed) AS unnamed, sum(sent)::BIGINT AS sent, sum(back)::BIGINT AS back
  FROM kept GROUP BY nat
), checks AS (
  SELECT coalesce(bool_or(az IS NOT NULL AND hop_az IS NOT NULL), false) AS zoned, coalesce(bool_or(dir IS NOT NULL), false) AS directed,
         coalesce(sum(missed), 0)::BIGINT AS missed
  FROM lines
)
SELECT kept.nat, whole.regional, whole.zones, whole.own, whole.named, whole.unnamed, whole.sent, whole.back,
       checks.zoned, checks.directed, checks.missed,
       mode(kept.region ORDER BY kept.region), kept.hour, sum(kept.bytes)::BIGINT, sum(kept.crossed)::BIGINT, sum(kept.flows)::BIGINT
FROM kept JOIN whole ON whole.nat = kept.nat CROSS JOIN checks
GROUP BY ALL
ORDER BY 1, kept.hour`

// natBack is what came back through NAT gateways when the flow log doesn't
// name them as where it came from: from the addresses an interface sent to
// through one, which answer by the same way.
const natBack = `WITH sent AS (
  SELECT interface_id AS eni, dstaddr AS remote, next_hop_interface_id AS hop, next_hop_interface_type = 'regional_nat_gateway' AS regional,
         next_hop_az_id AS hop_az, next_hop_vpc_id AS hop_vpc, sum(bytes) AS b
  FROM {t}
  WHERE {where} AND action = 'ACCEPT' AND next_hop_interface_type IN ` + natKinds + ` AND interface_id IS NOT NULL
  GROUP BY ALL
), pairs AS (
  SELECT eni, remote, arg_max({name}, b) AS nat, arg_max(hop_az, b) AS hop_az FROM sent GROUP BY ALL
)
SELECT pairs.nat, time_bucket(INTERVAL 1 HOUR, f.time) AS hour, sum(f.bytes)::BIGINT,
       coalesce(sum(f.bytes) FILTER (WHERE f.az_id <> pairs.hop_az AND coalesce(f.interface_type, '') NOT IN ('transit_gateway', 'vpc_endpoint')), 0)::BIGINT,
       count(*)
FROM (
  SELECT time, interface_id, srcaddr, az_id, interface_type, coalesce(bytes, 0) AS bytes
  FROM {t}
  WHERE {where} AND action = 'ACCEPT' AND next_hop_interface_type IS NULL AND coalesce(flow_direction, 'ingress') = 'ingress'
) AS f JOIN pairs ON pairs.eni = f.interface_id AND pairs.remote = f.srcaddr
GROUP BY ALL
ORDER BY 1, 2`

// natHour is what a NAT gateway carried in an hour.
type natHour struct {
	hour                  time.Time
	bytes, crossed, flows int64
}

type natGateway struct {
	name                string
	regional            bool
	zones               int64
	own, named, unnamed bool
	sent, back          int64 // when behind it alone says: which way it went
	regions             map[string]int64
	hours               []natHour
	answers             int64 // came back, by its address
}

// natCost fills c in for a VPC flow log table: each NAT gateway the logs
// show by the hour, the GB it processed, and those from other zones.
func (e *Engine) natCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	in := strings.NewReplacer("{t}", sc.tbl.name, "{where}", where, "{name}",
		natNamed("regional", "hop", "hop_az", "hop_vpc"))
	rows, err := e.db.QueryContext(ctx, in.Replace(natQuery), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var gateways []*natGateway
	by := map[string]*natGateway{}
	zoned, directed, missed := true, true, int64(0)
	for rows.Next() {
		var g natGateway
		var region *string
		var h natHour
		if err := rows.Scan(&g.name, &g.regional, &g.zones, &g.own, &g.named, &g.unnamed, &g.sent, &g.back, &zoned, &directed, &missed,
			&region, &h.hour, &h.bytes, &h.crossed, &h.flows); err != nil {
			return err
		}
		have := by[g.name]
		if have == nil {
			g.regions = map[string]int64{}
			have = &g
			by[g.name] = have
			gateways = append(gateways, have)
		}
		if region != nil {
			have.regions[*region]++
		}
		have.hours = append(have.hours, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// AWS says where returning traffic came from too, but for some services;
	// without that, it is found by its address.
	for _, g := range gateways {
		if !g.own && g.back == 0 {
			if err := e.natAnswers(ctx, in.Replace(natBack), append(append(sqlArgs{}, args...), args...), by); err != nil {
				return err
			}
			break
		}
	}

	price := &regionPricer[NATPrice]{list: natPrices}
	if p := e.opts.CostPrices; p != nil {
		price.override = p.NAT
	}
	hours := newCostHours(sc.from, sc.to)
	var own, answered, oneWay []string
	var behind, regional, unnamed, crossed, untold bool
	for _, g := range gateways {
		// A next hop filter picks a gateway, or a kind of them.
		if v := sc.filter.NextHop; v != "" && v != g.name && v != map[bool]string{true: "regional_nat_gateway", false: "nat_gateway"}[g.regional] {
			continue
		}
		p, region := price.at(mostOf(g.regions))
		it := CostItem{Name: g.name, Region: region, Units: 1, Hours: c.Hours, Regional: g.regional, NextHop: g.named}
		if g.regional {
			it.Units, regional = max(g.zones, 1), true
		}
		it.HourCost = hours.standing(float64(it.Units) * p.Hour)
		for _, h := range g.hours {
			it.Requests += h.flows
			it.Bytes += h.bytes
			it.CrossBytes += h.crossed
			hours.add(h.hour, float64(h.bytes)/gib*p.GB+float64(h.crossed)/gib*2*p.Cross)
		}
		it.DataCost = float64(it.Bytes) / gib * p.GB
		it.CrossCost = float64(it.CrossBytes) / gib * 2 * p.Cross
		it.Total = it.HourCost + it.DataCost + it.CrossCost
		c.Items = append(c.Items, it)
		crossed = crossed || it.CrossBytes > 0
		unnamed = unnamed || g.unnamed
		switch {
		case g.own:
			own = append(own, g.name)
		case g.answers > 0:
			answered = append(answered, g.name)
		case g.sent > 0 && g.back == 0:
			oneWay = append(oneWay, g.name)
		case !directed:
			untold = true
		}
		behind = behind || !g.own
	}
	c.Series = hours.series()
	c.Prices = listPrices("NAT gateway", "--nat-price")
	if p := price.override; p != nil {
		c.Prices = fmt.Sprintf("--nat-price: $%s an hour, $%s a GB, and $%s a GB each way between Availability Zones", priceText(p.Hour), priceText(p.GB), priceText(p.Cross))
	}
	if len(c.Items) == 0 {
		c.Assumptions = []string{"A VPC flow log says what is a NAT gateway with the field interface-type or next-hop-interface-type (version 11), or resource-id for a regional one (version 9). Without them, or with no traffic to one, there is nothing to estimate."}
		return nil
	}
	hourly := "A NAT gateway is billed for each hour it is there, and for each GB it processes, both ways."
	if regional {
		hourly += " A regional one is billed for the hours of each Availability Zone it is in: here, each one the logs show it in, one at least."
	}
	c.Assumptions = []string{hourly + " The gateways are those the logs show: one with no traffic in the range costs the same, but isn't seen."}
	if len(own) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("The GB of %s are what its own interface sent on, to the internet and back.", listed(own)))
	}
	if behind {
		n := "The GB"
		if len(own) > 0 {
			n += " of the others"
		}
		c.Assumptions = append(c.Assumptions, n+" are those the interfaces behind the gateway sent to it and got back. What reaches it from an interface the flow log doesn't cover isn't counted.")
	}
	if len(answered) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("The flow log doesn't say what came back through %s, so that is taken to be what came from the addresses each interface sent to through it.", listed(answered)))
	}
	if len(oneWay) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("The logs show nothing coming back through %s, only what was sent. What came back is billed the same, so the bill is likely much higher.", listed(oneWay)))
	}
	if untold {
		c.Assumptions = append(c.Assumptions, "The flow log has no flow-direction field, so whether what came back through a gateway is in it can't be told.")
	}
	if unnamed {
		c.Assumptions = append(c.Assumptions, "The flow log doesn't have every gateway's ID (next-hop-interface-id), so those are told apart by Availability Zone or VPC: two in one count as one.")
	}
	switch {
	case !zoned:
		c.Assumptions = append(c.Assumptions, "What crossed into another Availability Zone to get to a gateway isn't counted: that takes the fields az-id and next-hop-az-id.")
	case crossed:
		c.Assumptions = append(c.Assumptions, "A GB between a gateway and an interface in another Availability Zone is taken to be charged for on both sides, so twice, as data between instances there is. To and from a transit gateway or an interface endpoint it isn't.")
	}
	c.Assumptions = append(c.Assumptions, hoursNote)
	if missed > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s of the flow log say that some flows weren't recorded (SKIPDATA): their GB aren't counted.", plural(missed, "line")))
	}
	c.Assumptions = append(c.Assumptions,
		"With two flow logs of the same interfaces, each flow is in the logs twice: pick one with the flow log filter.",
		"Not counted: data out to the internet, the gateways' public IPv4 addresses, and provisioned bandwidth.")
	c.Assumptions = append(c.Assumptions, price.notes("NAT gateway")...)
	return nil
}

// natAnswers adds what came back to the gateways that the logs show
// nothing coming back from.
func (e *Engine) natAnswers(ctx context.Context, q string, args sqlArgs, by map[string]*natGateway) error {
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var h natHour
		if err := rows.Scan(&name, &h.hour, &h.bytes, &h.crossed, &h.flows); err != nil {
			return err
		}
		if g := by[name]; g != nil && !g.own && g.back == 0 {
			g.hours = append(g.hours, h)
			g.answers += h.bytes
		}
	}
	return rows.Err()
}
