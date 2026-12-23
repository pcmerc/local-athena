package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CloudWatch Logs bills each GB of events it takes in, at the region's
// price: for Lambda's logs and other vended ones, in tiers by the month's
// GB in a region. An event's size is counted as its message's own bytes.
//
// A Lambda function's log group is billed for its logs, and the function
// for its invocations: each is a REPORT line, one request, and its billed
// duration times the memory configured, in GB-seconds, in tiers by the
// month's in a region. So a function's log group is one item, of both.

// logsPrices are CloudWatch Logs' list prices by region, dollars a GB
// ingested in the Standard class, from the AWS Price List's
// AmazonCloudWatch offer: the usage type VendedLog-Bytes, in tiers up to
// 10, 30 and 50 TB a month and past them. The first tier's is also the
// price of custom logs (DataProcessing-Bytes), whatever their volume.
var logsPrices = logsByRegion(map[[4]float64]string{
	{0.678, 0.339, 0.136, 0.068}:     "af-south-1",
	{0.8, 0.39, 0.15, 0.08}:          "ap-east-1",
	{0.5, 0.25, 0.1, 0.05}:           "ap-east-2 ap-southeast-5 ap-southeast-6 ap-southeast-7 il-central-1 mx-central-1 us-east-1 us-east-2 us-west-2",
	{0.76, 0.38, 0.152, 0.076}:       "ap-northeast-1 ap-northeast-2 ap-northeast-3",
	{0.67, 0.335, 0.134, 0.067}:      "ap-south-1 ap-south-2 ap-southeast-2 ap-southeast-4 us-west-1",
	{0.7, 0.35, 0.14, 0.07}:          "ap-southeast-1 ap-southeast-3",
	{0.55, 0.275, 0.11, 0.055}:       "ca-central-1 ca-west-1 sa-west-1",
	{0.63, 0.315, 0.126, 0.063}:      "eu-central-1",
	{0.69, 0.347, 0.139, 0.069}:      "eu-central-2",
	{0.54, 0.271, 0.108, 0.054}:      "eu-north-1",
	{0.6, 0.3, 0.12, 0.06}:           "eu-south-1",
	{0.57, 0.285, 0.114, 0.057}:      "eu-south-2 eu-west-1",
	{0.5985, 0.2993, 0.1197, 0.0599}: "eu-west-2 eu-west-3",
	{0.63, 0.314, 0.125, 0.063}:      "me-central-1 me-south-1",
	{0.9, 0.45, 0.18, 0.09}:          "sa-east-1",
	{0.675, 0.338, 0.135, 0.068}:     "us-gov-east-1 us-gov-west-1",
})

func logsByRegion(prices map[[4]float64]string) map[string][]CFTier {
	m := map[string][]CFTier{}
	for p, regions := range prices {
		for _, r := range strings.Fields(regions) {
			m[r] = []CFTier{{UpTo: 10 * 1024, PerGB: p[0]}, {UpTo: 30 * 1024, PerGB: p[1]}, {UpTo: 50 * 1024, PerGB: p[2]}, {PerGB: p[3]}}
		}
	}
	return m
}

// LambdaPrice is what Lambda costs in a region: a million requests, and a
// GB-second of an x86 function, in tiers by the month's.
type LambdaPrice struct {
	Requests float64      `json:"requests"`
	GBSecond []LambdaTier `json:"gb_second"`
}

// LambdaTier is a price a GB-second for a month's count up to UpTo million
// (0: no end).
type LambdaTier struct {
	UpTo  float64 `json:"up_to_millions,omitempty"`
	Price float64 `json:"price"`
}

// lambdaPrices are Lambda's list prices by region, from the AWS Price
// List's AWSLambda offer: a million requests (Request), and a million
// GB-seconds (Lambda-GB-Second) up to 6 and 15 billion a month and past
// them.
var lambdaPrices = lambdaByRegion(map[[4]float64]string{
	{0.2, 16.6667, 15, 13.3334}: "ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 " +
		"ca-central-1 ca-west-1 eu-central-1 eu-north-1 eu-south-2 eu-west-1 eu-west-2 eu-west-3 sa-east-1 us-east-1 us-east-2 us-gov-east-1 us-gov-west-1 us-west-1 us-west-2",
	{0.27, 22.1, 19.89, 17.68}:        "af-south-1",
	{0.28, 22.92, 20.62, 18.33}:       "ap-east-1",
	{0.18, 15, 13.5, 12}:              "ap-east-2 ap-southeast-5 ap-southeast-7",
	{0.21, 17.5, 15.75, 14.0001}:      "ap-southeast-6 il-central-1",
	{0.22, 18.3334, 16.5, 14.6667}:    "eu-central-2 sa-west-1",
	{0.23, 19.5172, 17.5655, 15.6138}: "eu-south-1",
	{0.25, 20.6667, 18.591, 16.5334}:  "me-central-1 me-south-1",
	{0.21, 17.5, 15.75, 14}:           "mx-central-1",
})

func lambdaByRegion(prices map[[4]float64]string) map[string]LambdaPrice {
	m := map[string]LambdaPrice{}
	for p, regions := range prices {
		for _, r := range strings.Fields(regions) {
			m[r] = LambdaPrice{Requests: p[0], GBSecond: []LambdaTier{{UpTo: 6000, Price: p[1] / 1e6}, {UpTo: 15000, Price: p[2] / 1e6}, {Price: p[3] / 1e6}}}
		}
	}
	return m
}

// perGBSecond is what a GB-second costs, on average, in a month of month
// million.
func (p LambdaPrice) perGBSecond(month float64) float64 {
	tiers := make([]APIGWTier, len(p.GBSecond))
	for i, t := range p.GBSecond {
		tiers[i] = APIGWTier{UpTo: t.UpTo, PerMillion: t.Price}
	}
	return perMillion(tiers, month)
}

const (
	// logsEventBytes is what an event counts for beside its message in the
	// size of the PutLogEvents request that sends it.
	logsEventBytes = 26
	// cwRegion is where a log group is: from the name of the group its
	// events were pulled from.
	cwRegion = `NULLIF(regexp_extract(source_file, '^cloudwatch://[^/]*/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), '')`
)

// vendedGroup: a log group whose events are vended logs, priced in tiers.
func vendedGroup(name string) bool {
	return strings.HasPrefix(name, "/aws/lambda/") || strings.HasPrefix(name, "/aws/vendedlogs/")
}

// cwCost fills c in for a CloudWatch Logs table: each log group's events,
// and the Lambda function's invocations when it is one's.
func (e *Engine) cwCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`SELECT coalesce(log_group, ''), %[3]s AS region, time_bucket(INTERVAL 1 HOUR, time) AS hour,
       count(*), coalesce(sum(strlen(message)), 0)::BIGINT,
       count(*) FILTER (WHERE %[4]s),
       coalesce(sum(billed_duration_ms / 1000 * memory_size_mb / 1024) FILTER (WHERE %[4]s), 0)::DOUBLE,
       count(*) FILTER (WHERE %[4]s AND (billed_duration_ms IS NULL OR memory_size_mb IS NULL))
FROM %[1]s
WHERE %[2]s
GROUP BY ALL`, sc.tbl.name, where, cwRegion, cwReport)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type hourly struct {
		events, bytes, invocations, unsized int64
		gbs                                 float64
	}
	add := func(a *hourly, b hourly) {
		a.events += b.events
		a.bytes += b.bytes
		a.invocations += b.invocations
		a.unsized += b.unsized
		a.gbs += b.gbs
	}
	type logGroup struct {
		regions map[string]int64
		total   hourly
		hours   map[int64]hourly
	}
	groups := map[string]*logGroup{}
	for rows.Next() {
		var name string
		var region *string
		var hour time.Time
		var h hourly
		if err := rows.Scan(&name, &region, &hour, &h.events, &h.bytes, &h.invocations, &h.gbs, &h.unsized); err != nil {
			return err
		}
		g := groups[name]
		if g == nil {
			g = &logGroup{regions: map[string]int64{}, hours: map[int64]hourly{}}
			groups[name] = g
		}
		if region != nil {
			g.regions[*region] += h.events
		}
		add(&g.total, h)
		sum := g.hours[hour.Unix()]
		add(&sum, h)
		g.hours[hour.Unix()] = sum
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var logsOver *float64
	var lambdaOver *LambdaPrice
	if p := e.opts.CostPrices; p != nil {
		logsOver, lambdaOver = p.Logs, p.Lambda
	}
	guessed, unpriced := false, map[string]bool{}
	logsTiers := func(region string) []CFTier {
		if logsOver != nil {
			return []CFTier{{PerGB: *logsOver}}
		}
		if t, ok := logsPrices[region]; ok {
			return t
		}
		unpriced[region] = true
		return logsPrices[albDefaultRegion]
	}
	lambda := func(region string) LambdaPrice {
		if lambdaOver != nil {
			return *lambdaOver
		}
		if p, ok := lambdaPrices[region]; ok {
			return p
		}
		unpriced[region] = true
		return lambdaPrices[albDefaultRegion]
	}
	// The month's GB of vended logs and millions of GB-seconds in each
	// region, for their tiers.
	names := sortedKeys(groups)
	regions := map[string]string{}
	monthGB, monthGBs := map[string]float64{}, map[string]float64{}
	for _, n := range names {
		g := groups[n]
		r := mostOf(g.regions)
		if r == "" {
			r, guessed = albDefaultRegion, true
		}
		regions[n] = r
		if c.Hours > 0 {
			if vendedGroup(n) {
				monthGB[r] += float64(g.total.bytes) / gib * monthHrs / c.Hours
			}
			monthGBs[r] += g.total.gbs / 1e6 * monthHrs / c.Hours
		}
	}
	span := rangeHours(sc.from, sc.to)
	series := make([]float64, len(span))
	idx := map[int64]int{}
	for i, hr := range span {
		idx[hr.Unix()] = i
	}
	var all hourly
	var logsCost, overhead float64
	var silent []string // Lambda groups with no REPORT line
	for _, n := range names {
		g, r := groups[n], regions[n]
		tiers := logsTiers(r)
		perGB := tiers[0].PerGB
		if vendedGroup(n) {
			perGB = tieredPerGB(tiers, monthGB[r])
		}
		it := CostItem{Name: n, Region: r, Events: g.total.events, Bytes: g.total.bytes, Invocations: g.total.invocations, GBSeconds: g.total.gbs}
		it.LogCost = float64(g.total.bytes) / gib * perGB
		var perRequest, perGBs float64
		if g.total.invocations > 0 {
			p := lambda(r)
			perRequest, perGBs = p.Requests/1e6, p.perGBSecond(monthGBs[r])
			it.RequestCost = float64(g.total.invocations) * perRequest
			it.ComputeCost = g.total.gbs * perGBs
		} else if strings.HasPrefix(n, "/aws/lambda/") {
			silent = append(silent, n)
		}
		it.Total = it.LogCost + it.RequestCost + it.ComputeCost
		for hr, h := range g.hours {
			if i, ok := idx[hr]; ok {
				series[i] += float64(h.bytes)/gib*perGB + float64(h.invocations)*perRequest + h.gbs*perGBs
			}
		}
		add(&all, g.total)
		logsCost += it.LogCost
		overhead += float64(g.total.events*logsEventBytes) / gib * perGB
		c.Items = append(c.Items, it)
	}
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	c.Prices = cwPrices(logsOver, lambdaOver)
	c.Assumptions = []string{
		"CloudWatch Logs bills each GB of events it takes in, here the size of the messages themselves, at the Standard class's price in the log group's region. " +
			"A log group of the Infrequent Access class costs about half that; the logs don't say which class one is.",
	}
	if overhead > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("Each event also counts %d bytes toward the size of the request that sends it. If those are billed too, the logs came to %s, not %s.",
			logsEventBytes, Dollars(logsCost+overhead), Dollars(logsCost)))
	}
	c.Assumptions = append(c.Assumptions, "Lambda's logs, and those of groups under /aws/vendedlogs/, are priced in tiers by the GB a month in a region: here, what this range's rate would reach, for these groups alone.")
	if all.invocations > 0 {
		c.Assumptions = append(c.Assumptions, "A Lambda function's log group is charged with the function too: each REPORT line is one request, and its billed duration times the function's memory, in GB-seconds. "+
			"They're at the price of x86 functions on demand; one on Arm costs about 20% less a GB-second, and the logs don't say which a function is.")
	}
	if all.unsized > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s don't give a billed duration and memory: only their requests are counted.", plural(all.unsized, "REPORT line")))
	}
	if len(silent) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("There are no REPORT lines in the logs of %s, so what running %s cost isn't counted.", listed(silent), isAre(int64(len(silent)), "it", "them")))
	}
	not := "Not counted: keeping the logs (by the GB a month, compressed), queries, metric filters and alarms, the free tier"
	if all.invocations > 0 {
		not += ", provisioned concurrency, ephemeral storage over 512 MB and streamed responses"
	}
	c.Assumptions = append(c.Assumptions, not+". Log groups whose events are of another kind local-athena knows (VPC flow logs, API Gateway access logs) are in tables of their own, and aren't here.")
	if guessed {
		c.Assumptions = append(c.Assumptions, "The logs don't give every log group's region (those pulled from CloudWatch do): those are priced as "+albDefaultRegion+".")
	}
	c.Assumptions = append(c.Assumptions, regionNotes(false, unpriced)...)
	return nil
}

// cwPrices says where a CloudWatch estimate's prices came from.
func cwPrices(logs *float64, lambda *LambdaPrice) string {
	var own []string
	if logs != nil {
		own = append(own, fmt.Sprintf("--logs-price: $%s a GB of logs", priceText(*logs)))
	}
	if lambda != nil {
		own = append(own, fmt.Sprintf("--lambda-price: $%s a million requests and $%s a GB-second", priceText(lambda.Requests),
			strconv.FormatFloat(lambda.GBSecond[0].Price, 'f', -1, 64)))
	}
	list := "AWS list prices of " + CostPricesAsOf
	switch len(own) {
	case 0:
		return list + ", by each log group's region (--logs-price and --lambda-price for your own)"
	case 1:
		return own[0] + "; " + list + " for the rest"
	}
	return strings.Join(own, "; ")
}
