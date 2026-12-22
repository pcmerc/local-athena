package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// API Gateway bills each request to a REST or HTTP API, and each message
// to a WebSocket API, by the million, at a price that falls in tiers with
// the month's count in a region. An API's kind comes from what its access
// logs log: a WebSocket API's event type or connection ID, an HTTP API's
// route key ("GET /items", "$default"), a REST API's resource path
// ("/items/{id}"). An API whose logs say none of these is priced as REST,
// the costliest, and the estimate says so.

// apigwField is a field of an entry's record, NULL when not logged or
// logged empty ("-").
func apigwField(names ...string) string {
	s := "NULLIF(coalesce("
	for i, n := range names {
		if i > 0 {
			s += ", "
		}
		s += "record->>'" + n + "'"
	}
	return s + "), '-')"
}

var (
	apigwRouteKey = apigwField("routeKey", "route_key")
	apigwRawRoute = apigwField("resourcePath", "resource_path", "routeKey", "route_key", "resource")
	apigwEvent    = "upper(" + apigwField("eventType", "event_type") + ")"
	// apigwKind is the kind of API an entry says it came to, or NULL.
	apigwKind = `CASE
         WHEN ` + apigwField("eventType", "event_type", "connectionId", "connection_id") + ` IS NOT NULL
           OR ` + apigwRawRoute + ` IN ('$connect', '$disconnect') THEN 'websocket'
         WHEN ` + apigwRouteKey + ` IS NOT NULL OR regexp_matches(` + apigwRawRoute + `, '^([A-Z]+ /|\$default$)') THEN 'http'
         WHEN starts_with(` + apigwRawRoute + `, '/') THEN 'rest'
       END`
	// apigwMessage: an entry that is a WebSocket message, not a connect
	// or a disconnect.
	apigwMessage = "coalesce(" + apigwEvent + ", 'MESSAGE') = 'MESSAGE' AND coalesce(" + apigwRawRoute + ", '') NOT IN ('$connect', '$disconnect')"
	// apigwRegion is the region an entry's API is in: from its
	// execute-api domain name, or the CloudWatch log group it came from.
	apigwRegion = `coalesce(NULLIF(regexp_extract(domain_name, '\.execute-api\.([a-z]{2}(-[a-z]+)+-[0-9]+)\.amazonaws\.com', 1), ''),
                  NULLIF(regexp_extract(source_file, '^cloudwatch://[^/]*/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), ''))`
)

// apigwNames are the kinds of API as an estimate names them.
var apigwNames = map[string]string{"rest": "REST", "http": "HTTP", "websocket": "WebSocket"}

// apigwCount is an API's entries: all of them, those that are WebSocket
// messages, and those refused with 401, 403 or 429.
type apigwCount struct{ requests, messages, refused int64 }

func (a *apigwCount) add(b apigwCount) {
	a.requests += b.requests
	a.messages += b.messages
	a.refused += b.refused
}

// billed is what of a is billed for an API of kind: its messages for a
// WebSocket API, else its requests.
func (a apigwCount) billed(kind string) int64 {
	if kind == "websocket" {
		return a.messages
	}
	return a.requests
}

// apigwCost fills c in for an API Gateway table.
func (e *Engine) apigwCost(ctx context.Context, c *Cost, sc *costTarget, where string, args sqlArgs) error {
	q := fmt.Sprintf(`SELECT coalesce(CAST(%[3]s AS VARCHAR), '') AS api, %[4]s AS api_kind, %[5]s AS region,
       time_bucket(INTERVAL 1 HOUR, time) AS hour,
       count(*) AS requests,
       count(*) FILTER (WHERE %[6]s) AS messages,
       count(*) FILTER (WHERE status IN (401, 403, 429)) AS refused
FROM %[1]s
WHERE %[2]s
GROUP BY ALL`, sc.tbl.name, where, sc.spec.Group, apigwKind, apigwRegion, apigwMessage)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type api struct {
		kinds, regions map[string]int64
		total          apigwCount
		hours          map[int64]*apigwCount
	}
	apis := map[string]*api{}
	for rows.Next() {
		var name string
		var kind, region *string
		var hour time.Time
		var n apigwCount
		if err := rows.Scan(&name, &kind, &region, &hour, &n.requests, &n.messages, &n.refused); err != nil {
			return err
		}
		a := apis[name]
		if a == nil {
			a = &api{kinds: map[string]int64{}, regions: map[string]int64{}, hours: map[int64]*apigwCount{}}
			apis[name] = a
		}
		if kind != nil {
			a.kinds[*kind] += n.requests
		}
		if region != nil {
			a.regions[*region] += n.requests
		}
		a.total.add(n)
		h := a.hours[hour.Unix()]
		if h == nil {
			h = &apigwCount{}
			a.hours[hour.Unix()] = h
		}
		h.add(n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var override *APIGWPrice
	if e.opts.CostPrices != nil {
		override = e.opts.CostPrices.APIGW
	}
	names := make([]string, 0, len(apis))
	for n := range apis {
		names = append(names, n)
	}
	sort.Strings(names)
	// Each API's kind, region and price; then the month's count of each
	// kind in each region, for its tier.
	type priced struct {
		kind, region, priceRegion string
		guessed                   bool
	}
	info := map[string]priced{}
	month := map[[2]string]float64{} // kind, price region: millions a month
	var guessedKind []string
	guessedRegion, unpriced := false, map[string]bool{}
	var refused int64
	kindsSeen := map[string]bool{}
	for _, n := range names {
		a := apis[n]
		p := priced{kind: mostOf(a.kinds), region: mostOf(a.regions)}
		if p.kind == "" {
			p.kind, p.guessed = "rest", true
			guessedKind = append(guessedKind, n)
		}
		kindsSeen[p.kind] = true
		if p.region == "" {
			p.region, guessedRegion = albDefaultRegion, true
		}
		p.priceRegion = p.region
		if pr, ok := apigwPrices[p.region]; override == nil && (!ok || len(pr.tiers(p.kind)) == 0) {
			p.priceRegion, unpriced[p.region] = albDefaultRegion, true
		}
		info[n] = p
		refused += a.total.refused
		if c.Hours > 0 {
			month[[2]string{p.kind, p.priceRegion}] += float64(a.total.billed(p.kind)) / 1e6 * monthHrs / c.Hours
		}
	}
	price := func(region string) *APIGWPrice {
		if override != nil {
			return override
		}
		p := apigwPrices[region]
		return &p
	}
	span := rangeHours(sc.from, sc.to)
	idx := map[int64]int{}
	series := make([]float64, len(span))
	for i, hr := range span {
		idx[hr.Unix()] = i
	}
	for _, n := range names {
		a, p := apis[n], info[n]
		rate := perMillion(price(p.priceRegion).tiers(p.kind), month[[2]string{p.kind, p.priceRegion}])
		it := CostItem{Name: n, Region: p.region, Requests: a.total.requests, APIType: apigwNames[p.kind], KindGuessed: p.guessed,
			Billed: a.total.billed(p.kind), PerMillion: rate}
		it.RequestCost = float64(it.Billed) / 1e6 * rate
		it.Total = it.RequestCost
		for hr, h := range a.hours {
			if i, ok := idx[hr]; ok {
				series[i] += float64(h.billed(p.kind)) / 1e6 * rate
			}
		}
		c.Items = append(c.Items, it)
	}
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	if override != nil {
		c.Prices = fmt.Sprintf("--apigw-price: $%s a million REST API requests, $%s a million HTTP API requests and $%s a million WebSocket messages",
			priceText(override.REST[0].PerMillion), priceText(override.HTTP[0].PerMillion), priceText(override.Messages[0].PerMillion))
	} else {
		c.Prices = "AWS list prices of " + CostPricesAsOf + ", by each API's region (--apigw-price for your own)"
	}
	c.Assumptions = []string{
		"API Gateway bills each request to a REST or HTTP API, and each message to a WebSocket API, by the million, at a price that falls in tiers with the month's count in a region. " +
			"The tier is the one this range's rate would reach in a month, for the APIs of each kind in a region together, as if in one account.",
		"Each API's kind is read from what its logs log: a WebSocket API's eventType or connectionId, an HTTP API's routeKey (GET /items), a REST API's resourcePath (/items/{id}).",
	}
	if len(guessedKind) > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("The logs of %s don't say which kind of API %s: priced as REST, the costliest, so this may be high. "+
			"Log $context.resourcePath (REST) or $context.routeKey (HTTP and WebSocket) to tell.", listed(guessedKind), map[bool]string{true: "it is", false: "they are"}[len(guessedKind) == 1]))
	}
	if kindsSeen["http"] {
		c.Assumptions = append(c.Assumptions, "An HTTP API request is metered in 512 KB pieces; the logs don't give a request's size, so each counts once (low for requests over 512 KB).")
	}
	if kindsSeen["websocket"] {
		c.Assumptions = append(c.Assumptions, "A WebSocket message is metered in 32 KB pieces and counted here once. The messages are the MESSAGE events the logs show, not connects and disconnects; "+
			"messages sent to clients through the @connections API aren't in the access logs, so aren't counted, nor are connection minutes.")
	}
	if refused > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s of the requests were refused with 401, 403 or 429 (authorization failed, or throttled). They're counted, "+
			"though AWS may not bill those refused before reaching the integration, so this may be a little high.", commas(refused)))
	}
	c.Assumptions = append(c.Assumptions, "Requests only. Not counted: data transfer out (billed apart), the API cache's hours, the free tier, and what the integrations cost.")
	if guessedRegion {
		c.Assumptions = append(c.Assumptions, "The logs don't say every API's region (an execute-api domain name, or a CloudWatch log group, does): those are priced as "+albDefaultRegion+".")
	}
	if len(unpriced) > 0 {
		c.Assumptions = append(c.Assumptions, regionNotes(false, unpriced)...)
	}
	return nil
}

// mostOf is the key of m with the most, the first in order of a tie; ""
// for none.
func mostOf(m map[string]int64) string {
	best, n := "", int64(-1)
	for k, v := range m {
		if v > n || v == n && k < best {
			best, n = k, v
		}
	}
	return best
}

// listed is up to three names, and how many more.
func listed(names []string) string {
	shown := make([]string, 0, 3)
	for _, n := range names[:min(3, len(names))] {
		shown = append(shown, costName(n))
	}
	switch {
	case len(names) > 3:
		return strings.Join(shown, ", ") + fmt.Sprintf(" and %d more", len(names)-3)
	case len(names) > 1:
		return strings.Join(shown[:len(shown)-1], ", ") + " and " + shown[len(shown)-1]
	}
	return strings.Join(shown, "")
}
