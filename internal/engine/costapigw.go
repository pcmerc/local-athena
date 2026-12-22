package engine

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// API Gateway bills each request to a REST or HTTP API, and each message
// to a WebSocket API, by the million, at a price that falls in tiers with
// the month's count in a region; a WebSocket API's connection minutes by
// the million; and the data its responses send out, at the region's
// internet data-out price. An API's kind comes from what its access logs
// log: a WebSocket API's event type or connection ID, an HTTP API's route
// key ("GET /items", "$default"), a REST API's resource path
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
	// apigwConn is a WebSocket entry's connection; apigwOpens and
	// apigwCloses: whether it is the connect or the disconnect.
	apigwConn   = apigwField("connectionId", "connection_id")
	apigwOpens  = "(" + apigwEvent + " = 'CONNECT' OR " + apigwRawRoute + " = '$connect')"
	apigwCloses = "(" + apigwEvent + " = 'DISCONNECT' OR " + apigwRawRoute + " = '$disconnect')"
	// apigwPrivate: a call to a private API through its VPC endpoint's own
	// name, whose data out isn't billed as data out.
	apigwPrivate = "coalesce(lower(domain_name) LIKE '%.vpce.amazonaws.com', false)"
	// apigwRegion is the region an entry's API is in: from its
	// execute-api domain name, or the CloudWatch log group it came from.
	apigwRegion = `coalesce(NULLIF(regexp_extract(domain_name, '\.execute-api\.([a-z]{2}(-[a-z]+)+-[0-9]+)\.(vpce\.)?amazonaws\.com', 1), ''),
                  NULLIF(regexp_extract(source_file, '^cloudwatch://[^/]*/([a-z]{2}(-[a-z]+)+-[0-9]+)/', 1), ''))`
)

// apigwNames are the kinds of API as an estimate names them.
var apigwNames = map[string]string{"rest": "REST", "http": "HTTP", "websocket": "WebSocket"}

// apigwCount is an API's entries: all of them, those that are WebSocket
// messages, and those refused with 401, 403 or 429; the bytes of their
// responses, to the internet and to a VPC endpoint, and how many entries
// give a response's size.
type apigwCount struct{ requests, messages, refused, bytes, privBytes, sized int64 }

func (a *apigwCount) add(b apigwCount) {
	a.requests += b.requests
	a.messages += b.messages
	a.refused += b.refused
	a.bytes += b.bytes
	a.privBytes += b.privBytes
	a.sized += b.sized
}

// apigwMaxConn is the longest API Gateway keeps a WebSocket connection
// open, in seconds.
const apigwMaxConn = 2 * 60 * 60

// apigwConns is an API's WebSocket connections that ended in an hour: how
// many, their seconds open, and how many had no connect in the range, no
// disconnect, neither (only messages), or were cut at apigwMaxConn.
type apigwConns struct {
	conns                          int64
	seconds                        float64
	noOpen, noClose, neither, long int64
}

func (a *apigwConns) add(b apigwConns) {
	a.conns += b.conns
	a.seconds += b.seconds
	a.noOpen += b.noOpen
	a.noClose += b.noClose
	a.neither += b.neither
	a.long += b.long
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
       count(*) FILTER (WHERE status IN (401, 403, 429)) AS refused,
       coalesce(sum(response_length) FILTER (WHERE NOT %[7]s), 0) AS bytes,
       coalesce(sum(response_length) FILTER (WHERE %[7]s), 0) AS priv_bytes,
       count(response_length) AS sized
FROM %[1]s
WHERE %[2]s
GROUP BY ALL`, sc.tbl.name, where, sc.spec.Group, apigwKind, apigwRegion, apigwMessage, apigwPrivate)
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
		if err := rows.Scan(&name, &kind, &region, &hour, &n.requests, &n.messages, &n.refused, &n.bytes, &n.privBytes, &n.sized); err != nil {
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
	info := map[string]apigwPriced{}
	month := map[[2]string]float64{} // kind, price region: millions a month
	var guessedKind []string
	guessedRegion, unpriced := false, map[string]bool{}
	var refused int64
	kindsSeen := map[string]bool{}
	for _, n := range names {
		a := apis[n]
		p := apigwPriced{kind: mostOf(a.kinds), region: mostOf(a.regions)}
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
	// Data out: the region's tiers, by the month's GB of API Gateway's data
	// out there; a region with no price is priced as albDefaultRegion's.
	dataTiers := func(region string) ([]CFTier, string) {
		if override != nil && len(override.DataOut) > 0 {
			return override.DataOut, region
		}
		if t, ok := dataOutPrices[region]; ok {
			return t, region
		}
		unpriced[region] = true
		return dataOutPrices[albDefaultRegion], albDefaultRegion
	}
	monthGB := map[string]float64{}
	var bytes, privBytes, sized, requests int64
	for _, n := range names {
		a, p := apis[n], info[n]
		if _, r := dataTiers(p.region); c.Hours > 0 {
			monthGB[r] += float64(a.total.bytes) / gib * monthHrs / c.Hours
		}
		bytes += a.total.bytes
		privBytes += a.total.privBytes
		sized += a.total.sized
		requests += a.total.requests
	}
	conns, err := e.apigwConnections(ctx, sc, where, args, info)
	if err != nil {
		return err
	}
	span := rangeHours(sc.from, sc.to)
	idx := map[int64]int{}
	series := make([]float64, len(span))
	for i, hr := range span {
		idx[hr.Unix()] = i
	}
	var noIDs, noEvents []string
	var wsTotal apigwConns
	for _, n := range names {
		a, p := apis[n], info[n]
		rate := perMillion(price(p.priceRegion).tiers(p.kind), month[[2]string{p.kind, p.priceRegion}])
		tiers, dataRegion := dataTiers(p.region)
		perGB := tieredPerGB(tiers, monthGB[dataRegion])
		it := CostItem{Name: n, Region: p.region, Requests: a.total.requests, APIType: apigwNames[p.kind], KindGuessed: p.guessed,
			Billed: a.total.billed(p.kind), PerMillion: rate, Bytes: a.total.bytes}
		it.RequestCost = float64(it.Billed) / 1e6 * rate
		it.TransferCost = float64(it.Bytes) / gib * perGB
		for hr, h := range a.hours {
			if i, ok := idx[hr]; ok {
				series[i] += float64(h.billed(p.kind))/1e6*rate + float64(h.bytes)/gib*perGB
			}
		}
		if p.kind == "websocket" {
			minRate := apigwPrices[p.priceRegion].Minutes
			if override != nil && override.minutesGiven {
				minRate = override.Minutes
			}
			var all apigwConns
			for _, h := range conns[n] {
				all.add(*h)
			}
			switch {
			case all.conns == 0:
				noIDs = append(noIDs, n)
			case all.neither == all.conns:
				// Connection IDs but no connects or disconnects: how long
				// each was open can't be told.
				noEvents = append(noEvents, n)
			default:
				it.Connections = all.conns
				it.ConnMinutes = all.seconds / 60
				it.MinuteCost = it.ConnMinutes / 1e6 * minRate
				wsTotal.add(all)
				for hr, h := range conns[n] {
					if i, ok := idx[hr]; ok {
						series[i] += h.seconds / 60 / 1e6 * minRate
					}
				}
			}
		}
		it.Total = it.RequestCost + it.TransferCost + it.MinuteCost
		c.Items = append(c.Items, it)
	}
	for i, hr := range span {
		c.Series = append(c.Series, CostHour{Hour: hr.Format(time.RFC3339), Cost: series[i]})
	}
	if override != nil {
		c.Prices = fmt.Sprintf("--apigw-price: $%s a million REST API requests, $%s a million HTTP API requests and $%s a million WebSocket messages",
			priceText(override.REST[0].PerMillion), priceText(override.HTTP[0].PerMillion), priceText(override.Messages[0].PerMillion))
		if override.minutesGiven {
			c.Prices += fmt.Sprintf(", $%s a million connection minutes", priceText(override.Minutes))
		}
		if len(override.DataOut) > 0 {
			c.Prices += fmt.Sprintf(", $%s a GB of data out", priceText(override.DataOut[0].PerGB))
		}
		if !override.minutesGiven || len(override.DataOut) == 0 {
			c.Prices += "; AWS list prices of " + CostPricesAsOf + " for the rest"
		}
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
			"messages sent to clients through the @connections API aren't in the access logs, so aren't counted.")
		c.Assumptions = append(c.Assumptions, apigwConnNotes(wsTotal, noIDs, noEvents)...)
	}
	if refused > 0 {
		c.Assumptions = append(c.Assumptions, fmt.Sprintf("%s of the requests were refused with 401, 403 or 429 (authorization failed, or throttled). They're counted, "+
			"though AWS may not bill those refused before reaching the integration, so this may be a little high.", commas(refused)))
	}
	c.Assumptions = append(c.Assumptions, apigwDataNotes(requests, sized, bytes, privBytes)...)
	if guessedRegion {
		c.Assumptions = append(c.Assumptions, "The logs don't say every API's region (an execute-api domain name, or a CloudWatch log group, does): those are priced as "+albDefaultRegion+".")
	}
	if len(unpriced) > 0 {
		c.Assumptions = append(c.Assumptions, regionNotes(false, unpriced)...)
	}
	return nil
}

// apigwConnections is the WebSocket APIs' connections, by API and the hour
// each ended. A connection runs from its connect to its disconnect; one
// with no connect in the range from the API's first entry in it, one with
// no disconnect to its last; and none for more than apigwMaxConn.
func (e *Engine) apigwConnections(ctx context.Context, sc *costTarget, where string, args sqlArgs, info map[string]apigwPriced) (map[string]map[int64]*apigwConns, error) {
	out := map[string]map[int64]*apigwConns{}
	ws := false
	for _, p := range info {
		ws = ws || p.kind == "websocket"
	}
	if !ws {
		return out, nil
	}
	api := "coalesce(CAST(" + sc.spec.Group + " AS VARCHAR), '')"
	q := fmt.Sprintf(`WITH w AS (
  SELECT %[3]s AS api, %[4]s AS conn, time, %[5]s AS opens, %[6]s AS closes FROM %[1]s WHERE %[2]s
), b AS (
  SELECT api, min(time) AS lo, max(time) AS hi FROM w GROUP BY api
), c AS (
  SELECT api, conn, min(time) FILTER (WHERE opens) AS opened, max(time) FILTER (WHERE closes) AS closed
  FROM w WHERE conn IS NOT NULL GROUP BY api, conn
), d AS (
  SELECT c.api, opened, closed, coalesce(closed, hi) AS ended,
         epoch(coalesce(closed, hi)) - epoch(coalesce(opened, lo)) AS secs
  FROM c JOIN b USING (api)
)
SELECT api, time_bucket(INTERVAL 1 HOUR, ended) AS hour, count(*),
       coalesce(sum(least(greatest(secs, 0), %[7]d)), 0),
       count(*) FILTER (WHERE opened IS NULL), count(*) FILTER (WHERE closed IS NULL),
       count(*) FILTER (WHERE opened IS NULL AND closed IS NULL), count(*) FILTER (WHERE secs > %[7]d)
FROM d GROUP BY ALL`, sc.tbl.name, where, api, apigwConn, "coalesce("+apigwOpens+", false)", "coalesce("+apigwCloses+", false)", apigwMaxConn)
	rows, err := e.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var hour time.Time
		var n apigwConns
		if err := rows.Scan(&name, &hour, &n.conns, &n.seconds, &n.noOpen, &n.noClose, &n.neither, &n.long); err != nil {
			return nil, err
		}
		if out[name] == nil {
			out[name] = map[int64]*apigwConns{}
		}
		h := out[name][hour.Unix()]
		if h == nil {
			h = &apigwConns{}
			out[name][hour.Unix()] = h
		}
		h.add(n)
	}
	return out, rows.Err()
}

// apigwConnNotes say how connection minutes were counted, and what wasn't.
func apigwConnNotes(ws apigwConns, noIDs, noEvents []string) []string {
	var out []string
	if ws.conns > 0 {
		n := fmt.Sprintf("Connection minutes run from each connection's CONNECT to its DISCONNECT, to the second (AWS may round each up to a minute), at the region's price a million minutes. "+
			"%s came to %s.", plural(ws.conns, "connection"), plural(int64(math.Round(ws.seconds/60)), "minute"))
		var edges []string
		if ws.noOpen > 0 {
			edges = append(edges, fmt.Sprintf("%s opened before the range are counted from its first entry", commas(ws.noOpen)))
		}
		if ws.noClose > 0 {
			edges = append(edges, fmt.Sprintf("%s still open at its end to its last", commas(ws.noClose)))
		}
		if ws.long > 0 {
			edges = append(edges, fmt.Sprintf("%s are cut at 2 hours, the longest API Gateway keeps one open", commas(ws.long)))
		}
		if len(edges) > 0 {
			n += " Of them, " + strings.Join(edges, "; ") + "."
		}
		out = append(out, n)
	}
	if len(noIDs) > 0 {
		out = append(out, fmt.Sprintf("The logs of %s don't give connection IDs ($context.connectionId), so %s connection minutes aren't counted.",
			listed(noIDs), map[bool]string{true: "its", false: "their"}[len(noIDs) == 1]))
	}
	if len(noEvents) > 0 {
		out = append(out, fmt.Sprintf("The logs of %s don't show connects and disconnects ($context.eventType), so %s connection minutes aren't counted.",
			listed(noEvents), map[bool]string{true: "its", false: "their"}[len(noEvents) == 1]))
	}
	return out
}

// apigwDataNotes say how data out was counted, and what wasn't.
func apigwDataNotes(requests, sized, bytes, privBytes int64) []string {
	var out []string
	switch {
	case sized == 0:
		out = append(out, "The logs don't give response sizes ($context.responseLength), so data out isn't counted.")
	default:
		n := "Data out is the response bodies the logs give ($context.responseLength), at the region's internet data-out price, in tiers by this range's rate over a month of API Gateway's data out alone. " +
			"AWS's tiers add up an account's data out across its services, so at high volume this may be a little high; the headers of the responses aren't in their size, so it may be a little low."
		if sized < requests {
			n += fmt.Sprintf(" %s of the requests don't give a size, and their data out isn't counted.", commas(requests-sized))
			if requests-sized == 1 {
				n = strings.Replace(n, "of the requests don't give a size, and their", "of the requests doesn't give a size, and its", 1)
			}
		}
		out = append(out, n)
	}
	if privBytes > 0 {
		out = append(out, fmt.Sprintf("Responses of private APIs called by their VPC endpoint's name (….vpce.amazonaws.com) have no data-out charge, so their %s aren't counted (AWS PrivateLink bills the endpoint). "+
			"A private API called by private DNS looks public in the logs and is counted.", sizeText(privBytes)))
	}
	out = append(out, "Edge-optimized and regional APIs are priced alike, as the logs don't tell them apart. Not counted: data in (free), the first 100 GB of data out a month (free across an account), "+
		"the API cache's hours, the free tier, and what the integrations cost.")
	return out
}

// sizeText is bytes as MB, GB or TB.
func sizeText(b int64) string {
	f := float64(b)
	switch {
	case f >= 1<<40:
		return fmt.Sprintf("%.1f TB", f/(1<<40))
	case f >= 1<<30:
		return fmt.Sprintf("%.1f GB", f/(1<<30))
	}
	return fmt.Sprintf("%.1f MB", f/(1<<20))
}

// apigwPriced is how an API is priced: its kind, its region and the
// region whose prices it gets, and whether its kind was guessed.
type apigwPriced struct {
	kind, region, priceRegion string
	guessed                   bool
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
