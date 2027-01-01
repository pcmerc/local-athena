package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A rate limit for one page, such as a login or a search that bots hammer:
// from how often each address asked for it in the logs, a limit the normal
// ones stay under, and the rule for it, for AWS WAF or for what wrote the logs
// (rateproxy.go). It is for the bots that a rule on a fingerprint can't tell
// from people, as they drive a real browser. With AWS WAF's own logs it can
// count by fingerprint too (rateprint.go). AWS's rule only counts, as a bot's
// does (botrule.go): local-athena writes the text and changes nothing in AWS,
// or anywhere else.

const (
	rateWindow    = 300 // seconds, AWS's default
	rateLeast     = 10  // the lowest limit AWS takes, and...
	rateMost      = 2_000_000_000
	rateFew       = 50  // fewer normal addresses than this say little
	rateApartOver = 100 // requests in the window, and...
	rateApart     = 10  // ...as many times what the busy ones make: apart
	ratePages     = 10  // pages to choose from, of what flagged clients ask for
	rateTop       = 12  // addresses listed
	rateFile      = "local-athena-rate-rule.json"
	rateNames     = "local-athena-rate-" // the page, and the day
)

// RateWindows are the windows AWS WAF counts over, in seconds.
var RateWindows = []int{60, 120, 300, 600}

// RateLimitRequest is the dashboard's table and range, and the page, window
// and limit to try: none given, those that suit the logs. Of the filters it
// goes by the load balancer (or web ACL, or distribution) and the source: a
// rule has none of the others.
type RateLimitRequest struct {
	DashboardRequest
	Page   string `json:"page"`
	Window int    `json:"window"`
	Limit  int64  `json:"limit"`
	// By is what to count by, one of RateLimit's Bys: "", the address.
	By string `json:"by"`
	// For is what the rule is for, one of BlockFors: "", what wrote the logs
	// if it is one of those, and else AWS.
	For string `json:"for"`
}

// RateLimit is the limit, what it would have done, and the rule.
type RateLimit struct {
	Table string `json:"table"`
	From  string `json:"from"`
	To    string `json:"to"`
	// Pages are the ones to choose from: those that clients flagged as
	// suspicious ask for most first. Page is the one it is for, "" when
	// there is none.
	Pages []RatePage `json:"pages"`
	Page  string     `json:"page"`
	// Window is in seconds, one of Windows.
	Window  int   `json:"window"`
	Windows []int `json:"windows"`
	// Suggested is the limit worked out from the logs, 0 when no address
	// says what is normal; Limit, the one the figures are for.
	Suggested int64 `json:"suggested"`
	Limit     int64 `json:"limit"`
	// By is what the limit counts by, address or fingerprint, and Bys what
	// these logs have.
	By  string   `json:"by"`
	Bys []string `json:"bys"`
	// The addresses that asked for the page: those flagged, those known to
	// be good (the allowlist, crawlers), those that stand apart from the
	// rest by how often they did, and the rest, which are what is normal.
	// Counting by fingerprint, Apart are those not flagged that asked for it
	// while their fingerprint was in a burst, a bot's and people's alike.
	Flagged RateGroup `json:"flagged"`
	Known   RateGroup `json:"known_good"`
	Apart   RateGroup `json:"apart"`
	Normal  RateGroup `json:"normal"`
	// Top are the busiest.
	Top []RateClient `json:"top"`
	// Prints are the fingerprints over the limit and the busiest, where it
	// counts by those; Print, which kind, JA4 or JA3; NormalPrints, how many
	// of them clients that aren't flagged have; NoPrint, how many requests
	// had none, which the rule doesn't count. Minutes are those in which any
	// was over the limit, and People about how many requests of normal
	// visitors a burst would have had turned away with it.
	Prints       []RatePrint `json:"prints,omitempty"`
	Print        string      `json:"print,omitempty"`
	NormalPrints int64       `json:"normal_prints"`
	NoPrint      int64       `json:"no_print"`
	Minutes      int64       `json:"minutes"`
	People       int64       `json:"people"`
	// Where: the load balancers, distributions or web ACLs of the requests,
	// most first; WhereWhat says which of those.
	Where     []BotRuleACL `json:"where"`
	WhereWhat string       `json:"where_what"`
	// CDN is the percent of the requests that came through CloudFront's
	// addresses, where the logs are a load balancer's and those are known;
	// Private, of those from private addresses, such as a load balancer's in
	// front of it, where what wrote the logs isn't AWS's.
	CDN     int `json:"cdn_percent"`
	Private int `json:"private_percent"`
	// Stopped: the logs have only requests that were turned away.
	Stopped bool `json:"only_turned_away"`
	// Hours is how long the logs of the range are.
	Hours float64 `json:"hours"`
	// Name is the rule's, for the WAF board's rule filter; File, the rule;
	// NoFile, why there is none.
	Name   string         `json:"name"`
	File   *BlocklistFile `json:"file"`
	NoFile string         `json:"no_file,omitempty"`
	// Terraform is the same rule for a web ACL that Terraform has.
	Terraform *BlocklistFile `json:"terraform"`
	// For is what the rule is for, one of BlockFors, and Counter how that is
	// called. Counts: it only counts at first. Steps are what to do with it,
	// and Notes what to know first: AWS's are on the page.
	For     string      `json:"for"`
	Counter string      `json:"counter"`
	Counts  bool        `json:"only_counts"`
	Steps   []BlockStep `json:"steps"`
	Notes   []string    `json:"notes"`
	own     bool        // the logs are those of what it is for
}

// RatePage is a page a limit can be for, as the dashboard groups paths.
type RatePage struct {
	Page      string `json:"page"`
	Login     bool   `json:"login"`
	Requests  int64  `json:"requests"`
	Addresses int64  `json:"addresses"`
	// Those of flagged clients.
	FlaggedRequests  int64 `json:"flagged_requests"`
	FlaggedAddresses int64 `json:"flagged_addresses"`
}

// RateGroup is one kind of address: how many, their requests, and what the
// limit would have done to them.
type RateGroup struct {
	Addresses int64 `json:"addresses"`
	Requests  int64 `json:"requests"`
	// Busiest is the most requests one of them made in any window, and
	// Usual what all but one in a thousand stayed at or under.
	Busiest int64 `json:"busiest"`
	Usual   int64 `json:"usual"`
	// Over: how many went over the limit, and how many of their requests.
	Over         int64 `json:"over"`
	OverRequests int64 `json:"over_requests"`
}

// RateClient is one of the busiest addresses.
type RateClient struct {
	Client       string `json:"client"`
	Kind         string `json:"kind"` // flagged, known good, apart or ""
	Why          string `json:"why,omitempty"`
	Requests     int64  `json:"requests"`
	Busiest      int64  `json:"busiest"`
	OverRequests int64  `json:"over_requests"`
}

// rateKinds are the logs of what an AWS WAF web ACL can be in front of, or of
// what can limit by itself, with the client's address and every request in
// them: what their groups are.
var rateKinds = map[string]string{"alb": "load balancer", "cloudfront": "distribution", "waf": "web ACL",
	"web": "host", "haproxy": "frontend", "envoy": "host", "traefik": "host", "cloudflare": "host"}

// RateLimit works out a rate limit for a page.
func (e *Engine) RateLimit(ctx context.Context, req RateLimitRequest) (*RateLimit, error) {
	switch {
	case len(req.Page) > 4096:
		return nil, errors.New("that page's path is too long")
	case req.By != "" && req.By != rateByAddress && req.By != rateByPrint:
		return nil, errors.New("a limit counts by address or by fingerprint")
	}
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(sc.tbl.format.Name)
	what, ok := rateKinds[kind]
	if !ok {
		return nil, errors.New("a rate limit is worked out from the logs of an ALB, CloudFront, AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare, which name each address and have every request: pick one of those tables")
	}
	to, err := blockFor(req.For, forOf(sc.tbl))
	if err != nil {
		return nil, err
	}
	least := int64(1)
	if to == blockAWS {
		least = rateLeast
	}
	windows := RateWindowsOf(to)
	switch {
	case req.Window != 0 && !slices.Contains(windows, req.Window):
		var all []string
		for _, w := range windows {
			all = append(all, strconv.Itoa(w))
		}
		return nil, fmt.Errorf("a limit for %s counts over %s or %s seconds: pick one of those", rateBy(to), strings.Join(all[:len(all)-1], ", "), all[len(all)-1])
	case req.Limit != 0 && (req.Limit < least || req.Limit > rateMost):
		return nil, fmt.Errorf("%s takes a limit of %d requests to %s", rateBy(to), least, commas(rateMost))
	case req.By == rateByPrint && kind != "waf":
		return nil, errors.New("only AWS WAF's logs have the TLS fingerprints to count by: pick the WAF table")
	case req.By == rateByPrint && to != blockAWS:
		return nil, fmt.Errorf("a limit for %s counts by address: only AWS WAF's can count by TLS fingerprint", rateBy(to))
	}
	// Whose requests are known good can't be told with it unreadable.
	if _, err := e.allowList(); err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so what the limit would do to its addresses can't be told; fix it first: %w", err)
	}
	r := &RateLimit{Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339), Pages: []RatePage{}, Windows: windows,
		Window: req.Window, By: rateByAddress, Bys: []string{rateByAddress}, Top: []RateClient{}, Where: []BotRuleACL{}, WhereWhat: what,
		For: to, Counter: rateBy(to), Counts: true, Steps: []BlockStep{}, Notes: []string{}, own: blockedBy(sc.tbl) == to}
	if r.Window == 0 {
		if r.Window = rateWindow; to == blockCloudflare {
			r.Window = rateCloudflare
		}
	}
	if kind == "waf" && to == blockAWS {
		r.Bys = append(r.Bys, rateByPrint)
	}
	if req.By != "" {
		r.By = req.By
	}
	lo, hi := sc.from, sc.to
	if sc.dataFrom.After(lo) {
		lo = sc.dataFrom
	}
	if sc.dataTo.Before(hi) {
		hi = sc.dataTo
	}
	r.Hours = math.Round(10*max(0, hi.Sub(lo).Hours())) / 10
	if err := e.rateLimit(ctx, &rateRun{e: e, sc: sc, kind: kind, req: req, r: r}); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	return r, nil
}

// rateRun is one RateLimit being worked out.
type rateRun struct {
	e       *Engine
	sc      *dashScope
	kind    string
	req     RateLimitRequest
	r       *RateLimit
	about   DashboardFilter   // the filters that count
	flagged map[string]string // the flagged clients, and why
}

func (e *Engine) rateLimit(ctx context.Context, x *rateRun) (err error) {
	x.about = DashboardFilter{Group: x.sc.filter.Group, Source: x.sc.filter.Source}
	if x.flagged, err = x.suspects(ctx, ""); err != nil {
		return err
	}
	if err := x.pages(ctx); err != nil {
		return err
	}
	switch {
	case len(x.r.Pages) == 0:
		return nil
	case x.r.By == rateByPrint:
		return x.judgePrints(ctx)
	}
	return x.judge(ctx)
}

// rows runs q over the range and the filters that count, with binds in
// front of its other parameters.
func (x *rateRun) rows(ctx context.Context, q string, row func(text func(col string) string, num func(col string) int64), binds ...any) error {
	e, t := x.e, x.sc.tbl
	and, err := e.andAbout(t, x.about, quote)
	if err != nil {
		return err
	}
	group := ""
	if x.sc.spec != nil {
		q, group = e.securityFields(t).Replace(q), x.sc.spec.Group
	} else {
		b := x.sc.board
		q, group = strings.NewReplacer("{client}", b.client, "{raw_path}", b.path, "{path}", e.pathSQL(b.path)).Replace(q), b.group
	}
	// The range and filters last, so a filter's value is never read as a
	// placeholder.
	q = boardFill(t, x.sc.from, x.sc.to, and).Replace(strings.ReplaceAll(q, "{group}", group))
	return e.eachRow(ctx, q, binds, row)
}

// suspects are the clients that are flagged, and why: the suspicious
// clients of HTTP logs; in the WAF's, those with a bot's fingerprint, those
// it turns away and those that look for files that aren't there. They go by
// all requests, or all but those that but, SQL over the logs, is true for.
func (x *rateRun) suspects(ctx context.Context, but string) (map[string]string, error) {
	out := map[string]string{}
	add := func(client, why string) {
		if client != "" && client != "-" && !strings.Contains(client, "\n") {
			out[client] = why
		}
	}
	where := "{where}"
	if but != "" {
		where = "({where} AND NOT (" + but + "))"
	}
	if x.sc.spec == nil {
		return out, x.wafSuspects(ctx, where, add)
	}
	o := x.e.suspectOpts(false, MaxBlocklist)
	o.taking(x.e, x.sc.tbl)
	if but != "" { // the limit may be AWS WAF's
		o.waf = ""
	}
	return out, x.rows(ctx, strings.ReplaceAll(suspectsSQL(o), "{where}", where), func(text func(string) string, _ func(string) int64) {
		// One that was only busy may be an office of people behind one
		// address: how busy is what is judged here.
		if why := text("why"); !onlyBusy.MatchString(why) {
			add(text("client_ip"), why)
		}
	})
}

var onlyBusy = regexp.MustCompile(`^[0-9]+ requests in a minute$`)

const (
	rateTurned      = 10  // requests of an address the WAF turned away, and...
	rateTurnedShare = 0.5 // ...this share of its requests: flagged
	rateProbes      = minProbes
)

func (x *rateRun) wafSuspects(ctx context.Context, where string, add func(client, why string)) error {
	e := x.e
	looks := map[string]string{}
	err := e.boardRows(ctx, x.sc.tbl, x.about, x.sc.from, x.sc.to, "SELECT * FROM ("+strings.ReplaceAll(fingerprintsSQL(e.fingerprinted(), false), "{path}", e.pathSQL(x.sc.board.path))+"\n)"+fingerprintsOrder,
		func(text func(string) string, _ func(string) int64) {
			if l := text("looks_like"); l != "" {
				looks[text("fingerprint")] = l
			}
		})
	if err != nil {
		return err
	}
	prints := make([]string, 0, len(looks))
	for fp := range looks {
		prints = append(prints, fp)
	}
	return x.rows(ctx, strings.NewReplacer("{where}", where, "{fp}", wafFingerprint, "{probe}", wafProbe, "{turned}", strconv.Itoa(rateTurned),
		"{share}", strconv.FormatFloat(rateTurnedShare, 'g', -1, 64), "{probes}", strconv.Itoa(rateProbes)).Replace(`SELECT client_ip, fp, n, turned, probes
FROM (
  SELECT CAST({client} AS VARCHAR) AS client_ip, count(*) AS n,
         max({fp}) FILTER (WHERE list_contains(string_split(?, chr(10)), {fp})) AS fp,
         count(*) FILTER (WHERE action IN ('BLOCK', 'CAPTCHA', 'CHALLENGE')) AS turned,
         count(*) FILTER (WHERE {probe}) AS probes
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
WHERE fp IS NOT NULL OR turned >= {turned} AND turned >= {share} * n OR probes >= {probes}
ORDER BY n DESC, client_ip
LIMIT `+strconv.Itoa(MaxBlocklist)), func(text func(string) string, num func(string) int64) {
		var why []string
		if fp := text("fp"); fp != "" {
			why = append(why, "a bot's TLS fingerprint ("+looks[fp]+")")
		}
		if n := num("turned"); n >= rateTurned && float64(n) >= rateTurnedShare*float64(num("n")) {
			why = append(why, fmt.Sprintf("%s of %s requests turned away by the WAF", commas(n), commas(num("n"))))
		}
		if n := num("probes"); n >= rateProbes {
			why = append(why, commas(n)+" probes")
		}
		add(text("client_ip"), strings.Join(why, " · "))
	}, strings.Join(prints, "\n"))
}

// flaggedList are the flagged clients, as one parameter: rateFlagged reads
// it.
func (x *rateRun) flaggedList() string {
	list := make([]string, 0, len(x.flagged))
	for c := range x.flagged {
		list = append(list, c)
	}
	slices.Sort(list)
	return strings.Join(list, "\n")
}

const rateFlagged = `flagged AS MATERIALIZED (
  SELECT DISTINCT unnest(string_split(?, chr(10))) AS client_ip
)`

// pages lists the pages to choose from: those flagged clients ask for most,
// the busiest logins and the busiest of all, and the one asked for.
func (x *rateRun) pages(ctx context.Context) error {
	login := x.e.loginSQL(x.sc.tbl)
	return x.rows(ctx, `WITH `+rateFlagged+`,
per AS (
  SELECT {path} AS page, CAST({client} AS VARCHAR) AS client_ip, count(*) AS n, bool_or(`+login+`) AS login
  FROM {t}
  WHERE {where} AND {client} IS NOT NULL
  GROUP BY 1, 2
),
p AS (
  SELECT page, coalesce(bool_or(login), false) AS login, CAST(sum(n) AS BIGINT) AS requests, count(*) AS addresses,
         CAST(coalesce(sum(n) FILTER (WHERE f), 0) AS BIGINT) AS flagged_requests, count(*) FILTER (WHERE f) AS flagged_addresses
  FROM (SELECT per.*, flagged.client_ip IS NOT NULL AS f FROM per LEFT JOIN flagged USING (client_ip))
  WHERE page <> ''
  GROUP BY page
)
SELECT *
FROM p
QUALIFY flagged_requests >= `+strconv.Itoa(rateLeast)+` AND row_number() OVER (ORDER BY flagged_requests DESC, requests DESC, page) <= `+strconv.Itoa(ratePages)+`
     OR row_number() OVER (ORDER BY requests DESC, page) <= `+strconv.Itoa(ratePages/2)+`
     OR login AND row_number() OVER (ORDER BY login DESC, requests DESC, page) <= `+strconv.Itoa(ratePages/2)+`
     OR page = ?
ORDER BY flagged_requests DESC, login DESC, requests DESC, page`, func(text func(string) string, num func(string) int64) {
		x.r.Pages = append(x.r.Pages, RatePage{Page: text("page"), Login: text("login") == "true", Requests: num("requests"), Addresses: num("addresses"),
			FlaggedRequests: num("flagged_requests"), FlaggedAddresses: num("flagged_addresses")})
	}, x.flaggedList(), x.req.Page)
}

// rateKindsSQL makes `classed` of `per`, an address's requests and its
// busiest window for each page: what kind of address it is.
func (x *rateRun) rateKindsSQL() string {
	return `marked AS (
  SELECT per.*, CASE WHEN NOT (` + strings.ReplaceAll(x.e.fingerprinted(), "client_ip", "per.client_ip") + `) THEN 'known good' WHEN flagged.client_ip IS NOT NULL THEN 'flagged' ELSE '' END AS who
  FROM per LEFT JOIN flagged USING (client_ip)
),
-- what the busy ones of the rest make, but for one in 100 (or 20, of few)
busy AS (
  SELECT page, count(*) AS among, CASE WHEN count(*) >= 100 THEN quantile_disc(peak, 0.99) ELSE quantile_disc(peak, 0.95) END AS busy
  FROM marked
  WHERE who = ''
  GROUP BY page
),
classed AS MATERIALIZED (
  SELECT marked.*, CASE WHEN who = '' AND among >= 20 AND peak >= ` + strconv.Itoa(rateApartOver) + ` AND peak >= ` + strconv.Itoa(rateApart) + ` * busy THEN 'apart' ELSE who END AS kind
  FROM marked LEFT JOIN busy USING (page)
)`
}

// slidSQL is each address's requests a second (n), and how many it made in
// the window up to then (c), of the rows of r: as many as the logs say,
// where AWS's own count is an estimate.
func slidSQL(window int) string {
	return `slid AS (
  SELECT page, client_ip, n,
         sum(n) OVER (PARTITION BY page, client_ip ORDER BY sec RANGE BETWEEN ` + strconv.Itoa(window-1) + ` PRECEDING AND CURRENT ROW) AS c
  FROM (SELECT page, client_ip, sec, count(*) AS n FROM r WHERE client_ip IS NOT NULL GROUP BY ALL)
)`
}

const rateSecond = "CAST(floor(epoch(time)) AS BIGINT) AS sec"

// judge picks the page if none was asked for, and the limit, and says what
// that would have done.
func (x *rateRun) judge(ctx context.Context) error {
	r, names := x.r, x.pageNames()
	groups := map[string]map[string]RateGroup{}
	err := x.rows(ctx, `WITH `+rateFlagged+`,
r AS (
  SELECT {path} AS page, CAST({client} AS VARCHAR) AS client_ip, `+rateSecond+`
  FROM {t}
  WHERE {where} AND list_contains(string_split(?, chr(10)), {path})
),
`+slidSQL(r.Window)+`,
per AS (SELECT page, client_ip, sum(n) AS requests, max(c) AS peak FROM slid GROUP BY 1, 2),
`+x.rateKindsSQL()+`
SELECT page, kind, count(*) AS addresses, CAST(sum(requests) AS BIGINT) AS requests, CAST(max(peak) AS BIGINT) AS busiest, CAST(quantile_disc(peak, 0.999) AS BIGINT) AS usual
FROM classed
GROUP BY 1, 2`, func(text func(string) string, num func(string) int64) {
		p := text("page")
		if groups[p] == nil {
			groups[p] = map[string]RateGroup{}
		}
		groups[p][text("kind")] = RateGroup{Addresses: num("addresses"), Requests: num("requests"), Busiest: num("busiest"), Usual: num("usual")}
	}, x.flaggedList(), strings.Join(names, "\n"))
	if err != nil {
		return err
	}
	suggest := func(page string) int64 {
		if g := groups[page][""]; g.Addresses > 0 {
			// Twice what all but one in a thousand make, and more than any
			// of them did: AWS's count is an estimate.
			return niceLimit(max(2*g.Usual, g.Busiest+(g.Busiest+4)/5))
		}
		return 0
	}
	works := func(kind string) func(RatePage) bool {
		return func(p RatePage) bool { s := suggest(p.Page); return s > 0 && groups[p.Page][kind].Busiest > s }
	}
	x.pickPage(works("flagged"), works("apart"))
	return x.finish(ctx, suggest(r.Page), x.reach)
}

// pageNames are the pages to choose from.
func (x *rateRun) pageNames() []string {
	names := make([]string, len(x.r.Pages))
	for i, p := range x.r.Pages {
		names[i] = p.Page
	}
	return names
}

// pickPage picks the page asked for, or else one the limit does something
// for, or a login, or what flagged clients ask for most.
func (x *rateRun) pickPage(works ...func(RatePage) bool) {
	if slices.Contains(x.pageNames(), x.req.Page) {
		x.r.Page = x.req.Page
		return
	}
	for _, ok := range append(works, func(p RatePage) bool { return p.Login }, func(RatePage) bool { return true }) {
		if i := slices.IndexFunc(x.r.Pages, ok); i >= 0 {
			x.r.Page = x.r.Pages[i].Page
			return
		}
	}
}

// finish says what the limit asked for, or else the one suggested, would
// have done to the page's requests, by reach, and writes the rule.
func (x *rateRun) finish(ctx context.Context, suggested int64, reach func(ctx context.Context, match string) error) error {
	r := x.r
	r.Suggested = suggested
	if r.Limit = x.req.Limit; r.Limit == 0 {
		if r.Limit = r.Suggested; r.Limit == 0 {
			r.Limit = 100 // nothing says what is normal: a start
		}
	}
	routes := x.e.opts.Routes
	m, why := rateMatch(r.Page, routes != nil && slices.Contains(routes.Patterns(), r.Page))
	if odd := strings.ContainsAny(ratePart.ReplaceAllString(pathOnly(r.Page), ""), "\"<>\\^`{|}"); why == "" && (m.plain || odd) && r.For != blockAWS {
		why = "This page's path is written with codes (%20 for a space), with characters a URL can't have as they are, or with dots or slashes too many, and what counts sees it another way: write a limit for it by hand."
	}
	if why != "" {
		r.NoFile = why
		// What it would have done to the page, as the dashboard has it.
		m.sql = "{path} = " + sqlText(r.Page)
	}
	if err := reach(ctx, m.sql); err != nil || why != "" {
		return err
	}
	r.Name = rateNames + rateSlug(pathOnly(r.Page))
	if r.For != blockAWS {
		return proxyRate(r, m)
	}
	r.Name += map[string]string{rateByPrint: "-tls"}[r.By] + "-" + x.sc.to.Add(-time.Second).UTC().Format(time.DateOnly)
	var err error
	r.File, r.Terraform, err = rateRuleFiles(r, m)
	return err
}

// reach says what the limit would have done to the requests match picks, as
// the rule sees them, and where they went.
func (x *rateRun) reach(ctx context.Context, match string) error {
	r := x.r
	cloud := "false"
	if x.kind == "alb" && x.e.clouds() {
		cloud = "contains(coalesce(ip_cloud(client_ip), ''), 'CloudFront')"
	}
	private := "false"
	if _, aws := map[string]bool{"alb": true, "cloudfront": true, "waf": true}[x.kind]; !aws {
		private = "(" + insideSQL("client_ip") + " OR starts_with(client_ip, '127.') OR client_ip = '::1')"
	}
	err := x.rows(ctx, `WITH `+rateFlagged+`,
r AS (
  SELECT '' AS page, CAST({client} AS VARCHAR) AS client_ip, `+rateSecond+`
  FROM {t}
  WHERE {where} AND `+match+`
),
`+slidSQL(r.Window)+`,
per AS (
  SELECT page, client_ip, sum(n) AS requests, max(c) AS peak, sum(greatest(0, least(n, c - `+strconv.FormatInt(r.Limit, 10)+`))) AS over
  FROM slid
  GROUP BY 1, 2
),
`+x.rateKindsSQL()+`
SELECT '' AS client_ip, kind, count(*) AS addresses, CAST(sum(requests) AS BIGINT) AS requests, CAST(max(peak) AS BIGINT) AS busiest,
       CAST(quantile_disc(peak, 0.999) AS BIGINT) AS usual, CAST(sum(over) AS BIGINT) AS over_requests, count(*) FILTER (WHERE over > 0) AS over,
       CAST(coalesce(sum(requests) FILTER (WHERE `+cloud+`), 0) AS BIGINT) AS cdn, CAST(coalesce(sum(requests) FILTER (WHERE `+private+`), 0) AS BIGINT) AS private
FROM classed
GROUP BY kind
UNION ALL
(SELECT client_ip, kind, 1, CAST(requests AS BIGINT), CAST(peak AS BIGINT), 0, CAST(over AS BIGINT), 0, 0, 0
FROM classed
ORDER BY peak DESC, requests DESC, client_ip
LIMIT `+strconv.Itoa(rateTop)+`)`, func(text func(string) string, num func(string) int64) {
		kind := text("kind")
		if c := text("client_ip"); c != "" {
			r.Top = append(r.Top, RateClient{Client: c, Kind: kind, Why: x.whyOf(c, kind), Requests: num("requests"), Busiest: num("busiest"), OverRequests: num("over_requests")})
			return
		}
		r.CDN += int(num("cdn")) // of the requests: a percent below
		r.Private += int(num("private"))
		*map[string]*RateGroup{"flagged": &r.Flagged, "known good": &r.Known, "apart": &r.Apart, "": &r.Normal}[kind] = RateGroup{Addresses: num("addresses"), Requests: num("requests"),
			Busiest: num("busiest"), Usual: num("usual"), Over: num("over"), OverRequests: num("over_requests")}
	}, x.flaggedList())
	if err != nil {
		return err
	}
	slices.SortFunc(r.Top, func(a, b RateClient) int {
		if a.Busiest != b.Busiest {
			return int(b.Busiest - a.Busiest)
		}
		if a.Requests != b.Requests {
			return int(b.Requests - a.Requests)
		}
		return strings.Compare(a.Client, b.Client)
	})
	if all := r.Flagged.Requests + r.Known.Requests + r.Apart.Requests + r.Normal.Requests; all > 0 {
		r.CDN, r.Private = int(100*int64(r.CDN)/all), int(100*int64(r.Private)/all)
	}
	return x.where(ctx, match)
}

// where says where the requests match picks went, and whether any was let
// through.
func (x *rateRun) where(ctx context.Context, match string) error {
	r := x.r
	allowed, region := "1", "''"
	switch x.kind {
	case "waf":
		allowed, region = "count(*) FILTER (WHERE action = 'ALLOW')", "coalesce("+wafRegion+", '')"
	case blockCloudflare:
		allowed = "count(*) FILTER (WHERE " + cloudflareLet + ")"
	}
	let := int64(0)
	err := x.rows(ctx, `SELECT coalesce(CAST({group} AS VARCHAR), '') AS name, `+region+` AS region, count(*) AS n, `+allowed+` AS let
FROM {t}
WHERE {where} AND `+match+`
GROUP BY 1, 2
ORDER BY n DESC, name, region`, func(text func(string) string, num func(string) int64) {
		let += num("let")
		if n := text("name"); n != "" {
			r.Where = append(r.Where, BotRuleACL{Name: n, Region: text("region"), Requests: num("n")})
		}
	})
	r.Stopped = let == 0
	return err
}

// whyOf is why a client is flagged, cut to what fits in a table.
func (x *rateRun) whyOf(client, kind string) string {
	if kind != "flagged" {
		return ""
	}
	why := []rune(x.flagged[client])
	if len(why) > 300 {
		return string(why[:299]) + "…"
	}
	return string(why)
}

// niceLimit is n rounded up to a number people would pick: 20, 25, 150.
func niceLimit(n int64) int64 {
	n = max(n, rateLeast)
	for unit := int64(10); ; unit *= 10 {
		for _, m := range []float64{1, 1.5, 2, 2.5, 3, 4, 5, 6, 8} {
			if v := int64(m * float64(unit)); v >= n {
				return min(v, rateMost)
			}
		}
	}
}

// rateMatched is how a rule finds a page.
type rateMatched struct {
	exact, regex string // one of them
	plain        bool   // compared as it was sent, not decoded first
	sql          string // the same, over the logs
}

var (
	ratePart = regexp.MustCompile(`\{[^{}/]*\}`)
	rateWord = regexp.MustCompile(`[A-Za-z0-9]`)
)

// rateMatch makes the match for a page, as the dashboard groups paths (one
// of the --routes, or its own way), or says why a rule can't have one. What
// a log holds is quoted, and has to be plain characters, so a path someone
// made up is never more than a path.
func rateMatch(page string, route bool) (rateMatched, string) {
	page = pathOnly(page)
	for _, c := range []byte(page) {
		if c < 0x21 || c > 0x7e {
			return rateMatched{}, "This page's path has characters in it that a rule can't be written with here: write one by hand."
		}
	}
	m := rateMatched{plain: strings.Contains(page, "%") || strings.Contains(page, "//") || strings.Contains(page+"/", "/./") || strings.Contains(page+"/", "/../")}
	path := "split_part(CAST({raw_path} AS VARCHAR), '?', 1)"
	if !m.plain {
		path = "coalesce(TRY(url_decode(" + path + ")), " + path + ")"
	}
	segs := strings.Split(page, "/")
	if page == "/" || !route && !ratePart.MatchString(page) {
		if len(page) > 200 {
			return rateMatched{}, "This page's path is longer than the 200 characters a rule can look for."
		}
		m.exact, m.sql = page, path+" = "+sqlText(page)
		return m, ""
	}
	if !rateWord.MatchString(strings.ReplaceAll(ratePart.ReplaceAllString(page, ""), "*", "")) && !strings.Contains(page, "{n}") && !strings.Contains(page, "{uuid}") {
		return rateMatched{}, "Nothing of this page's path is always the same, so a rule for it would be for most of the site."
	}
	for i, s := range segs {
		if route && s == "*" { // the last one is the rest of the path
			if segs[i] = "[^/]+"; i == len(segs)-1 {
				segs[i] = ".+"
			}
			continue
		}
		var b strings.Builder
		at := 0
		for _, p := range ratePart.FindAllStringIndex(s, -1) {
			b.WriteString(regexp.QuoteMeta(s[at:p[0]]))
			switch part := s[p[0]:p[1]]; {
			case part == "{hidden}": // may stand for several segments
				b.WriteString(".+")
			case part == "{n}" && !route:
				b.WriteString("[0-9]+")
			case part == "{uuid}" && !route:
				b.WriteString("[0-9a-fA-F-]+")
			default:
				b.WriteString("[^/]+")
			}
			at = p[1]
		}
		segs[i] = b.String() + regexp.QuoteMeta(s[at:])
	}
	m.regex = "^" + strings.Join(segs, "/") + "$"
	if route { // which takes a slash at the end
		m.regex = strings.TrimSuffix(m.regex, "$") + "/?$"
	}
	if len(m.regex) > 512 {
		return rateMatched{}, "This page's path is longer than the 512 characters a rule's pattern can have."
	}
	m.sql = "regexp_full_match(" + path + ", " + sqlText(m.regex) + ")"
	return m, ""
}

// pathOnly is a page without the ?{hidden} that stands for a query string
// that is hidden: a rule looks at the path alone.
func pathOnly(page string) string {
	page, _, _ = strings.Cut(page, "?")
	return page
}

var rateNot = regexp.MustCompile(`[^a-z0-9]+`)

// rateSlug is a page's path as part of a rule's name. Of a long one it is how
// it starts, and something of its own: two limits can't have the same name.
func rateSlug(page string) string {
	s := strings.Trim(rateNot.ReplaceAllString(strings.ToLower(page), "-"), "-")
	if len(s) > 60 {
		s = strings.Trim(s[:50], "-") + fmt.Sprintf("-%x", sha256.Sum256([]byte(page)))[:9]
	}
	if s == "" {
		return "home"
	}
	return s
}

type (
	wafRate struct {
		Limit               int64
		EvaluationWindowSec int
		AggregateKeyType    string
		CustomKeys          []map[string]wafFallback `json:",omitempty"`
		ScopeDownStatement  wafStatement
	}
	wafRegex struct {
		FieldToMatch        map[string]wafFallback
		RegexString         string
		TextTransformations []wafTransformation
	}
)

// rateRuleFiles writes r's rule: in Count mode always.
func rateRuleFiles(r *RateLimit, m rateMatched) (rule, tf *BlocklistFile, err error) {
	uri := map[string]wafFallback{"UriPath": {}}
	// Decoded and tidied up first, or %6cogin and //login would be ways
	// around it.
	how := []wafTransformation{{0, "URL_DECODE"}, {1, "NORMALIZE_PATH"}}
	if m.plain {
		how = []wafTransformation{{0, "NONE"}}
	}
	var page wafStatement
	if m.exact != "" {
		page.ByteMatchStatement = &wafByteMatch{FieldToMatch: uri, SearchString: m.exact, PositionalConstraint: "EXACTLY", TextTransformations: how}
	} else {
		page.RegexMatchStatement = &wafRegex{FieldToMatch: uri, RegexString: m.regex, TextTransformations: how}
	}
	rate := wafRate{Limit: r.Limit, EvaluationWindowSec: r.Window, AggregateKeyType: "IP", ScopeDownStatement: page}
	if r.By == rateByPrint {
		// NO_MATCH: a request without a fingerprint isn't counted, or all
		// those would be one client.
		rate.AggregateKeyType, rate.CustomKeys = "CUSTOM_KEYS", []map[string]wafFallback{{r.Print + "Fingerprint": {"NO_MATCH"}}}
	}
	return ruleFiles(rateFile, countRule(r.Name, wafStatement{RateBasedStatement: &rate}))
}

// countRule is a rule of a web ACL that counts what st matches.
func countRule(name string, st wafStatement) webACLRule {
	rule := webACLRule{Name: name, Priority: 1, Statement: st}
	rule.VisibilityConfig.SampledRequestsEnabled, rule.VisibilityConfig.CloudWatchMetricsEnabled, rule.VisibilityConfig.MetricName = true, true, name
	return rule
}

// ruleFiles are a rule as files to save: name's, in JSON, and one for
// Terraform.
func ruleFiles(name string, rule webACLRule) (*BlocklistFile, *BlocklistFile, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rule); err != nil {
		return nil, nil, err
	}
	return &BlocklistFile{Name: name, Type: "application/json", What: "the rule, for the JSON editor of a web ACL's rules in the AWS console", Text: b.String()},
		rule.terraform(strings.TrimSuffix(name, ".json") + terraformRuleEnd), nil
}
