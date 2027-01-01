package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Whether a rate limit works (ratelimit.go): once it is in place, the logs
// tell whom it turned away, or would have if it only counts. An address over a
// limit may be a bot, or an office of people behind one address, and only what
// else it did tells which: so each is judged by its other requests alone. That
// it was turned away, and how often it asked for the page, say nothing.
//
// A limit answers 429 in most programs, which some servers behind them do
// too; AWS WAF's and Cloudflare's own logs, and HAProxy's with what Rate limit…
// writes for it, name the limit, and only those can tell what one that just
// counts would have done.

// RateCheckRequest is the dashboard's table and range, and the page the limit
// is for: "" for every page one turned somebody away at. Window and Limit are
// the limit's, if known: with them, those it should have stopped and didn't
// can be told.
type RateCheckRequest struct {
	DashboardRequest
	Page   string `json:"page"`
	Window int    `json:"window"`
	Limit  int64  `json:"limit"`
}

// What an address that was turned away looks like by what else it did.
const (
	RateVisitor = "visitor"
	RateGood    = "known good" // on the allowlist, or a crawler
	RateUnclear = "unclear"
	RateSuspect = "suspicious"
)

// RateCheck is what the logs say of the limits in place.
type RateCheck struct {
	Table string `json:"table"`
	From  string `json:"from"`
	To    string `json:"to"`
	Page  string `json:"page"`
	// Window and Limit are those asked for, or what AWS WAF's logs say;
	// Limit is 0 when nobody does.
	Window int   `json:"window"`
	Limit  int64 `json:"limit"`
	// Turned are the requests turned away, of them Challenged with a CAPTCHA
	// or the like, and Counted those that a limit only counted.
	Turned     int64 `json:"turned_away"`
	Challenged int64 `json:"challenged"`
	Counted    int64 `json:"only_counted"`
	// Limits are those that did, and Pages where any did, whatever Page is,
	// the most first.
	Limits []LimitSeen `json:"limits"`
	Pages  []RateHit   `json:"pages"`
	// The addresses, by what they look like.
	Addresses  int         `json:"addresses"`
	Visitors   RateKind    `json:"visitors"`
	Good       RateKind    `json:"known_good"`
	Unclear    RateKind    `json:"unclear"`
	Suspicious RateKind    `json:"suspicious"`
	Clients    []RateAgain `json:"clients"`
	// More: there were more addresses than were looked at.
	More bool `json:"more"`
	// Missed are how many asked for the page far more often than the limit
	// takes, since it first turned somebody away, and never were themselves,
	// MissedTop the busiest of them, and Most the most that any not turned
	// away asked for it in a window.
	Missed    int64        `json:"missed"`
	MissedTop []RateMissed `json:"missed_top"`
	Most      int64        `json:"most"`
	// Higher is a limit that would have let the visitors through, 0 for
	// none, and StillOver how many of the others are over that.
	Higher    int64 `json:"higher"`
	StillOver int   `json:"still_over"`
	// Says sums it up; OK: there is nothing to do about it.
	Says  string          `json:"says"`
	OK    bool            `json:"ok"`
	Fixes []string        `json:"fixes"`
	Notes []string        `json:"notes"`
	Files []BlocklistFile `json:"files"`
}

// LimitSeen is a limit that turned somebody away, by its name: "" where the
// logs have none.
type LimitSeen struct {
	Name      string `json:"name"`
	Turned    int64  `json:"turned_away"`
	Counted   int64  `json:"only_counted"`
	Addresses int64  `json:"addresses"`
	// Limit and Window are what AWS WAF's logs say it is.
	Limit  int64 `json:"limit,omitempty"`
	Window int   `json:"window,omitempty"`
}

// RateHit is a page that somebody was turned away at.
type RateHit struct {
	Page      string `json:"page"`
	Turned    int64  `json:"turned_away"`
	Counted   int64  `json:"only_counted"`
	Addresses int64  `json:"addresses"`
}

// RateKind is one kind of address: how many, and how many of their requests
// were turned away, or counted.
type RateKind struct {
	Addresses int   `json:"addresses"`
	Requests  int64 `json:"requests"`
}

// RateAgain is an address that was turned away, or counted.
type RateAgain struct {
	Client   string `json:"client"`
	Kind     string `json:"kind"`
	Why      string `json:"why"`
	Turned   int64  `json:"turned_away"`
	Counted  int64  `json:"only_counted"`
	Let      int64  `json:"let_in"`
	Busiest  int64  `json:"busiest"` // the most it asked for the page in a window
	Page     string `json:"page"`    // where most
	Limit    string `json:"limit"`   // by which
	Software string `json:"software"`
	First    string `json:"first"`
	Last     string `json:"last"`
}

// RateMissed is one that a limit should have stopped.
type RateMissed struct {
	Client  string `json:"client"`
	Busiest int64  `json:"busiest"`
}

const (
	rateCheckFile = "local-athena-rate-check.csv"
	rateCheckTop  = 200 // addresses listed: all of them are in the file
	rateCheckMost = 10  // limits, and...
	rateCheckPage = 50  // ...pages listed
	rateShared    = 4   // browsers from which on an address may be shared by people
	rateMissed    = 2   // times a limit: over that, one should have been turned away
	rateBehind    = "(a server behind it)"
)

// A rateEye is how a kind of log tells of a limit: SQL over its columns, each
// of which is true or false.
type rateEye struct {
	turned  string // a request a limit turned away,
	counted string // ...or one that is only counting would have
	name    string // the limit's name, '' where the log has none
	let     string // a request that went on to the page, and...
	served  string // ...was given something there
	asked   string // one it only challenged, which people's browsers pass
}

// rateNamesSQL are the names of the rate-based rules AWS WAF looked at for a
// request, whatever they did.
const rateNamesSQL = "list_transform(coalesce(CAST(ratebasedrulelist AS JSON[]), []), lambda b: b->>'rateBasedRuleName')"

func rateEyeOf(t *tableSet) rateEye {
	if strings.EqualFold(t.format.Name, "waf") {
		const inner = "list_filter(json_extract_string(rulegrouplist, '$[*].terminatingRule.ruleId'), lambda r: r IS NOT NULL)[1]"
		counted := "list_filter(flatten([" + countedRules("nonterminatingmatchingrules") + ", flatten(list_transform(coalesce(CAST(rulegrouplist AS JSON[]), []), lambda g: " +
			countedRules("json_extract(g, '$.nonTerminatingMatchingRules')") + "))]), lambda r: list_contains(" + rateNamesSQL + ", r))"
		const stops = "coalesce(action IN ('BLOCK', 'CAPTCHA', 'CHALLENGE'), false)"
		turned := "(" + stops + " AND (coalesce(terminatingruletype, '') = 'RATE_BASED' OR coalesce(terminatingruletype, '') = 'GROUP' AND coalesce(list_contains(" + rateNamesSQL + ", " + inner + "), false)))"
		return rateEye{turned: turned, counted: "(coalesce(len(" + counted + "), 0) > 0)",
			name: "CASE WHEN " + turned + " THEN CASE WHEN terminatingruletype = 'RATE_BASED' THEN terminatingruleid ELSE " + inner + " END ELSE coalesce(" + counted + "[1], '') END",
			let:  "NOT " + stops, served: "NOT " + stops, asked: "action IN ('CAPTCHA', 'CHALLENGE')"}
	}
	d := t.format.Dash
	x := rateEye{turned: "coalesce(" + d.Status + " = 429, false)", counted: "false", name: "''", let: "true",
		served: "coalesce(" + d.Status + " BETWEEN 1 AND 399, false)", asked: "false"}
	if d.Upstream != "" {
		x.name = "CASE WHEN " + d.Upstream + " = 429 THEN '" + rateBehind + "' ELSE '' END"
	}
	switch strings.ToLower(t.format.Name) {
	case blockHAProxy:
		// What its steps have it write down: the limit's name, for each
		// request over it.
		x.counted = "coalesce(contains(request_headers, '" + rateNames + "'), false)"
		x.name = "coalesce(nullif(regexp_extract(request_headers, '" + rateNames + "[a-z0-9-]+'), ''), " + x.name + ")"
	case blockEnvoy: // whatever status it is set to answer with
		x.turned = "(" + x.turned + " OR coalesce(list_contains(string_split(response_flags, ','), 'RL'), false))"
	case blockCloudflare:
		limited := "lower(" + cloudflareSource + ") = 'ratelimit'"
		x.turned = "(" + x.turned + " OR NOT " + cloudflareLet + " AND " + limited + ")"
		x.counted = "(coalesce(security_action IN ('log', 'simulate'), false) AND " + limited + ")"
		x.name = "CASE WHEN " + limited + " THEN coalesce(nullif(security_rule_description, ''), nullif(security_rule_id, ''), '') ELSE " + x.name + " END"
		x.let, x.asked = cloudflareLet, "coalesce(security_action IN ('challenge', 'jschallenge', 'managedChallenge'), false)"
		x.served = "(" + x.served + " AND " + cloudflareLet + ")"
	}
	return x
}

// hit is a request that a limit turned away, or would have.
func (x rateEye) hit() string { return "(" + x.turned + " OR " + x.counted + ")" }

// RateCheck says whom the rate limits in place turned away.
func (e *Engine) RateCheck(ctx context.Context, req RateCheckRequest) (*RateCheck, error) {
	switch {
	case len(req.Page) > 4096:
		return nil, errors.New("that page's path is too long")
	case req.Window < 0 || req.Window > 24*60*60:
		return nil, errors.New("a limit counts over up to a day: give the window in seconds")
	case req.Limit < 0 || req.Limit > rateMost:
		return nil, fmt.Errorf("a limit is up to %s requests", commas(rateMost))
	}
	sc, err := e.scope(ctx, req.DashboardRequest)
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(sc.tbl.format.Name)
	if rateKinds[kind] == "" {
		return nil, errors.New("whom a rate limit turned away is in the logs of an ALB, CloudFront, AWS WAF, nginx, HAProxy, Envoy, Traefik or Cloudflare: pick one of those tables")
	}
	// Who is known good can't be told with it unreadable.
	if _, err := e.allowList(); err != nil {
		return nil, fmt.Errorf("the allowlist has a problem, so whether a limit turned its addresses away can't be told; fix it first: %w", err)
	}
	c := &RateCheck{Table: sc.tbl.name, From: sc.from.Format(time.RFC3339), To: sc.to.Format(time.RFC3339), Page: req.Page, Window: req.Window, Limit: req.Limit,
		Limits: []LimitSeen{}, Pages: []RateHit{}, Clients: []RateAgain{}, MissedTop: []RateMissed{}, Fixes: []string{}, Notes: []string{}, Files: []BlocklistFile{}}
	x := &rateCheckRun{rateRun: rateRun{e: e, sc: sc, kind: kind, about: DashboardFilter{Group: sc.filter.Group, Source: sc.filter.Source}}, c: c, eye: rateEyeOf(sc.tbl)}
	if err := x.run(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	return c, nil
}

// rateCheckRun is one RateCheck being worked out.
type rateCheckRun struct {
	rateRun
	c     *RateCheck
	eye   rateEye
	match string // the requests for the page, as the rule sees them
	// What is told of those turned away: how many of their requests came from
	// addresses that aren't a visitor's own.
	private, cdn int
	behind       int64 // requests a server behind what wrote the logs turned away
	nameless     bool  // the logs have no user agents
}

func (x *rateCheckRun) run(ctx context.Context) (err error) {
	c := x.c
	if x.match = "true"; c.Page != "" {
		routes := x.e.opts.Routes
		m, why := rateMatch(c.Page, routes != nil && slices.Contains(routes.Patterns(), c.Page))
		if why != "" {
			m.sql = "{path} = " + sqlText(c.Page)
		}
		x.match = m.sql
	}
	if err := x.hits(ctx); err != nil {
		return err
	}
	if c.Window == 0 {
		if c.Window = rateWindow; x.kind == blockCloudflare {
			c.Window = rateCloudflare
		}
	}
	if c.Turned+c.Counted > 0 {
		if x.flagged, err = x.suspects(ctx, x.eye.hit()); err != nil {
			return err
		}
		if err := x.clients(ctx); err != nil {
			return err
		}
	}
	if err := x.missed(ctx); err != nil {
		return err
	}
	c.sum()
	x.advise()
	return c.evidence()
}

// fill puts the eye's SQL and the page's into q, before what the dashboard
// fills in.
func (x *rateCheckRun) fill(q string) string {
	url, ua := wafURL, "user_agent"
	if spec := x.sc.spec; spec != nil {
		url, ua = urlSQL(x.sc.tbl.format.Trace, spec), spec.UserAgent
	}
	return strings.NewReplacer("{url}", url, "{ua}", ua, "{asked}", x.eye.asked, "{turned}", x.eye.turned, "{counted}", x.eye.counted, "{hit}", x.eye.hit(), "{name}", x.eye.name, "{is_let}", x.eye.let, "{served}", x.eye.served,
		"{match}", x.match, "{second}", rateSecond).Replace(q)
}

// hits lists the limits that turned somebody away, and where.
func (x *rateCheckRun) hits(ctx context.Context) error {
	c := x.c
	err := x.rows(ctx, x.fill(`WITH h AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client_ip, {path} AS page, coalesce({name}, '') AS limit_name, {turned} AS turned, {turned} AND {asked} AS asked, coalesce({match}, false) AS here
  FROM {t}
  WHERE {where} AND {hit}
)
SELECT * FROM (
  SELECT 'limit' AS what, limit_name AS name, count(*) FILTER (WHERE turned) AS turned, count(*) FILTER (WHERE NOT turned) AS counted, count(DISTINCT client_ip) AS addresses, 0 AS asked
  FROM h
  WHERE here
  GROUP BY limit_name
  ORDER BY count(*) DESC, name
  LIMIT `+strconv.Itoa(rateCheckMost)+`
)
UNION ALL SELECT * FROM (
  SELECT 'page', page, count(*) FILTER (WHERE turned), count(*) FILTER (WHERE NOT turned), count(DISTINCT client_ip), 0
  FROM h
  GROUP BY page
  ORDER BY count(*) DESC, page
  LIMIT `+strconv.Itoa(rateCheckPage)+`
)
UNION ALL SELECT 'all', '', count(*) FILTER (WHERE turned), count(*) FILTER (WHERE NOT turned), count(DISTINCT client_ip), count(*) FILTER (WHERE asked) FROM h WHERE here`), func(text func(string) string, num func(string) int64) {
		name, turned, counted, addresses := text("name"), num("turned"), num("counted"), num("addresses")
		switch text("what") {
		case "limit":
			c.Limits = append(c.Limits, LimitSeen{Name: name, Turned: turned, Counted: counted, Addresses: addresses})
		case "page":
			c.Pages = append(c.Pages, RateHit{Page: name, Turned: turned, Counted: counted, Addresses: addresses})
		default:
			c.Turned, c.Counted, c.Addresses, c.Challenged = turned, counted, int(addresses), num("asked")
		}
	})
	if err != nil {
		return err
	}
	slices.SortFunc(c.Limits, func(a, b LimitSeen) int {
		return cmp.Or(cmp.Compare(b.Turned+b.Counted, a.Turned+a.Counted), cmp.Compare(a.Name, b.Name))
	})
	slices.SortFunc(c.Pages, func(a, b RateHit) int {
		return cmp.Or(cmp.Compare(b.Turned+b.Counted, a.Turned+a.Counted), cmp.Compare(a.Page, b.Page))
	})
	for _, l := range c.Limits {
		if l.Name == rateBehind {
			x.behind = l.Turned
		}
	}
	if x.kind == "waf" && len(c.Limits) > 0 {
		return x.wafLimits(ctx)
	}
	return nil
}

// wafLimits reads what each limit is from AWS WAF's logs, which say it with
// every request the rule looked at.
func (x *rateCheckRun) wafLimits(ctx context.Context) error {
	c := x.c
	err := x.rows(ctx, x.fill(`SELECT b->>'rateBasedRuleName' AS name, arg_max(b->>'maxRateAllowed', time) AS most, arg_max(b->>'evaluationWindowSec', time) AS over
FROM (SELECT time, unnest(CAST(ratebasedrulelist AS JSON[])) AS b FROM {t} WHERE {where} AND {hit} AND {match})
GROUP BY 1`), func(text func(string) string, num func(string) int64) {
		if i := slices.IndexFunc(c.Limits, func(l LimitSeen) bool { return l.Name == text("name") }); i >= 0 {
			c.Limits[i].Limit, c.Limits[i].Window = max(0, num("most")), int(max(0, num("over")))
		}
	})
	if err == nil && len(c.Limits) == 1 && c.Limits[0].Limit > 0 && c.Limits[0].Window > 0 && c.Limit == 0 && c.Window == 0 {
		c.Limit, c.Window = c.Limits[0].Limit, c.Limits[0].Window
	}
	return err
}

// clients says of each address that was turned away what it looks like.
func (x *rateCheckRun) clients(ctx context.Context) error {
	c, e := x.c, x.e
	crawler, bad, cloud := "NULL", "false", "false"
	if e.crawlers() {
		crawler = "ip_crawler(client_ip)"
	}
	if e.knownBad() {
		bad = "ip_known_bad(client_ip) IS NOT NULL"
	}
	if x.kind == "alb" && e.clouds() {
		cloud = "contains(coalesce(ip_cloud(client_ip), ''), 'CloudFront')"
	}
	err := x.rows(ctx, x.fill(`WITH h AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client_ip, {path} AS page, coalesce({name}, '') AS limit_name, {turned} AS turned, time
  FROM {t}
  WHERE {where} AND {hit} AND {match} AND {client} IS NOT NULL
), hits AS MATERIALIZED (
  SELECT client_ip, count(*) FILTER (WHERE turned) AS turned, count(*) FILTER (WHERE NOT turned) AS counted, min(time) AS first, max(time) AS last,
         mode(page ORDER BY page) AS page, mode(limit_name ORDER BY limit_name) AS limit_name
  FROM h
  GROUP BY client_ip
  ORDER BY count(*) DESC, client_ip
  LIMIT `+strconv.Itoa(MaxBlocklist)+`
), places AS (
  SELECT DISTINCT client_ip, page FROM h
), per AS MATERIALIZED (
  -- what each did apart from that
  SELECT CAST({client} AS VARCHAR) AS client_ip, count(*) FILTER (WHERE {is_let} AND NOT {turned}) AS let,
         count(*) FILTER (WHERE {served} AND NOT {hit}) AS served, count(*) FILTER (WHERE NOT {hit}) AS others,
         count(DISTINCT {path}) FILTER (WHERE {served} AND NOT {hit}) AS pages,
         count(DISTINCT {ua}) AS agents, mode(coalesce({ua}, '') ORDER BY coalesce({ua}, '')) AS ua, bool_or(`+probeSQL+`) AS probed
  FROM {t}
  WHERE {where} AND CAST({client} AS VARCHAR) IN (SELECT client_ip FROM hits)
  GROUP BY 1
), attackers AS (
  SELECT DISTINCT client_ip
  FROM (
    SELECT CAST({client} AS VARCHAR) AS client_ip, `+attackRowSQL+` AS attack
    FROM {t}
    WHERE {where} AND CAST({client} AS VARCHAR) IN (SELECT client_ip FROM hits) AND `+attackPrefilter+`
  )
  WHERE attack IS NOT NULL
), r AS (
  SELECT *
  FROM (
    SELECT {path} AS page, CAST({client} AS VARCHAR) AS client_ip, {second}
    FROM {t}
    WHERE {where} AND {match} AND CAST({client} AS VARCHAR) IN (SELECT client_ip FROM hits)
  ) SEMI JOIN places USING (client_ip, page)
), `+slidSQL(c.Window)+`, peaks AS (
  SELECT client_ip, CAST(max(c) AS BIGINT) AS peak FROM slid GROUP BY client_ip
)
SELECT client_ip, turned, counted, page, limit_name, strftime(first, '%Y-%m-%dT%H:%M:%SZ') AS first, strftime(last, '%Y-%m-%dT%H:%M:%SZ') AS last,
       let, served, others, pages, agents, probed, peak, ua_kind(ua) AS ua_kind, `+uaSoftware("ua")+` AS software,
       client_ip IN (SELECT client_ip FROM attackers) AS attacked, `+bad+` AS bad, `+cloud+` AS cloud, `+crawler+` AS crawler, NOT (`+e.notAllowed("client_ip")+`) AS allowed,
       NOT EXISTS (SELECT 1 FROM {t} WHERE {where} AND {ua} IS NOT NULL) AS nameless
FROM hits JOIN per USING (client_ip) JOIN peaks USING (client_ip)`), func(text func(string) string, num func(string) int64) {
		yes := func(col string) bool { return text(col) == "true" }
		a := RateAgain{Client: text("client_ip"), Turned: num("turned"), Counted: num("counted"), Let: num("let"), Busiest: num("peak"), Page: text("page"), Limit: text("limit_name"),
			Software: text("software"), First: text("first"), Last: text("last")}
		if x.nameless = yes("nameless"); yes("cloud") {
			x.cdn++
		}
		if ip, err := netip.ParseAddr(a.Client); err == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			x.private++
		}
		a.Kind, a.Why = x.judgeOne(a, rateDid{served: num("served"), others: num("others"), pages: num("pages"), agents: num("agents"), kind: text("ua_kind"),
			crawler: text("crawler"), allowed: yes("allowed"), probed: yes("probed"), attacked: yes("attacked"), bad: yes("bad")})
		c.Clients = append(c.Clients, a)
	})
	if err != nil {
		return err
	}
	rank := map[string]int{RateVisitor: 0, RateGood: 1, RateUnclear: 2, RateSuspect: 3}
	slices.SortFunc(c.Clients, func(a, b RateAgain) int {
		return cmp.Or(cmp.Compare(rank[a.Kind], rank[b.Kind]), cmp.Compare(b.Turned+b.Counted, a.Turned+a.Counted), cmp.Compare(a.Client, b.Client))
	})
	c.More = c.Addresses > len(c.Clients)
	return nil
}

// rateDid is what an address did apart from what a limit turned away.
type rateDid struct {
	served, others, pages int64 // requests given something, all of them, and pages of the first
	agents                int64 // how many user agents it has, turned away or not
	kind, crawler         string
	allowed, bad          bool
	probed, attacked      bool
}

// judgeOne says what an address looks like, and why.
func (x *rateCheckRun) judgeOne(a RateAgain, d rateDid) (kind, why string) {
	over := a.Turned + a.Counted
	shared := ""
	if d.agents >= rateShared {
		shared = fmt.Sprintf(" · %s browsers or apps, as of people who share an address", commas(d.agents))
	}
	switch flagged := x.whyOf(a.Client, "flagged"); {
	case d.allowed:
		return RateGood, "on the allowlist"
	case d.crawler != "":
		return RateGood, "a crawler of " + d.crawler
	case flagged != "":
		return RateSuspect, flagged
	case d.bad:
		return RateSuspect, "on a known-bad list"
	case d.attacked:
		return RateSuspect, "sent an attack"
	case d.probed:
		return RateSuspect, "asked for a path that only scanners do"
	case d.served == 0 && x.sc.spec != nil && over >= rateTurned:
		return RateSuspect, "was given nothing it asked for, and went on"
	}
	// Where none is logged, what it asked for has to do.
	browser, what := d.kind == "browser" || d.kind == "mobile" || x.nameless, "a browser that was given"
	if x.nameless {
		what = "was given"
	}
	switch {
	case browser && d.served >= mistakenLet && d.served >= over && d.pages >= mistakenPages:
		return RateVisitor, fmt.Sprintf("%s %s on %s%s", what, counted(d.served, "answer", "answers"), counted(d.pages, "page", "pages"), shared)
	case d.kind != "bot" && d.served >= mistakenApp && float64(over) <= mistakenShare*float64(d.served+over):
		return RateVisitor, fmt.Sprintf("hardly ever turned away: given %s%s", counted(d.served, "answer", "answers"), shared)
	case d.others == 0:
		return RateUnclear, "asked for nothing else" + shared
	case d.served == 0:
		return RateUnclear, "was given nothing else it asked for" + shared
	case d.pages < mistakenPages:
		return RateUnclear, "asked for one page only" + shared
	case d.served < over:
		return RateUnclear, "was turned away more often than let in" + shared
	case !browser:
		return RateUnclear, "no browser, by its user agent" + shared
	}
	return RateUnclear, "asked for little else" + shared
}

// missed looks for those that went over the limit by far and were let in all
// the same, since it first turned somebody away.
func (x *rateCheckRun) missed(ctx context.Context) error {
	c := x.c
	if c.Page == "" {
		return nil
	}
	over := int64(math.MaxInt64)
	if c.Limit > 0 {
		// A bucket that fills again takes up to two windows' worth in one.
		over = rateMissed * c.Limit
	}
	return x.rows(ctx, x.fill(`WITH h AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client_ip, min(time) AS first FROM {t} WHERE {where} AND {hit} AND {match} GROUP BY 1
), r AS (
  SELECT '' AS page, CAST({client} AS VARCHAR) AS client_ip, {second}
  FROM {t}
  WHERE {where} AND {match} AND time >= coalesce((SELECT min(first) FROM h), {from}) AND CAST({client} AS VARCHAR) NOT IN (SELECT client_ip FROM h WHERE client_ip IS NOT NULL)
), `+slidSQL(c.Window)+`, per AS (
  SELECT client_ip, CAST(max(c) AS BIGINT) AS peak FROM slid GROUP BY 1
)
SELECT client_ip, peak, count(*) FILTER (WHERE peak > `+strconv.FormatInt(over, 10)+`) OVER () AS missed
FROM per
WHERE `+x.e.fingerprinted()+`
ORDER BY peak DESC, client_ip
LIMIT 5`), func(text func(string) string, num func(string) int64) {
		peak := num("peak")
		c.Most, c.Missed = max(c.Most, peak), num("missed")
		if peak > over {
			c.MissedTop = append(c.MissedTop, RateMissed{Client: text("client_ip"), Busiest: peak})
		}
	})
}

// sum adds the addresses up by kind, and works out the limit that would have
// let the visitors through.
func (c *RateCheck) sum() {
	most := int64(0)
	for _, a := range c.Clients {
		k := map[string]*RateKind{RateVisitor: &c.Visitors, RateGood: &c.Good, RateUnclear: &c.Unclear, RateSuspect: &c.Suspicious}[a.Kind]
		k.Addresses++
		k.Requests += a.Turned + a.Counted
		if a.Kind == RateVisitor {
			most = max(most, a.Busiest)
		}
	}
	// Over several pages there are several limits.
	if most == 0 || c.Page == "" {
		return
	}
	if h := niceLimit(most + (most+4)/5); h > c.Limit {
		c.Higher = h
		for _, a := range c.Clients {
			if (a.Kind == RateUnclear || a.Kind == RateSuspect) && a.Busiest > h {
				c.StillOver++
			}
		}
	}
}

// rateOwnAddress is what has a limit count by the visitor's address rather
// than that of a proxy in front, by log.
var rateOwnAddress = map[string]string{
	"web":           "In nginx, set_real_ip_from and real_ip_header do that.",
	blockHAProxy:    "In HAProxy, `http-request set-src hdr_ip(x-forwarded-for,-1)` does, before the lines that count.",
	blockEnvoy:      "In Envoy, xff_num_trusted_hops does.",
	blockTraefik:    "In Traefik, an ipStrategy in the rate limit's sourceCriterion does.",
	blockCloudflare: "In Cloudflare, a limit can count by a header in place of the IP address.",
}

// rateExcept is how a limit leaves some addresses out, by what it is in.
var rateExcept = map[string]string{
	blockAWS:        "give the rule a scope-down statement that is NOT their IP set",
	blockNginx:      "give them an empty key with geo and map",
	blockHAProxy:    "add `!{ src -f FILE }` to the line that denies, with their addresses in FILE",
	blockEnvoy:      "give them a descriptor of their own with a higher limit, or a route without the filter",
	blockTraefik:    "give them a router of their own without the middleware, with a ClientIP matcher",
	blockCloudflare: "add `and not ip.src in $LIST` to the rule's expression, with their addresses in a list",
}

// advise says what the check comes to, what to do about it, and what these
// logs can't tell.
func (x *rateCheckRun) advise() {
	c := x.c
	in := rateBy(cmp.Or(blockedBy(x.sc.tbl), blockAWS))
	at := ""
	if c.Page != "" {
		at = " at " + c.Page
	}
	fix := func(format string, a ...any) { c.Fixes = append(c.Fixes, fmt.Sprintf(format, a...)) }
	note := func(format string, a ...any) { c.Notes = append(c.Notes, fmt.Sprintf(format, a...)) }

	seen, over := c.Turned+c.Counted, rateMissed*c.Limit
	proxies := x.private+x.cdn > 0 && 2*(x.private+x.cdn) >= len(c.Clients)
	switch {
	case seen == 0:
		c.Says = "No rate limit turned anybody away" + at + " in this range."
		if c.Page != "" && c.Most > 0 {
			c.Says += fmt.Sprintf(" The busiest address asked for it %s in %s", counted(c.Most, "time", "times"), windowWords(c.Window))
			switch {
			case c.Missed > 0:
				c.Says += fmt.Sprintf(", and %s over twice the limit of %s.", were(c.Missed), commas(c.Limit))
			case c.Limit > 0 && c.Most <= c.Limit:
				c.Says += fmt.Sprintf(", within the limit of %s.", commas(c.Limit))
			case c.Limit > 0:
				c.Says += fmt.Sprintf(", over the limit of %s but not by far.", commas(c.Limit))
			default:
				c.Says += "."
			}
		}
	case c.Turned == 0:
		c.Says = fmt.Sprintf("So far it only counts%s: it would have turned away %s of %s", at, counted(seen, "request", "requests"), counted(int64(c.Addresses), "address", "addresses"))
	default:
		c.Says = fmt.Sprintf("%s of %s %s turned away%s", counted(c.Turned, "request", "requests"), counted(int64(c.Addresses), "address", "addresses"), map[bool]string{true: "was", false: "were"}[c.Turned == 1], at)
		if c.Counted > 0 {
			c.Says += fmt.Sprintf(", and %s only counted", commas(c.Counted))
		}
	}
	switch n := c.Visitors.Addresses; {
	case seen == 0:
	case n == 1 && c.Addresses == 1:
		c.Says += ", which looks like a real visitor."
	case n == 1:
		c.Says += ". One of them looks like a real visitor."
	case n > 1:
		c.Says += fmt.Sprintf(". %s of them look like real visitors.", commas(int64(n)))
	case c.Addresses == 1:
		c.Says += ", which doesn't look like a real visitor."
	default:
		c.Says += ". None of them looks like a real visitor."
	}
	c.OK = c.Visitors.Addresses == 0 && c.Good.Addresses == 0 && c.Missed == 0 && !proxies && (seen > 0 || c.Limit > 0 && c.Page != "")

	if proxies {
		what := "private ones, such as of a load balancer in front"
		if x.cdn > x.private {
			what = "CloudFront's own"
		}
		how := rateOwnAddress[x.kind]
		if how == "" {
			how = "In AWS WAF, a rule can count by the IP address in the X-Forwarded-For header; for CloudFront, the web ACL of the distribution is the better place for it."
		}
		fix("The addresses turned away are mostly %s: the limit takes everybody behind one for a single visitor. Have it count by the visitor's own address. %s", what, how)
	}
	if n := c.Visitors.Addresses; n > 0 {
		s := "Raise the limit, or have it count over a longer time."
		if c.Higher > 0 {
			rest := c.Unclear.Addresses + c.Suspicious.Addresses
			s = fmt.Sprintf("A limit of %s would have let %s through", inWords(c.Higher, c.Window), map[bool]string{true: "that visitor", false: "those visitors"}[n == 1])
			switch {
			case rest == 0:
				s += "."
			case c.StillOver == 0:
				s += fmt.Sprintf(", but stopped none of the %s that don't look like one: what they ask for isn't more than people do.", counted(int64(rest), "address", "addresses"))
			default:
				s += fmt.Sprintf(", and still stopped %s of the %s that don't look like one.", commas(int64(c.StillOver)), commas(int64(rest)))
			}
		} else if c.Page == "" {
			s += " Pick a page, to see which would have let them through."
		}
		if x.kind == "waf" || x.kind == blockCloudflare {
			s += " Or have it ask for a Challenge in place of Block, which people's browsers pass: for pages, rather than an API's calls."
		}
		fix("%s", s)
		if slices.ContainsFunc(c.Clients, func(a RateAgain) bool { return a.Kind == RateVisitor && strings.Contains(a.Why, "share an address") }) {
			who := "Some of them are addresses that several people share, as in an office or on a mobile network."
			if n == 1 {
				who = "That is an address that several people share, as in an office or on a mobile network."
			}
			fix("%s What can count by more than the address, such as a session cookie, tells them apart.", who)
		}
	}
	if n := c.Good.Addresses; n > 0 {
		fix("%s known to be good %s turned away: %s.", counted(int64(n), "address", "addresses"), map[bool]string{true: "was", false: "were"}[n == 1], rateExcept[cmp.Or(blockedBy(x.sc.tbl), blockAWS)])
	}
	if c.Missed > 0 {
		var who []string
		for _, m := range c.MissedTop {
			who = append(who, fmt.Sprintf("%s (%s)", m.Client, commas(m.Busiest)))
		}
		since := ""
		if seen > 0 {
			since = " since it first turned somebody away"
		}
		fix("%s asked for the page over %s times in %s%s and never %s turned away: %s. Is the limit in front of all the ways to the page, and does it count by address?",
			counted(c.Missed, "address", "addresses"), commas(over), windowWords(c.Window), since, map[bool]string{true: "was", false: "were"}[c.Missed == 1], strings.Join(who, ", "))
	}
	if c.Turned == 0 && c.Counted > 0 && c.Visitors.Addresses == 0 {
		fix("It is ready to be put to work: %s.", map[string]string{blockHAProxy: "take the # away from its `http-request deny` line, and reload HAProxy",
			blockCloudflare: "change its action from Log to Managed Challenge, or to Block"}[x.kind]+map[bool]string{true: "change its action from Count to Block, or to Challenge for pages people see"}[x.kind == "waf"])
	}

	if c.Challenged > 0 {
		note("%s got a CAPTCHA or a challenge in place of a refusal. People's browsers pass those, and the logs have what they ask for next as let in.", counted(c.Challenged, "request", "requests"))
	}
	if x.behind > 0 {
		note("%s %s answered 429 by a server behind %s, by a limit of its own.", counted(x.behind, "request", "requests"), map[bool]string{true: "was", false: "were"}[x.behind == 1], map[bool]string{true: "the load balancer", false: in}[x.kind == "alb"])
	}
	switch x.kind {
	case "waf":
	case "alb", "cloudfront":
		s := "Only AWS WAF's own logs say which rule refused a request, and what one that counts would have: "
		if w := x.e.wafTable(); w != "" {
			s += "pick " + w + "."
		} else {
			s += "turn on logging for the web ACL and load them too."
		}
		note("An answer of 429 counts as turned away by a limit here. AWS WAF answers 403, unless the rule says otherwise. %s", s)
	case "web":
		if seen == 0 {
			note("nginx answers 503 to those over a limit, unless limit_req_status says 429. Only 429 counts here.")
		}
		note("While nginx only counts (limit_req_dry_run), its access log has nothing of it: its error log does.")
	case blockEnvoy:
		note("While Envoy only counts (filter_enforced at 0), its access log has nothing of it: its stats do.")
	case blockHAProxy:
		if seen == 0 {
			note("HAProxy answers 403 to those it denies, unless deny_status says 429. Only 429 counts here, and what has the name of a limit that was made here.")
		}
	}
	if seen > 0 {
		note("What an address looks like goes by its other requests alone, and is a guess: look at one before you let it past the limit.")
	}
	if x.nameless {
		note("These logs have no user agents, so a browser can't be told from a program: have them logged, to know better.")
	}
	if c.More {
		note("There were more: only the %s turned away most were looked at.", commas(MaxBlocklist))
	}
}

func were(n int64) string {
	if n == 1 {
		return "one was"
	}
	return commas(n) + " were"
}

// evidence makes the file with every address that was turned away, and cuts
// the list to what a page shows.
func (c *RateCheck) evidence() error {
	if len(c.Clients) == 0 {
		return nil
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"address", "looks_like", "why", "turned_away", "only_counted", "let_in", "most_in_window", "window_seconds", "page", "limit", "software", "first", "last"})
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	for _, a := range c.Clients {
		_ = w.Write([]string{FormulaSafe(a.Client), a.Kind, FormulaSafe(a.Why), n(a.Turned), n(a.Counted), n(a.Let), n(a.Busiest), strconv.Itoa(c.Window), FormulaSafe(a.Page), FormulaSafe(a.Limit), FormulaSafe(a.Software), a.First, a.Last})
	}
	if w.Flush(); w.Error() != nil {
		return w.Error()
	}
	c.Files = append(c.Files, BlocklistFile{Name: rateCheckFile, Type: "text/csv", What: "Evidence: every address a limit turned away, what it looks like and why, and what else it did", Text: buf.String()})
	if len(c.Clients) > rateCheckTop {
		c.Clients = c.Clients[:rateCheckTop]
	}
	return nil
}
