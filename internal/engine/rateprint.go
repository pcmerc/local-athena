package engine

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
)

// A rate limit that counts by TLS fingerprint in place of address
// (ratelimit.go), from the logs of AWS WAF, which have them: for a bot that
// changes address so often that none of them asks for much.
//
// Everybody with the same browser has the same fingerprint, so what is
// normal is what all of them together ask for in the busiest stretch, and
// a bot that drives a real browser is a burst on top of that. While its
// fingerprint is over the limit, those people are turned away with it: how
// many that would have been is what this is about.

const (
	rateByAddress = "address"
	rateByPrint   = "fingerprint"

	rateBurst     = 100 // requests in a stretch of the window's length, and...
	rateBurstOf   = 10  // ...as many times what...
	rateQuiet     = 0.75
	rateStretches = 10 // ...of at least so many stretches stayed at: a burst
)

// RatePrint is a fingerprint, for a limit that counts by them.
type RatePrint struct {
	Fingerprint string `json:"fingerprint"`
	LooksLike   string `json:"looks_like"`
	Says        string `json:"says_it_is"`
	Requests    int64  `json:"requests"`
	Addresses   int64  `json:"addresses"`
	Flagged     int64  `json:"flagged_addresses"`
	// Usual is what those not flagged made in a usual stretch of the
	// window's length, and Normal the most they did outside bursts; Busiest,
	// the most of everybody with it.
	Usual   int64 `json:"usual"`
	Normal  int64 `json:"normal"`
	Busiest int64 `json:"busiest"`
	Bursts  int64 `json:"bursts"` // stretches
	// What the limit would have done: requests over it, of them those of
	// clients that aren't flagged, and in how many minutes, from when to
	// when.
	OverRequests int64  `json:"over_requests"`
	OverOthers   int64  `json:"over_others"`
	Minutes      int64  `json:"minutes"`
	OverFrom     string `json:"over_from,omitempty"`
	OverTo       string `json:"over_to,omitempty"`
}

// whichPrint picks the fingerprint to count by: the JA4 of logs that have
// it, as a browser's JA3 can be different each time.
func (x *rateRun) whichPrint(ctx context.Context) error {
	return x.rows(ctx, `SELECT count(NULLIF(ja4fingerprint, '')) AS ja4, count(NULLIF(ja3fingerprint, '')) AS ja3
FROM {t}
WHERE {where}`, func(_ func(string) string, num func(string) int64) {
		switch {
		case num("ja4") > 0:
			x.r.Print = "JA4"
		case num("ja3") > 0:
			x.r.Print = "JA3"
		}
	})
}

// printsSQL makes `slid` of the requests of {t} that match takes: for each
// page and fingerprint and second, how many requests everybody with it
// (n), those not flagged (p) and those known to be good made, and how many
// in the window up to then (c, cp, cg); burst, whether that is in a burst.
// `r` has the requests of each address, and `who` says what it is.
func (x *rateRun) printsSQL(page, match string) string {
	return strings.NewReplacer("{page}", page, "{match}", match, "{w}", strconv.Itoa(x.r.Window), "{print}", "NULLIF("+strings.ToLower(x.r.Print)+"fingerprint, '')", "{known}", strings.ReplaceAll(x.e.fingerprinted(), "client_ip", "per.client_ip"),
		"{over}", strconv.Itoa(rateBurst), "{factor}", strconv.Itoa(rateBurstOf), "{quiet}", strconv.FormatFloat(rateQuiet, 'g', -1, 64), "{least}", strconv.Itoa(rateStretches),
		"{second}", rateSecond).Replace(`WITH ` + rateFlagged + `,
r AS MATERIALIZED (
  SELECT page, fp, client_ip, sec, count(*) AS n
  FROM (SELECT {page} AS page, {print} AS fp, CAST({client} AS VARCHAR) AS client_ip, {second} FROM {t} WHERE {where} AND {match})
  WHERE client_ip IS NOT NULL
  GROUP BY ALL
),
who AS MATERIALIZED (
  SELECT per.client_ip, CASE WHEN NOT ({known}) THEN 'known good' WHEN flagged.client_ip IS NOT NULL THEN 'flagged' ELSE '' END AS who
  FROM (SELECT DISTINCT client_ip FROM r) per LEFT JOIN flagged USING (client_ip)
),
secs AS MATERIALIZED (
  SELECT page, fp, sec, CAST(sum(n) AS BIGINT) AS n, CAST(coalesce(sum(n) FILTER (WHERE who = ''), 0) AS BIGINT) AS p,
         CAST(coalesce(sum(n) FILTER (WHERE who = 'known good'), 0) AS BIGINT) AS g
  FROM r JOIN who USING (client_ip)
  WHERE fp IS NOT NULL
  GROUP BY 1, 2, 3
),
stretches AS MATERIALIZED (
  SELECT page, fp, sec // {w} AS k, CAST(sum(p) AS BIGINT) AS p FROM secs GROUP BY ALL HAVING sum(p) > 0
),
usual AS MATERIALIZED (
  SELECT page, fp, count(*) AS stretches, quantile_disc(p, 0.5) AS usual, quantile_disc(p, {quiet}) AS quiet FROM stretches GROUP BY 1, 2
),
bursts AS MATERIALIZED (
  SELECT page, fp, k FROM stretches JOIN usual USING (page, fp) WHERE stretches >= {least} AND p >= {over} AND p >= {factor} * quiet
),
-- a burst starts and ends in the stretches next to it
near AS (
  SELECT DISTINCT page, fp, k + d AS k, true AS burst FROM bursts, (VALUES (-1), (0), (1)) AS v(d)
),
slid AS MATERIALIZED (
  SELECT page, fp, sec, n, coalesce(burst, false) AS burst, sum(n) OVER w AS c, sum(p) OVER w AS cp, sum(g) OVER w AS cg
  FROM (SELECT *, sec // {w} AS k FROM secs) LEFT JOIN near USING (page, fp, k)
  WINDOW w AS (PARTITION BY page, fp ORDER BY sec RANGE BETWEEN {w} - 1 PRECEDING AND CURRENT ROW)
)`)
}

// ratePrints is what the fingerprints of a page made at most in a window:
// those not flagged outside bursts, and all but the known good.
type ratePrints struct{ normal, most int64 }

// suggest is twice the most that any made while nothing stood out: a limit
// here turns away everybody with a browser, so it leaves them more room.
func (p ratePrints) suggest() int64 {
	if p.normal == 0 {
		return 0
	}
	return niceLimit(2 * p.normal)
}

// judgePrints is judge for a limit that counts by fingerprint.
func (x *rateRun) judgePrints(ctx context.Context) error {
	r := x.r
	r.Prints = []RatePrint{}
	if err := x.whichPrint(ctx); err != nil {
		return err
	}
	names := x.pageNames()
	if r.Print == "" {
		if r.Page = names[0]; slices.Contains(names, x.req.Page) {
			r.Page = x.req.Page
		}
		r.NoFile = "None of the requests here has a TLS fingerprint in the logs: AWS WAF has them for HTTPS requests to CloudFront and to Application Load Balancers, and older logs have none."
		return nil
	}
	pages := map[string]ratePrints{}
	err := x.rows(ctx, x.printsSQL("{path}", "list_contains(string_split(?, chr(10)), {path})")+`
SELECT page, CAST(coalesce(max(cp) FILTER (WHERE NOT burst), 0) AS BIGINT) AS normal, CAST(max(c - cg) AS BIGINT) AS most
FROM slid
GROUP BY page`, func(text func(string) string, num func(string) int64) {
		pages[text("page")] = ratePrints{num("normal"), num("most")}
	}, x.flaggedList(), strings.Join(names, "\n"))
	if err != nil {
		return err
	}
	x.pickPage(func(p RatePage) bool { s := pages[p.Page].suggest(); return s > 0 && pages[p.Page].most > s })
	return x.finish(ctx, pages[r.Page].suggest(), x.reachPrints)
}

// reachPrints is reach for a limit that counts by fingerprint. A second in
// which a fingerprint goes over the limit counts as over it whole.
func (x *rateRun) reachPrints(ctx context.Context, match string) error {
	r := x.r
	looks := map[string][2]string{}
	err := x.e.boardRows(ctx, x.sc.tbl, x.about, x.sc.from, x.sc.to, "SELECT * FROM ("+strings.ReplaceAll(fingerprintsSQL(x.e.fingerprinted(), true), "{path}", x.e.pathSQL(x.sc.board.path))+"\n)",
		func(text func(string) string, _ func(string) int64) {
			looks[text("fingerprint")] = [2]string{text("looks_like"), text("says_it_is")}
		})
	if err != nil {
		return err
	}
	people := 0.0
	err = x.rows(ctx, x.printsSQL("''", match)+`,
marked AS MATERIALIZED (
  SELECT r.fp, r.client_ip, r.sec, r.n, coalesce(c > `+strconv.FormatInt(r.Limit, 10)+`, false) AS over,
         CASE WHEN who <> '' THEN who WHEN burst THEN 'apart' ELSE '' END AS kind
  FROM r JOIN who USING (client_ip) LEFT JOIN slid ON slid.fp = r.fp AND slid.sec = r.sec
),
kinds AS (
  SELECT kind, count(*) AS addresses, sum(n) AS requests, count(*) FILTER (WHERE over > 0) AS over, sum(over) AS over_requests
  FROM (SELECT kind, client_ip, sum(n) AS n, coalesce(sum(n) FILTER (WHERE over), 0) AS over FROM marked GROUP BY 1, 2)
  GROUP BY kind
),
prints AS (
  SELECT fp, count(DISTINCT client_ip) AS addresses, count(DISTINCT client_ip) FILTER (WHERE kind = 'flagged') AS flagged, sum(n) AS requests,
         coalesce(sum(n) FILTER (WHERE over), 0) AS over_requests, coalesce(sum(n) FILTER (WHERE over AND kind IN ('', 'apart')), 0) AS over_others,
         count(DISTINCT sec // 60) FILTER (WHERE over) AS minutes, min(sec) FILTER (WHERE over) AS over_from, max(sec) FILTER (WHERE over) AS over_to
  FROM marked
  WHERE fp IS NOT NULL
  GROUP BY fp
),
peaks AS (
  SELECT fp, max(c) AS busiest, coalesce(max(cp) FILTER (WHERE NOT burst), 0) AS normal FROM slid GROUP BY fp
)
SELECT '' AS fp, kind, CAST(addresses AS BIGINT) AS addresses, CAST(requests AS BIGINT) AS requests, CAST(over AS BIGINT) AS over, CAST(over_requests AS BIGINT) AS over_requests,
       0 AS flagged, 0 AS over_others, 0 AS minutes, '' AS over_from, '' AS over_to, 0 AS busiest, 0 AS normal, 0 AS usual, 0 AS bursts
FROM kinds
UNION ALL
SELECT '' AS fp, 'none', 0, CAST(coalesce(sum(n), 0) AS BIGINT), 0, 0, 0, 0, (SELECT count(DISTINCT sec // 60) FROM marked WHERE over), '', '', 0, 0, 0, (SELECT count(*) FROM peaks WHERE normal > 0)
FROM r
WHERE fp IS NULL
UNION ALL
SELECT fp, '', addresses, CAST(requests AS BIGINT), 0, CAST(over_requests AS BIGINT), flagged, CAST(over_others AS BIGINT), minutes,
       coalesce(strftime(make_timestamp(over_from * 1000000), '%Y-%m-%dT%H:%M:%SZ'), ''), coalesce(strftime(make_timestamp(over_to * 1000000), '%Y-%m-%dT%H:%M:%SZ'), ''),
       CAST(busiest AS BIGINT), CAST(normal AS BIGINT), coalesce(usual, 0), coalesce(b.n, 0)
FROM prints JOIN peaks USING (fp) LEFT JOIN usual USING (fp) LEFT JOIN (SELECT fp, count(*) AS n FROM bursts GROUP BY fp) b USING (fp)
ORDER BY 1, 2`, func(text func(string) string, num func(string) int64) {
		if fp := text("fp"); fp != "" {
			p := RatePrint{Fingerprint: fp, LooksLike: looks[fp][0], Says: looks[fp][1], Requests: num("requests"), Addresses: num("addresses"), Flagged: num("flagged"),
				Usual: num("usual"), Normal: num("normal"), Busiest: num("busiest"), Bursts: num("bursts"), OverRequests: num("over_requests"), OverOthers: num("over_others"),
				Minutes: num("minutes"), OverFrom: text("over_from"), OverTo: text("over_to")}
			if p.Bursts > 0 {
				people += float64(p.Usual) * float64(60*p.Minutes) / float64(r.Window)
			}
			r.Normal.Busiest = max(r.Normal.Busiest, p.Normal)
			r.Prints = append(r.Prints, p)
			return
		}
		if text("kind") == "none" {
			r.NoPrint, r.Minutes, r.NormalPrints = num("requests"), num("minutes"), num("bursts")
			return
		}
		g := map[string]*RateGroup{"flagged": &r.Flagged, "known good": &r.Known, "apart": &r.Apart, "": &r.Normal}[text("kind")]
		g.Addresses, g.Requests, g.Over, g.OverRequests = num("addresses"), num("requests"), num("over"), num("over_requests")
	}, x.flaggedList())
	if err != nil {
		return err
	}
	r.People = int64(math.Round(people))
	slices.SortFunc(r.Prints, func(a, b RatePrint) int {
		if a.OverRequests != b.OverRequests {
			return int(b.OverRequests - a.OverRequests)
		}
		if a.Busiest != b.Busiest {
			return int(b.Busiest - a.Busiest)
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	r.Prints = r.Prints[:min(len(r.Prints), rateTop)]
	return x.where(ctx, match)
}
