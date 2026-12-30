package engine

import (
	"strconv"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// Steady bots: a client that opens one new page or record after another at
// an even pace for hours, too slowly for a burst or a bulk download. A
// person's pauses differ widely (a glance at one page, minutes on the
// next); a program that waits between requests, even for a time picked at
// random around what it was told, keeps within a narrow band.
//
// Only the first request for each page or record counts. So a page left
// open that asks for the same thing every 30 seconds isn't one, nor is a
// monitor. (Of hidden records, which are known by a code that several share,
// one counts when it isn't the one asked for just before; a client that goes
// round the same few again and again is told by how few they are.) Uploads
// aren't either: a device that sends what it recorded every
// few minutes is steady by design.

const (
	minSteady     = 60            // new pages, over...
	steadyFor     = 2 * time.Hour // ...this long or more
	visitGap      = 2             // seconds without a new page before the next one counts as a visit: a page can load several
	steadySpread  = 0.3           // the most the middle half of the pauses may spread: (q3-q1)/(q3+q1)
	steadyLongest = 1.6           // times the usual pause that 9 in 10 stay under
	// Many people behind one address, each opening pages at random, get
	// close to an even pace when that is a page every few seconds, since
	// two within visitGap are one. So below quickPause the pauses must
	// be quickSpread alike.
	quickPause  = 10
	quickSpread = 0.15
	steadyRule  = 6 * time.Hour // the alert's window
)

// pageParam matches the parameters, other than a record's (RecordParam),
// that say which page is asked for: ?page=3, ?q=shoes.
const pageParam = `[?&](?:page|p|q|query|search|keyword|term)=[^&]*`

// steadySQL lists the steady bots, with the dashboard's placeholders: how
// many different pages each opened, the usual pause between two in seconds
// (every), how far the middle half of the pauses are from it (vary %), for
// how many hours, and the kind of path most of them were.
func steadySQL(o takingOpts) string {
	with, join, not := o.known()
	reads := ""
	if o.method != "" {
		reads = "\n    AND upper(CAST(" + o.method + " AS VARCHAR)) IN ('GET', 'HEAD')"
	}
	from := "{t}" + join
	where := "{where}" + reads + not + `
    AND NOT regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), ` + alb.SQLString(staticFiles) + `)`
	n, span := strconv.Itoa(minSteady), strconv.Itoa(int(steadyFor/time.Second))
	params := "regexp_extract_all(replace(CAST({url} AS VARCHAR), '&', '&&'), " + alb.SQLString(hidepaths.RecordParam+"|"+pageParam) + ")"
	return with + `long AS MATERIALIZED (
  -- the clients that could be one
  SELECT CAST({client} AS VARCHAR) AS client
  FROM ` + from + `
  WHERE ` + where + `
  GROUP BY 1
  HAVING count(*) >= ` + n + ` AND epoch(max(time) - min(time)) >= ` + span + `
),
firsts AS MATERIALIZED (
  -- each page or record a client asked for, the first time; a hidden one,
  -- known by a code that others can have too, the first time each minute
  SELECT CAST({client} AS VARCHAR) AS client, ` + bareSQL + ` AS p,
         CASE WHEN contains(CAST({url} AS VARCHAR), '=') THEN array_to_string(` + params + `, '') END AS q,
         ` + o.code + ` AS code, CASE WHEN ` + o.code + ` IS NOT NULL THEN CAST(time AS DATE) END AS day,
         CASE WHEN ` + o.code + ` IS NOT NULL THEN time_bucket(INTERVAL 1 MINUTE, time) END AS minute,
         min(time) AS seen, count(*) AS n
  FROM ` + from + `
  WHERE ` + where + `
    AND CAST({client} AS VARCHAR) IN (SELECT client FROM long)
  GROUP BY ALL
),
turns AS (
  -- of hidden ones, each that isn't the one it had asked for just before
  SELECT client, seen
  FROM firsts
  QUALIFY code IS NULL OR lag(code) OVER (PARTITION BY client, p ORDER BY seen, code) IS DISTINCT FROM code
),
visits AS (
  SELECT client, seen
  FROM (SELECT client, seen, seen - lag(seen) OVER (PARTITION BY client ORDER BY seen) AS gap FROM turns)
  WHERE gap IS NULL OR epoch(gap) >= ` + strconv.Itoa(visitGap) + `
),
pace AS (
  SELECT client, count(*) AS visits, min(seen) AS first, max(seen) AS last, quantile_cont(pause, [0.25, 0.5, 0.75, 0.9]) AS q
  FROM (SELECT client, seen, epoch(seen - lag(seen) OVER (PARTITION BY client ORDER BY seen)) AS pause FROM visits)
  GROUP BY client
),
steady AS (
  SELECT client, q[2] AS every, (q[3] - q[1]) / (q[3] + q[1]) AS spread, first, last
  FROM pace
  WHERE visits >= ` + n + ` AND epoch(last - first) >= ` + span + `
    AND q[4] <= ` + sqlNum(steadyLongest) + ` * q[2]
    AND (q[3] - q[1]) / (q[3] + q[1]) <= CASE WHEN q[2] < ` + strconv.Itoa(quickPause) + ` THEN ` + sqlNum(quickSpread) + ` ELSE ` + sqlNum(steadySpread) + ` END
),
what AS (
  SELECT client, sum(k) AS pages, sum(n) AS requests, arg_max(path, (k, path)) AS path
  FROM (SELECT client, ` + groupPath("p", o.routed) + ` AS path, day, ` + different("") + ` AS k, sum(n) AS n
        FROM firsts SEMI JOIN steady USING (client) GROUP BY ALL)
  GROUP BY client
)
SELECT client AS client_ip, pages, round(every, 1) AS "every s", CAST(round(100 * spread) AS INTEGER) AS "vary %",
       round(epoch(last - first) / 3600, 1) AS hours, requests, path, first AS first_seen, last AS last_seen
FROM steady JOIN what USING (client) JOIN (SELECT client, count(*) AS turned FROM turns GROUP BY client) USING (client)
WHERE pages >= ` + n + ` AND turned <= 2 * pages
  AND ` + o.notCrawler("client")
}

const steadyOrder = "hours DESC, pages DESC, client_ip"
