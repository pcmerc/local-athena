package engine

import (
	"strconv"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// What got through: a path only a scanner asks for (/.env, /.git/config)
// that was answered 2xx, an attack that was, and a login that worked after
// many that failed. The rest of what scanners send fails, and is noise next
// to these.
//
// Many sites answer every path they don't know with their home page and a
// 200, which is nothing got: an answer as long as the home page's, or as
// long as those to several other probes, is told apart.
//
// Where a row names the most frequent one, mode sorts them first: of several
// as frequent it takes the first it meets, which differs from one run to the
// next with several threads. (arg_max is given the name as well for the same
// reason, elsewhere.)

const (
	// samePage is how many bytes from the home page's an answer may be and
	// still be taken for it: cookies and dates differ.
	samePage = 64
	// homeSizes is how many of the home page's lengths are looked at, the
	// most frequent ones.
	homeSizes = 5
	// sharedBy is how many probed paths must have an answer of the same
	// length for it to be a page that answers anything.
	sharedBy = 3
)

// gotSQL is SQL that is true for a request that was given something: a 2xx,
// from a target where the log says.
func gotSQL(spec *logformat.Dash) string {
	s := "coalesce({status} BETWEEN 200 AND 299, false)"
	if spec.Upstream != "" {
		s += " AND " + spec.Upstream + " IS NOT NULL"
	}
	return "(" + s + ")"
}

// homeSQL is a CTE, home, of the lengths of the home page in the range and
// the day before it: none when nobody asked for it.
var homeSQL = `home AS MATERIALIZED (
  SELECT {bytes} AS size
  FROM {t}
  WHERE time >= {from} - INTERVAL 1 DAY AND time < {to} AND {bytes} > 0 AND {status} BETWEEN 200 AND 299
    AND split_part(CAST({raw_path} AS VARCHAR), '?', 1) IN ('/', '/index.html')
  GROUP BY 1
  ORDER BY count(*) DESC, size
  LIMIT ` + strconv.Itoa(homeSizes) + `
)`

// isHome is SQL for whether size is one of those. A list of them rather than
// a subquery about each row, which takes DuckDB minutes on a big table.
func isHome(size string) string {
	return "coalesce(list_bool_or(list_transform((SELECT list(home.size) FROM home), lambda s: abs(s - " + size + ") <= " + strconv.Itoa(samePage) + ")), false)"
}

// probeSQL is SQL, true for a request for a path only scanners ask for.
var probeSQL = "regexp_matches(lower(coalesce(CAST({raw_path} AS VARCHAR), '')), " + alb.SQLString(probePaths) + ")"

// probesSQL lists the probed paths that were answered, the dashboard's
// placeholders in it: how often, to how many clients and to whom most, how
// long the answer was, and whether it looks like the page that answers
// anything (same_page).
func probesSQL(spec *logformat.Dash, o takingOpts) string {
	with, join, not := o.known()
	return with + homeSQL + `,
asked AS (
  SELECT {path} AS path, CAST({client} AS VARCHAR) AS client, ` + gotSQL(spec) + ` AS ok, {bytes} AS size, time
  FROM {t}` + join + `
  WHERE {where} AND {shown}
    AND ` + probeSQL + not + `
),
shared AS (
  SELECT size FROM asked WHERE ok AND size > 0 GROUP BY size HAVING count(DISTINCT path) >= ` + strconv.Itoa(sharedBy) + `
),
got AS (
  SELECT path, count(*) FILTER (WHERE ok) AS answered, count(*) AS tried,
         count(DISTINCT client) FILTER (WHERE ok) AS clients, mode(client ORDER BY client) FILTER (WHERE ok) AS client_ip,
         mode(size ORDER BY size) FILTER (WHERE ok) AS size, max(time) FILTER (WHERE ok) AS last_seen
  FROM asked
  GROUP BY path
  HAVING answered > 0
)
SELECT path, answered, tried, clients, client_ip, size, last_seen,
       coalesce(size IN (SELECT size FROM shared), false) OR ` + isHome("got.size") + ` AS same_page
FROM got`
}

// attackedSQL lists the clients that sent an attack which was answered 2xx,
// other than with the home page: the kinds of those attacks, how many were
// answered of how many sent, and the path most went to.
func attackedSQL(spec *logformat.Dash, o takingOpts) string {
	with, join, not := o.known()
	return with + homeSQL + `,
cand AS MATERIALIZED (
  SELECT coalesce(CAST({url} AS VARCHAR), '') AS url, coalesce(CAST({ua} AS VARCHAR), '') AS ua, {path} AS path,
         CAST({client} AS VARCHAR) AS client, ` + gotSQL(spec) + ` AS ok, {bytes} AS size, time
  FROM {t}` + join + `
  WHERE {where}
    AND ` + attackPrefilter + not + `
),
kinds AS (
  -- Unnested so that the test below stays below: DuckDB would do it before
  -- the DISTINCT, looking for attacks in each of the requests.
  SELECT url, ua, unnest([attack_kinds(url, ua)]) AS what
  FROM (SELECT DISTINCT url, ua FROM cand)
),
sent AS (
  SELECT cand.*, what, ok AND NOT ` + isHome("cand.size") + ` AS got
  FROM cand JOIN kinds USING (url, ua)
  WHERE what IS NOT NULL
)
SELECT client AS client_ip,
       array_to_string(list_sort(list_distinct(flatten(list(string_split(what, ', ')) FILTER (WHERE got)))), ', ') AS what,
       count(*) FILTER (WHERE got) AS answered, count(*) AS tried,
       mode(path ORDER BY path) FILTER (WHERE got) AS path, max(time) FILTER (WHERE got) AS last_seen
FROM sent
GROUP BY client
HAVING answered > 0`
}

// guessedSQL lists the logins that worked after many that failed, over the
// attempts login (loginSQL) finds: a client's, once minLoginFails of its
// own and most of all it tried had failed, and those of the many clients
// that share a user agent and guess (loginsSQL's second kind). A login
// worked when it was answered 2xx, or sent on (302, 303) for the first time:
// a form that sends a wrong password on too has done so before. A row names
// its own filter.
func guessedSQL(login string, o takingOpts) string {
	with, join, not := o.known()
	return with + `att AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client, coalesce(CAST({ua} AS VARCHAR), '') AS ua, {path} AS path, {status} AS status, time
  FROM {t}` + join + `
  WHERE {where}
    AND ` + login + not + `
),
run AS (
  SELECT *, count(*) FILTER (WHERE status ` + loginFailed + `) OVER w AS failed, count(*) OVER w AS tried,
         count(*) FILTER (WHERE status IN (302, 303)) OVER w AS moved
  FROM att
  WINDOW w AS (PARTITION BY client ORDER BY time, status DESC ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
),
one AS (
  SELECT 'client_ip' AS filter_key, client AS value, 1 AS clients, client AS client_ip, mode(path ORDER BY path) AS path,
         max(failed) AS failed, count(*) AS worked, max(time) AS last_seen
  FROM run
  WHERE (status BETWEEN 200 AND 299 OR status IN (302, 303) AND moved = 0) AND failed >= ` + strconv.Itoa(minLoginFails) + ` AND failed >= ` + sqlNum(minLoginFailShare) + ` * tried AND client IS NOT NULL
  GROUP BY client
),
many AS (
  SELECT 'user_agent' AS filter_key, ua AS value, count(DISTINCT client) AS clients,
         mode(client ORDER BY client) FILTER (WHERE status BETWEEN 200 AND 299) AS client_ip, mode(path ORDER BY path) AS path,
         count(*) FILTER (WHERE status ` + loginFailed + `) AS failed, count(*) FILTER (WHERE status BETWEEN 200 AND 299) AS worked,
         max(time) FILTER (WHERE status BETWEEN 200 AND 299) AS last_seen
  FROM att
  WHERE client NOT IN (SELECT value FROM one)
  GROUP BY ua
  HAVING count(DISTINCT client) FILTER (WHERE status ` + loginFailed + `) >= ` + strconv.Itoa(minStuffClients) + `
     AND failed >= ` + strconv.Itoa(minStuffFails) + ` AND failed >= ` + sqlNum(minStuffShare) + ` * count(*) AND worked > 0
)
SELECT * FROM one UNION ALL SELECT * FROM many`
}

// gotInSQL is the panel of all three, the logins first and what looks like
// a page that answers anything last. Each row names its own filter.
func gotInSQL(spec *logformat.Dash, login string, o takingOpts) string {
	return `SELECT filter_key, value, what, answered, tried, clients, client_ip, path, note, last_seen
FROM (
  SELECT filter_key, value, 'login after many failed' AS what, worked AS answered, worked + failed AS tried, clients, client_ip, path,
         format(CASE filter_key WHEN 'client_ip' THEN '{} failed first' ELSE '{} others failed' END, failed) AS note, last_seen, 0 AS rank
  FROM (` + guessedSQL(login, o) + `)
  UNION ALL
  SELECT 'path', path, 'secret file or admin page', answered, tried, clients, client_ip, path,
         CASE WHEN same_page THEN 'looks like the page for any path' WHEN size > 0 THEN format('{} bytes', size) ELSE 'size not logged' END, last_seen, CASE WHEN same_page THEN 3 ELSE 1 END
  FROM (` + probesSQL(spec, o) + `)
  UNION ALL
  SELECT 'client_ip', client_ip, 'attack', answered, tried, 1, client_ip, path, what, last_seen, 2
  FROM (` + attackedSQL(spec, o) + `)
)
ORDER BY rank, answered DESC, value
LIMIT ` + strconv.Itoa(takingLimit)
}
