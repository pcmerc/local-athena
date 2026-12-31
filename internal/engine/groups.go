package engine

import (
	"strconv"
	"time"
)

// Groups of addresses: clients in one network (a /24, or a /48 of IPv6), or
// with one user agent, that do together what none of them does enough of to
// be flagged alone: a probe or two each, a few failed logins each, a handful
// of requests that nearly all fail, or a share each of a long list of
// records.
//
// Those flagged alone already don't count, and what is left has to be more
// than chance. A user agent as common as Chrome's is shared by most people,
// so it takes more clients than a network does, and most of all that have
// it for answers that fail. Records opened are only told by network: people
// with the same browser open different ones all day.

const (
	groupNet     = 5             // clients of a network, or...
	groupAgent   = 10            // ...with a user agent, and between them...
	groupProbes  = 10            // ...this many probes (twice that for a user agent),
	groupErrors  = 100           // ...or 4xx answers, by most of its clients,
	groupLogins  = 30            // ...or failed logins, minStuffShare of those tried,
	groupRecords = 100           // ...or different records of a kind, and...
	groupWalkers = 10            // ...this many times what a busy network opened, or
	groupOthers  = 5             // what no other did, with this many others here
	groupsRule   = 6 * time.Hour // the alert's window
)

const groupsOrder = "rank, clients DESC, times DESC, value"

// groupsSQL lists the groups, with the dashboard's placeholders, a row for
// each thing a group does. Each names its own filter: the network's, on the
// client, or the user agent. most is what the busiest client of it sent, and
// client_ip who that is.
func groupsSQL(login string, o takingOpts) string {
	return foundGroups(login, o) + `
SELECT filter_key, value, what, clients, times, most AS "most by one", requests, client_ip, path, first_seen, last_seen
FROM found`
}

// groupMembersSQL lists who is in the groups of networks: a row for each
// client and thing it did in one.
func groupMembersSQL(login string, o takingOpts) string {
	return foundGroups(login, o) + `
SELECT value AS network, what, unnest(members) AS client_ip
FROM found
WHERE filter_key = 'client_ip'`
}

// foundGroups is the start of both queries: the CTEs up to found.
func foundGroups(login string, o takingOpts) string {
	with, join, not := o.known()
	n := strconv.Itoa
	// enough is how many clients a group of either kind takes.
	enough := "CASE filter_key WHEN 'client_ip' THEN " + n(groupNet) + " ELSE " + n(groupAgent) + " END"
	// The 4xx that no other row is about.
	missed := "{status} BETWEEN 400 AND 499 AND NOT coalesce(" + probeSQL + ", false) AND NOT coalesce(" + login + ", false)"
	return with + `did AS MATERIALIZED (
  SELECT CAST({client} AS VARCHAR) AS client, coalesce(CAST({ua} AS VARCHAR), '') AS ua, count(*) AS n,
         count(*) FILTER (WHERE ` + missed + `) AS n4,
         count(*) FILTER (WHERE ` + probeSQL + `) AS probes, min({path}) FILTER (WHERE ` + probeSQL + ` AND {shown}) AS probe,
         count(*) FILTER (WHERE ` + login + `) AS tried, count(*) FILTER (WHERE ` + login + ` AND {status} ` + loginFailed + `) AS failed,
         min({path}) FILTER (WHERE ` + login + ` AND {shown}) AS login,
         min({path}) FILTER (WHERE ` + missed + ` AND {shown}) AS missing,
         min(time) AS first, max(time) AS last
  FROM {t}` + join + `
  WHERE {where}` + not + `
  GROUP BY 1, 2
),
one AS MATERIALIZED (
  -- a client over all its user agents: what it did a little of
  SELECT client, ip_network(client) AS net,
         sum(probes) BETWEEN 1 AND ` + n(minProbes-1) + ` AS probed,
         sum(failed) BETWEEN 1 AND ` + n(minLoginFails-1) + ` AS guessed,
         sum(n) < ` + n(minErrorReqs) + ` AND sum(n4) > 0 AND sum(n4) >= ` + sqlNum(minErrorShare) + ` * sum(n) AS missed
  FROM did
  GROUP BY client
  HAVING ` + o.notCrawler("client") + `
),
members AS MATERIALIZED (
  SELECT 'client_ip' AS filter_key, net AS value, client, probed, guessed, missed, sum(n) AS n, sum(n4) AS n4, sum(probes) AS probes,
         min(probe) AS probe, sum(tried) AS tried, sum(failed) AS failed, min(login) AS login, min(missing) AS missing, min(first) AS first, max(last) AS last
  FROM did JOIN one USING (client)
  WHERE net IS NOT NULL AND (probed OR guessed OR missed)
  GROUP BY ALL
  UNION ALL
  SELECT 'user_agent', ua, client, probed, guessed, missed, n, n4, probes, probe, tried, failed, login, missing, first, last
  FROM did JOIN one USING (client)
  WHERE ua <> '' AND (probed OR missed)
),
sizes AS (
  -- how many clients a group has, those that did nothing too
  SELECT 'client_ip' AS filter_key, net AS value, count(*) AS everyone FROM one WHERE net IS NOT NULL GROUP BY net
  UNION ALL
  SELECT 'user_agent', ua, count(*) FROM did WHERE ua <> '' GROUP BY ua
),
` + recordsSQL(o) + `quiet AS (
  -- the records of clients that opened too few of a kind to be told of
  SELECT DISTINCT net, shape, day, p, q, code
  FROM kept JOIN one USING (client) ANTI JOIN (SELECT client, shape FROM per WHERE records >= ` + n(minWalked) + `) USING (client, shape)
  WHERE net IS NOT NULL
),
nets AS (
  SELECT net, shape, max(k) AS records
  FROM (SELECT net, shape, day, ` + different("") + ` AS k FROM quiet GROUP BY net, shape, day)
  GROUP BY net, shape
),
busy AS (SELECT shape, list_reverse_sort(list(records))[` + busyRank + `] AS usual FROM nets GROUP BY shape),
walked AS (
  SELECT net, shape, any_value(nets.records) AS records, count(*) AS clients, max(per.records) AS most, arg_max(client, (per.records, client)) AS client,
         sum(requests) AS requests, min(first) AS first, max(last) AS last, list(client) AS members
  FROM nets JOIN busy USING (shape) JOIN one USING (net) JOIN per USING (client, shape)
  WHERE nets.records >= ` + n(groupRecords) + `
    AND (nets.records >= ` + n(groupWalkers) + ` * usual OR usual IS NULL AND (SELECT count(DISTINCT net) FROM one) > ` + n(groupOthers) + `)
    AND per.records < ` + n(minWalked) + `
  GROUP BY net, shape
  HAVING count(*) >= ` + n(groupNet) + `
),
found AS (
  SELECT filter_key, value, 'failed logins' AS what, count(*) FILTER (WHERE guessed AND failed > 0) AS clients,
         sum(failed) FILTER (WHERE guessed) AS times, sum(n) FILTER (WHERE guessed) AS requests, max(failed) FILTER (WHERE guessed) AS most,
         arg_max(client, (failed, client)) FILTER (WHERE guessed) AS client_ip, mode(login ORDER BY login) FILTER (WHERE guessed AND failed > 0) AS path,
         min(first) FILTER (WHERE guessed AND failed > 0) AS first_seen, max(last) FILTER (WHERE guessed AND failed > 0) AS last_seen, 0 AS rank,
         list(DISTINCT client) FILTER (WHERE guessed AND failed > 0) AS members
  FROM members
  WHERE filter_key = 'client_ip'
  GROUP BY filter_key, value
  HAVING clients >= ` + enough + ` AND times >= ` + n(groupLogins) + ` AND times >= ` + sqlNum(minStuffShare) + ` * sum(tried) FILTER (WHERE guessed)
  UNION ALL
  SELECT filter_key, value, 'probes', count(*) FILTER (WHERE probed AND probes > 0),
         sum(probes) FILTER (WHERE probed) AS times, sum(n) FILTER (WHERE probed AND probes > 0), max(probes) FILTER (WHERE probed),
         arg_max(client, (probes, client)) FILTER (WHERE probed), mode(probe ORDER BY probe) FILTER (WHERE probed),
         min(first) FILTER (WHERE probed AND probes > 0), max(last) FILTER (WHERE probed AND probes > 0), 2,
         list(DISTINCT client) FILTER (WHERE probed AND probes > 0)
  FROM members
  GROUP BY filter_key, value
  HAVING count(*) FILTER (WHERE probed AND probes > 0) >= ` + enough + `
     AND times >= ` + n(groupProbes) + ` * CASE filter_key WHEN 'client_ip' THEN 1 ELSE 2 END
  UNION ALL
  SELECT filter_key, value, '4xx answers', count(*) FILTER (WHERE missed),
         sum(n4) FILTER (WHERE missed) AS times, sum(n) FILTER (WHERE missed), max(n4) FILTER (WHERE missed),
         arg_max(client, (n4, client)) FILTER (WHERE missed), mode(missing ORDER BY missing) FILTER (WHERE missed),
         min(first) FILTER (WHERE missed), max(last) FILTER (WHERE missed), 3,
         list(DISTINCT client) FILTER (WHERE missed)
  FROM members JOIN sizes USING (filter_key, value)
  GROUP BY filter_key, value
  HAVING count(*) FILTER (WHERE missed) >= ` + enough + ` AND 2 * count(*) FILTER (WHERE missed) >= max(everyone) AND times >= ` + n(groupErrors) + `
  UNION ALL
  SELECT 'client_ip', net, 'different records', clients, records, requests, most, client, shape, first, last, 1, members
  FROM walked
)`
}
