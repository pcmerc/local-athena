package engine

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of Application Load Balancer health check logs: a line for
// each check a load balancer node made of a target. The same logs mark, on
// the ALB dashboard's charts, when a target of its started to fail.

const (
	healthFailed  = "status = 'FAIL'"
	healthOutcome = "(CASE WHEN " + healthFailed + " THEN 'failed' ELSE 'passed' END)"
	// healthReason is why a check failed: AWS's code.
	healthReason = "(CASE WHEN " + healthFailed + " THEN coalesce(reason_code, 'no reason logged') END)"
	healthTarget = "coalesce(target_addr, '-')"
	healthGroup  = "coalesce(target_group_id, '-')"
	healthLB     = "coalesce(elb, '-')"
	healthNode   = "coalesce(ip_address, '-')"
	healthCode   = "coalesce(CAST(status_code AS VARCHAR), 'no answer')"
	// healthTime is how long a check took, of those that passed: one that
	// timed out took as long as the target group's settings say.
	healthTime = "CASE WHEN status = 'PASS' AND latency >= 0 THEN latency END"
	healthMS   = "(" + healthTime + ") * 1000"
)

// healthGap is how long a target may go without a failed check, or a node
// without checking it, before that is over: the time for five checks, the
// passes in a row a load balancer waits for by default. A target on its way
// down passes one now and then. every is the seconds between a node's
// checks of it, 5 to 300 by the target group's settings.
func healthGap(every string) string {
	return "to_seconds(CAST(greatest(120, 5 * coalesce(" + every + ", 120)) AS BIGINT))"
}

// healthNow is WITH parts for how each target stands at the end of the
// range, whatever the filters: seen, with failing the last failed check of
// a node whose newest check failed (a target can be down for one node
// alone) and gap its healthGap, and newest. They tell targets apart by load
// balancer, target group and target: lb, tg and target.
//
// The hours are for how far apart checks are: over a longer time, one a
// target was away in would count.
var healthNow = `byhour AS (
  SELECT ` + healthLB + ` AS lb, ` + healthGroup + ` AS tg, ` + healthTarget + ` AS target, ip_address AS node,
         time_bucket(INTERVAL 1 HOUR, time) AS hour, min(time) AS first, max(time) AS last,
         arg_max(status, (time, status)) AS status, count(*) AS n
  FROM {t}
  WHERE {in_range}
  GROUP BY 1, 2, 3, 4, 5
), bynode AS (
  SELECT lb, tg, target, node, min(first) AS first, max(last) AS last, arg_max(status, (last, status)) AS status,
         min(epoch(last - first) / (n - 1)) FILTER (WHERE n > 2) AS every
  FROM byhour
  GROUP BY lb, tg, target, node
), newest AS (
  SELECT max(last) AS last FROM bynode
), seen AS (
  SELECT lb, tg, target, min(first) AS first, max(last) AS last, ` + healthGap("max(every)") + ` AS gap,
         max(last) FILTER (WHERE status = 'FAIL' AND last >= (SELECT last FROM newest) - ` + healthGap("every") + `) AS failing
  FROM bynode
  GROUP BY lb, tg, target
)`

// healthSpells is WITH parts for each target's outages (s) in the rows of
// {where}, with healthNow's.
var healthSpells = healthNow + `, bad AS (
  SELECT time, ` + healthLB + ` AS lb, ` + healthGroup + ` AS tg, ` + healthTarget + ` AS target,
         ip_address AS node, ` + healthReason + ` AS reason, status_code AS code, ` + healthAddr + ` AS addr
  FROM {t}
  WHERE {where} AND ` + healthFailed + `
), f AS (
  SELECT bad.*, coalesce(time - lag(time) OVER (PARTITION BY lb, tg, target ORDER BY time) > gap, true) AS starts
  FROM bad JOIN seen USING (lb, tg, target)
), n AS (
  SELECT *, count(*) FILTER (WHERE starts) OVER (PARTITION BY lb, tg, target ORDER BY time) AS spell
  FROM f
), s AS (
  SELECT lb, tg, target, spell, min(time) AS began, max(time) AS ended, count(*) AS failed,
         count(DISTINCT node) AS nodes, mode(reason ORDER BY reason) AS reason, mode(code ORDER BY code) AS code,
         min(addr) AS addr
  FROM n
  GROUP BY lb, tg, target, spell
)`

const (
	// healthState is how an outage of s ended, by seen and newest.
	healthState = `(CASE WHEN seen.failing BETWEEN s.began AND s.ended THEN 'still failing'
            WHEN seen.last <= s.ended AND seen.last < newest.last - seen.gap THEN 'no longer checked'
            ELSE 'passing again' END)`
	// healthNew is a target whose first check of the range began the
	// outage: one that was just added, and starting.
	healthNew = `(seen.first >= s.began AND seen.first > {from} + seen.gap)`
)

// The health check board's queries.
var healthQueries = map[string]string{
	"totals": `WITH ` + healthNow + `, picked AS (
  SELECT DISTINCT ` + healthLB + ` AS lb, ` + healthGroup + ` AS tg, ` + healthTarget + ` AS target
  FROM {t}
  WHERE {where}
)
SELECT
  count(*) FILTER (WHERE {cur}) AS checks,
  count(*) FILTER (WHERE {cur} AND ` + healthFailed + `) AS failed,
  count(DISTINCT target_addr) FILTER (WHERE {cur}) AS targets,
  count(DISTINCT target_addr) FILTER (WHERE {cur} AND ` + healthFailed + `) AS failed_targets,
  count(DISTINCT target_group_id) FILTER (WHERE {cur}) AS target_groups,
  count(DISTINCT ip_address) FILTER (WHERE {cur}) AS nodes,
  (SELECT count(*) FROM seen JOIN picked USING (lb, tg, target) WHERE failing IS NOT NULL) AS failing_now,
  round(quantile_cont(` + healthMS + `, 0.5) FILTER (WHERE {cur}), 1) AS p50_ms,
  round(quantile_cont(` + healthMS + `, 0.95) FILTER (WHERE {cur}), 1) AS p95_ms,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_checks,
  count(*) FILTER (WHERE NOT ({cur}) AND ` + healthFailed + `) AS prev_failed,
  count(DISTINCT target_addr) FILTER (WHERE NOT ({cur}) AND ` + healthFailed + `) AS prev_failed_targets,
  round(quantile_cont(` + healthMS + `, 0.95) FILTER (WHERE NOT ({cur})), 1) AS prev_p95_ms
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS checks,
         count(*) FILTER (WHERE ` + healthFailed + `) AS failed,
         count(DISTINCT target_addr) AS targets,
         count(DISTINCT target_addr) FILTER (WHERE ` + healthFailed + `) AS failed_targets,
         round(quantile_cont(` + healthMS + `, 0.95), 1) AS p95_ms
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(checks, 0) AS checks, coalesce(checks - failed, 0) AS passed, coalesce(failed, 0) AS failed,
       targets, failed_targets, p95_ms -- none where no check was made: checks can be further apart than buckets
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	// Each stretch a target failed its checks in: those that go on first,
	// then the longest.
	"outages": `WITH ` + healthSpells + `, top AS (
  SELECT s.*, ` + healthState + ` AS state, ` + healthNew + ` AS fresh
  FROM s JOIN seen USING (lb, tg, target), newest
  ORDER BY (` + healthState + ` = 'still failing') DESC, s.ended - s.began DESC, s.failed DESC, s.began DESC, s.target
  LIMIT 15
), made AS (
  -- Every check made of the target in that time, failed or not.
  SELECT top.lb, top.tg, top.target, top.spell, count(*) AS checks
  FROM top JOIN {t} ON ` + healthTarget + ` = top.target AND ` + healthGroup + ` = top.tg AND ` + healthLB + ` = top.lb
   AND time >= top.began AND time <= top.ended
  WHERE {where}
  GROUP BY 1, 2, 3, 4
)
SELECT target, tg AS target_group, reason AS error, coalesce(CAST(code AS VARCHAR), 'no answer') AS rcode,
       strftime(began, '%b %d %H:%M') AS began, round(epoch(ended - began) / 60, 1) AS minutes,
       failed, checks, round(100.0 * failed / checks, 1) AS "failed %", nodes,
       state || CASE WHEN fresh THEN ' (new target)' ELSE '' END AS note
FROM top JOIN made USING (lb, tg, target, spell)
ORDER BY (state = 'still failing') DESC, ended - top.began DESC, failed DESC, top.began DESC, target`,

	"failures": `SELECT ` + healthReason + ` AS error, count(*) AS checks,
       count(DISTINCT target_addr) AS targets, count(DISTINCT ip_address) AS nodes,
       mode(target_group_id ORDER BY target_group_id) AS target_group,
       mode(target_addr ORDER BY target_addr) AS target,
       mode(` + healthCode + ` ORDER BY ` + healthCode + `) AS rcode,
       strftime(min(time), '%b %d %H:%M') AS first_seen,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND ` + healthFailed + `
GROUP BY 1
ORDER BY checks DESC, error
LIMIT 15`,

	"targets": `WITH ` + healthNow + `, g AS (
  SELECT ` + healthLB + ` AS lb, ` + healthGroup + ` AS tg, ` + healthTarget + ` AS target, count(*) AS checks,
         count(*) FILTER (WHERE ` + healthFailed + `) AS failed,
         mode(` + healthReason + ` ORDER BY ` + healthReason + `) AS error,
         round(quantile_cont(` + healthMS + `, 0.95), 1) AS p95_ms,
         max(time) FILTER (WHERE ` + healthFailed + `) AS last_failed
  FROM {t}
  WHERE {where}
  GROUP BY 1, 2, 3
)
SELECT target, tg AS target_group, checks, failed, round(100.0 * failed / checks, 1) AS "failed %", error,
       CASE WHEN failing IS NOT NULL THEN 'failing'
            WHEN seen.last < newest.last - seen.gap THEN 'no longer checked'
            ELSE 'passing' END AS now,
       p95_ms, strftime(last_failed, '%b %d %H:%M') AS last_failed
FROM g JOIN seen USING (lb, tg, target), newest
ORDER BY failed DESC, checks DESC, target, target_group
LIMIT 15`,

	// down_at_once: the most targets that passed no check in the same five
	// minutes, of those checked in them, whatever the filters.
	"target_groups": `WITH up AS (
  SELECT ` + healthLB + ` AS lb, ` + healthGroup + ` AS target_group, time_bucket(INTERVAL 5 MINUTE, time) AS five, target_addr,
         bool_or(status = 'PASS') AS passed
  FROM {t}
  WHERE {in_range}
  GROUP BY ALL
), fives AS (
  SELECT lb, target_group, five, count(*) AS n, count(*) FILTER (WHERE NOT passed) AS down
  FROM up
  GROUP BY ALL
), most AS (
  SELECT lb, target_group, arg_max(down || ' of ' || n, down / n + down / 1e6) FILTER (WHERE down > 0) AS down_at_once
  FROM fives
  GROUP BY ALL
), g AS (
  SELECT ` + healthLB + ` AS lb, ` + healthGroup + ` AS target_group, count(*) AS checks,
         count(*) FILTER (WHERE ` + healthFailed + `) AS failed,
         round(100.0 * count(*) FILTER (WHERE ` + healthFailed + `) / count(*), 1) AS "failed %",
         mode(` + healthReason + ` ORDER BY ` + healthReason + `) AS error,
         count(DISTINCT target_addr) AS targets,
         count(DISTINCT target_addr) FILTER (WHERE ` + healthFailed + `) AS failed_targets,
         round(quantile_cont(` + healthMS + `, 0.95), 1) AS p95_ms
  FROM {t}
  WHERE {where}
  GROUP BY 1, 2
)
SELECT target_group, checks, failed, "failed %", error, targets, failed_targets, coalesce(down_at_once, '-') AS down_at_once, p95_ms
FROM g LEFT JOIN most USING (lb, target_group)
ORDER BY failed DESC, checks DESC, target_group
LIMIT 15`,

	"nodes": `SELECT ` + healthNode + ` AS node, count(*) AS checks,
       count(*) FILTER (WHERE ` + healthFailed + `) AS failed,
       round(100.0 * count(*) FILTER (WHERE ` + healthFailed + `) / count(*), 1) AS "failed %",
       count(DISTINCT target_addr) FILTER (WHERE ` + healthFailed + `) AS failed_targets,
       mode(` + healthReason + ` ORDER BY ` + healthReason + `) AS error,
       round(quantile_cont(` + healthMS + `, 0.95), 1) AS p95_ms
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY failed DESC, checks DESC, node
LIMIT 15`,

	"codes": `SELECT ` + healthCode + ` AS rcode, count(*) AS checks,
       count(*) FILTER (WHERE ` + healthFailed + `) AS failed,
       count(DISTINCT target_addr) AS targets
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY checks DESC, rcode
LIMIT 15`,

	"requests": `SELECT time, ` + healthOutcome + ` AS outcome, ` + healthReason + ` AS error, ` + healthCode + ` AS rcode,
       target_addr AS target, target_group_id AS target_group, ip_address AS node, round(latency * 1000, 1) AS ms, "type" AS protocol
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, target_group, target, node
LIMIT 50`,
}

func init() {
	const kind = "alb-health"
	boards[kind] = &boardSpec{
		kind: kind,
		// The load balancer checks its own targets: no client.
		group:  "elb",
		target: healthTarget,
		labels: logformat.DashLabels{Group: "Load balancer", GroupAll: "All load balancers", Target: "Target", Targets: "Targets"},
		filters: map[string]string{
			"action":       healthOutcome, // passed or failed
			"error":        healthReason,
			"rcode":        healthCode,
			"target_group": healthGroup,
			"node":         healthNode,
		},
	}
	boardQueries[kind] = healthQueries
	boardLatest[kind] = healthFailed
	boardBad[kind] = boardMeasure{healthFailed, "failed", "checks"}
	boardDims[kind] = []changeDim{
		{key: "action", label: "Outcome", expr: healthOutcome, trivial: true},
		{key: "error", label: "Reason", expr: healthReason},
		{key: "target", label: "Target", expr: healthTarget, rates: true},
		{key: "target_group", label: "Target group", expr: healthGroup, rates: true},
		{key: "node", label: "Load balancer node", expr: healthNode, rates: true},
		{key: "rcode", label: "Response code", expr: healthCode},
		{key: "group", label: "Load balancer", expr: "{group}", rates: true},
	}
}

// HealthOutage is a stretch of failed health checks of one target, as the
// ALB dashboard's charts mark it.
type HealthOutage struct {
	Time   string `json:"time"`  // the first failed check
	Until  string `json:"until"` // the last
	Target string `json:"target"`
	Group  string `json:"target_group"`
	Reason string `json:"reason"`
	Failed int64  `json:"failed"` // checks
	Nodes  int64  `json:"nodes"`  // the load balancer's, whose checks failed
	State  string `json:"state"`  // passing again, still failing or no longer checked
	Table  string `json:"table"`  // the health check log table it is in

	addr string // the target as the access logs write it, or ""
}

const (
	// maxHealthMarks is the most outages the dashboard marks: the longest.
	maxHealthMarks = 50
	// minHealthMark is the fewest failed checks that make one: fewer than
	// a target group's usual thresholds take a target out.
	minHealthMark = 3
	// healthStarting is how long a new target may fail its checks before
	// that is more than starting.
	healthStarting = "INTERVAL 10 MINUTE"
)

// healthAddr is a target as the access logs write it, brackets or not.
const healthAddr = "coalesce(target_ip || ':' || CAST(target_port AS VARCHAR), target_addr)"

// healthTable is the table of an ALB dashboard's health check logs, or "".
func (e *Engine) healthTable(format *logformat.Format) string {
	if format == logformat.ALB {
		for _, t := range e.tablesNow() {
			if t.format == logformat.ALBHealthChecks {
				return t.name // there is one table per format
			}
		}
	}
	return ""
}

// healthWhere is the checks of an ALB dashboard's targets, by its filters,
// which come from the request: bound, never SQL text.
func healthWhere(group, target string, from, to time.Time, args *sqlArgs) string {
	where := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	if group != "" {
		where += " AND elb = " + args.bind(group)
	}
	if target != "" {
		where += " AND " + healthAddr + " = " + args.bind(target)
	}
	return where
}

// healthOutages are the outages of an ALB dashboard's targets in [from,
// to), oldest first; nil without health check logs. Those of a target that
// failed only while it was starting are left out: every deploy has them.
// With during, only those that went on in it.
func (e *Engine) healthOutages(ctx context.Context, format *logformat.Format, group, target string, from, to time.Time, during ...time.Time) ([]HealthOutage, error) {
	table := e.healthTable(format)
	if table == "" {
		return nil, nil
	}
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	var args sqlArgs
	where := healthWhere(group, target, from, to, &args)
	then := "true"
	if len(during) == 2 {
		then = fmt.Sprintf("s.began < %s AND s.ended >= %s", tsLiteral(during[1]), tsLiteral(during[0]))
	}
	rows, err := e.db.QueryContext(ctx, strings.NewReplacer("{t}", table, "{where}", where, "{in_range}", inRange, "{from}", tsLiteral(from)).Replace(
		`WITH `+healthSpells+`, marks AS (
  SELECT s.*, `+healthState+` AS state
  FROM s JOIN seen USING (lb, tg, target), newest
  WHERE s.failed >= `+fmt.Sprint(minHealthMark)+` AND `+then+` AND NOT (`+healthNew+` AND `+healthState+` = 'passing again' AND s.ended - s.began < `+healthStarting+`)
  ORDER BY s.ended - s.began DESC, s.failed DESC, s.began, s.target
  LIMIT `+fmt.Sprint(maxHealthMarks)+`
)
SELECT began, ended, left(target, 300), left(tg, 300), left(reason, 100), failed, nodes, state, coalesce(addr, '')
FROM marks
ORDER BY began, target`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HealthOutage{}
	for rows.Next() {
		var began, ended sql.NullTime
		o := HealthOutage{Table: table}
		if err := rows.Scan(&began, &ended, &o.Target, &o.Group, &o.Reason, &o.Failed, &o.Nodes, &o.State, &o.addr); err != nil {
			return nil, err
		}
		if !began.Valid || !ended.Valid {
			continue
		}
		o.Time, o.Until = began.Time.UTC().Format(time.RFC3339), ended.Time.UTC().Format(time.RFC3339)
		out = append(out, o)
	}
	return out, rows.Err()
}
