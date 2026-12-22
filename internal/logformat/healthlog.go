package logformat

import (
	"regexp"
	"strings"
)

// ALBHealthChecks is the Application Load Balancer health check log: a
// line for each check a load balancer node made of a target, whether it
// passed, and why not. Access logs leave these requests out. AWS writes
// them to a prefix of their own, in files named like the access logs with
// health_check_log_ in front.
var ALBHealthChecks = func() *Format {
	f := &Format{
		Name:   "alb-health",
		Title:  "Application Load Balancer health check log",
		Table:  "alb_health_check_logs",
		byName: isHealthLog,
		byLines: anyLine(regexp.MustCompile(
			`^[a-z][a-z0-9]* \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z (-?[0-9.]+|-) [^ ]+ [^ ]+ (PASS|FAIL) (\d+|-) [A-Za-z-]+( |$)`)),
		Samples: []Sample{
			{"Checks and failures per day", `SELECT day, target_group_id, count(*) AS checks,
       count(*) FILTER (WHERE status = 'FAIL') AS failed,
       count(DISTINCT target_addr) AS targets,
       count(DISTINCT target_addr) FILTER (WHERE status = 'FAIL') AS failed_targets
FROM {table}
GROUP BY ALL
ORDER BY day, target_group_id;`},
			{"Why checks failed", `SELECT target_group_id, reason_code, status_code, count(*) AS checks,
       count(DISTINCT target_addr) AS targets, min(time) AS first_seen, max(time) AS last_seen
FROM {table}
WHERE status = 'FAIL'
GROUP BY ALL
ORDER BY checks DESC;`},
			{"Each target's last check, from each load balancer node", `SELECT target_group_id, target_addr, ip_address AS node, max(time) AS last_check,
       arg_max(status, time) AS status, arg_max(reason_code, time) AS reason_code
FROM {table}
GROUP BY ALL
ORDER BY status, target_group_id, target_addr, node;`},
			{"Failed checks per minute", `SELECT date_trunc('minute', time) AS minute, target_group_id,
       count(*) FILTER (WHERE status = 'FAIL') AS failed, count(*) AS checks
FROM {table}
GROUP BY ALL
HAVING failed > 0
ORDER BY minute, target_group_id;`},
			{"Slow checks", `SELECT target_group_id, target_addr, count(*) AS checks,
       round(quantile_cont(latency, 0.50) * 1000, 1) AS p50_ms,
       round(quantile_cont(latency, 0.95) * 1000, 1) AS p95_ms,
       round(max(latency) * 1000, 1) AS max_ms
FROM {table}
WHERE latency >= 0
GROUP BY ALL
ORDER BY p95_ms DESC
LIMIT 50;`},
			{"5xx answers while a target failed its checks (with the access logs)", `-- Needs the access logs loaded too, as alb_logs.
WITH failing AS (
  SELECT elb, target_ip, target_port, date_trunc('minute', time) AS minute, count(*) AS failed_checks
  FROM {table}
  WHERE status = 'FAIL'
  GROUP BY ALL
)
SELECT f.minute, f.elb, f.target_ip, any_value(f.failed_checks) AS failed_checks, count(a.time) AS requests,
       count(a.time) FILTER (WHERE a.elb_status_code >= 500) AS errors_5xx
FROM failing f
LEFT JOIN alb_logs a ON a.elb = f.elb AND a.target_ip = f.target_ip
  AND a.time >= f.minute AND a.time < f.minute + INTERVAL 1 MINUTE
GROUP BY ALL
ORDER BY f.minute, f.target_ip;`},
			unparsedSample(),
		},
	}
	// The target's port is last, after an address that may be IPv6, in
	// brackets or not. A Lambda function has an ARN there, and neither.
	const isAddr = `NOT starts_with(m.target_addr, 'arn:')`
	regexSpec{
		required: []rfield{
			tok("type"), custom(reISOTime, "time"), tok("latency"), tok("target_addr"), tok("target_group_id"),
			tok("status"), tok("status_code"), tok("reason_code"),
		},
		// The first logs had the eight above.
		optional: []rfield{tok("elb"), tok("ip_address")},
		key:      "time",
		cols: []col{
			{"type", mStr("type"), "Kind of check: http, https, h2, grpc or lambda"},
			{"time", mISOTime("time"), "When the check started (UTC)"},
			{"elb", "coalesce(" + mStr("elb") + ", NULLIF(regexp_replace(regexp_extract(filename, " + SQLString(healthLogELB) + `, 1), '\.', '/', 'g'), ''))`,
				"Load balancer, as app/<name>/<id>, as alb_logs.elb has it (from the file's name, where the line doesn't say)"},
			{"target_group_id", mStr("target_group_id"), "Name of the target group"},
			{"target_addr", mStr("target_addr"), "The target checked: its address and port, or a Lambda function's ARN"},
			{"target_ip", "CASE WHEN " + isAddr + " THEN NULLIF(NULLIF(regexp_replace(regexp_replace(m.target_addr, ':[0-9]+$', ''), '[\\[\\]]', '', 'g'), ''), '-') END",
				"The target's IP address (NULL for a Lambda function)"},
			{"target_port", "CASE WHEN " + isAddr + " THEN TRY_CAST(NULLIF(regexp_extract(m.target_addr, ':([0-9]+)$', 1), '') AS INTEGER) END", "The port checked"},
			{"status", mStr("status"), "PASS or FAIL"},
			{"status_code", mNum("status_code", "INTEGER"), "Status code the target answered with (NULL when it didn't)"},
			{"reason_code", mStr("reason_code"), "Why the check failed, such as TimedOut or ResponseCodeMismatch (NULL when it passed)"},
			{"latency", mNum("latency", "DOUBLE"), "Seconds the check took"},
			{"ip_address", "coalesce(" + mStr("ip_address") + ", NULLIF(regexp_extract(filename, " + SQLString(healthLogNode) + ", 1), ''))",
				"IP address of the load balancer node that made the check (from the file's name, where the line doesn't say)"},
			{"extra", "NULLIF(trim(m.extra), '')", "Fields added after this version of local-athena"},
			{"day", "CAST(" + mISOTime("time") + " AS DATE)", "Date of the check (UTC)"},
		},
	}.apply(f)
	return f
}()

// A health check log's file name has the load balancer and its node:
// health_check_log_<account>_elasticloadbalancing_<region>_app.<name>.<id>_<end>_<ip>_<random>.log.gz.
const (
	healthLogELB  = `health_check_log[._][0-9]+_elasticloadbalancing_[a-z0-9-]+_((?:app|net)\.[A-Za-z0-9-]+\.[0-9a-f]+)_`
	healthLogNode = `health_check_log[._][0-9]+_elasticloadbalancing_[^/]*_[0-9]{8}T[0-9]{4}Z_([0-9A-Fa-f.:]+)_`
)

// isHealthLog reports whether base is a health check log's name. As with
// connection logs, a dot is taken after the prefix too.
func isHealthLog(base string) bool {
	return (strings.HasPrefix(base, "health_check_log_") || strings.HasPrefix(base, "health_check_log.")) &&
		strings.Contains(base, "_elasticloadbalancing_")
}
