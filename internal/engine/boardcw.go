package engine

import "github.com/pcmerc/local-athena/internal/logformat"

// The board of CloudWatch Logs events: what applications and Lambda
// functions wrote, by how serious each event is.

const (
	// cwReport: Lambda's own summary of an invocation, one each.
	cwReport = `coalesce(platform_event IN ('REPORT', 'platform.report'), false)`
	// cwTimeout and cwCrash: a Lambda invocation that ran out of time, and
	// one that died. In the text format they are lines of their own, beside
	// the REPORT line, which is not counted again; in JSON, the report's
	// status says.
	cwTimeout = `coalesce(CASE WHEN platform_event = 'platform.report' THEN fields->'record'->>'status' = 'timeout'
      WHEN platform_event IS NULL THEN contains(message, 'Task timed out after ') END, false)`
	cwCrash = `coalesce(CASE WHEN platform_event = 'platform.report' THEN fields->'record'->>'status' IN ('error', 'failure')
      WHEN platform_event IS NULL THEN regexp_matches(message, 'Runtime exited |Runtime\.ExitError|Process exited before completing request') END, false)`
	// cwUnhandled: a Lambda invocation whose function threw, as AWS's Python
	// and Node.js runtimes write it in the text format, once each: "[ERROR]
	// KeyError: 'id'" with its traceback, and "Invoke Error" with the error
	// as JSON. (A logger's own [ERROR] lines have a tab after it.) In JSON,
	// cwCrash has them. A Node.js error no promise caught ends the runtime,
	// which cwCrash has too.
	cwUnhandled = `coalesce(platform_event IS NULL AND regexp_matches(message,
      '(?s)^\[ERROR\] [\w.]+(: .*)?\sTraceback \(most recent call last\):|^[^\t\n]*\t[^\t\n]*\tERROR\tInvoke Error\b'), false)`
	// cwKind is how serious an event is: error, warning or other. It goes by
	// the level; 40, 50 and 60 are pino's. An event with no level is an
	// error only when it starts as an exception or a crash does.
	cwKind = `(CASE WHEN level IN ('ERROR', 'FATAL', 'PANIC', 'SEVERE', 'ALERT', 'EMERG', 'EMERGENCY', '50', '60') THEN 'error'
    WHEN level IN ('WARN', '40') THEN 'warning'
    WHEN ` + cwTimeout + ` OR ` + cwCrash + ` THEN 'error'
    WHEN level IS NULL AND platform_event IS NULL
      AND regexp_matches(message, '^\s*(Traceback \(most recent call last\)|Exception in thread |Unhandled |Uncaught |panic: |[\w.$]*(Error|Exception)\b\s*(:|$))') THEN 'error'
    ELSE 'other' END)`
	// cwText is what an event says: a JSON event's message, else all of it.
	// Lambda's own events in JSON have none: their kind and status do.
	cwText = `coalesce(CASE WHEN platform_event LIKE 'platform.%' THEN concat_ws(': ', platform_event, fields->'record'->>'status', fields->'record'->>'errorType') END,
      NULLIF(fields->>'msg', ''), NULLIF(fields->>'message', ''), NULLIF(fields->>'errorMessage', ''), NULLIF(fields->>'error', ''), message)`
	// cwPattern is that with what differs from one event to the next taken
	// out, so the same error is one row: the time, request ID and level
	// before it, and e-mail addresses, IDs and numbers in it (as #). Control
	// characters and line ends are spaces: a filter's value has none.
	cwPattern = `trim(left(regexp_replace(regexp_replace(regexp_replace(left(` + cwText + `, 2000),
      '^(\[[A-Z]+\]\s+)?\d{4}-\d\d-\d\d[T ][0-9:.,]+Z?\s+([0-9a-f-]{36}\s+)?([A-Z]+\t)?', ''),
      '[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F-]{22}|0x[0-9a-fA-F]+|\b[0-9a-f]{12,}\b|\d+(\.\d+)*', '#', 'g'),
      '[\s\p{Cc}\x{FFFD}]+', ' ', 'g'), 200))`
)

// The CloudWatch board's queries.
var cwQueries = map[string]string{
	"totals": `SELECT
  count(*) FILTER (WHERE {cur}) AS events,
  count(*) FILTER (WHERE {cur} AND {cw_kind} = 'error') AS errors,
  count(*) FILTER (WHERE {cur} AND {cw_kind} = 'warning') AS warnings,
  count(DISTINCT log_group) FILTER (WHERE {cur}) AS log_groups,
  count(DISTINCT log_group) FILTER (WHERE {cur} AND {cw_kind} = 'error') AS error_groups,
  coalesce(sum(strlen(message)) FILTER (WHERE {cur}), 0) AS bytes,
  count(*) FILTER (WHERE {cur} AND {cw_report}) AS invocations,
  count(DISTINCT function_name) FILTER (WHERE {cur} AND {cw_report}) AS functions,
  count(*) FILTER (WHERE {cur} AND {cw_timeout}) AS timeouts,
  count(*) FILTER (WHERE {cur} AND {cw_crash}) AS crashes,
  count(init_duration_ms) FILTER (WHERE {cur}) AS cold_starts,
  round(quantile_cont(duration_ms, 0.5) FILTER (WHERE {cur}), 1) AS p50_ms,
  round(quantile_cont(duration_ms, 0.95) FILTER (WHERE {cur}), 1) AS p95_ms,
  count(*) FILTER (WHERE NOT ({cur})) AS prev_events,
  count(*) FILTER (WHERE NOT ({cur}) AND {cw_kind} = 'error') AS prev_errors,
  count(*) FILTER (WHERE NOT ({cur}) AND {cw_kind} = 'warning') AS prev_warnings,
  coalesce(sum(strlen(message)) FILTER (WHERE NOT ({cur})), 0) AS prev_bytes,
  count(*) FILTER (WHERE NOT ({cur}) AND {cw_report}) AS prev_invocations,
  count(*) FILTER (WHERE NOT ({cur}) AND ({cw_timeout} OR {cw_crash})) AS prev_lambda_failed,
  round(quantile_cont(duration_ms, 0.95) FILTER (WHERE NOT ({cur})), 1) AS prev_p95_ms
FROM {t}
WHERE {prev_where}`,

	"series": `WITH buckets AS (
  SELECT generate_series AS bucket
  FROM generate_series(time_bucket({interval}, {from}), {to} - INTERVAL '1 microsecond', {interval})
), agg AS (
  SELECT time_bucket({interval}, time{shift}) AS bucket,
         count(*) AS events,
         count(*) FILTER (WHERE {cw_kind} = 'other') AS other,
         count(*) FILTER (WHERE {cw_kind} = 'warning') AS warnings,
         count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
         count(*) FILTER (WHERE {cw_report}) AS invocations,
         round(quantile_cont(duration_ms, 0.95), 1) AS p95_ms
  FROM {t}
  WHERE {where}
  GROUP BY 1
)
SELECT bucket, coalesce(events, 0) AS events, coalesce(other, 0) AS other, coalesce(warnings, 0) AS warnings,
       coalesce(errors, 0) AS errors, coalesce(invocations, 0) AS invocations, p95_ms
FROM buckets LEFT JOIN agg USING (bucket)
ORDER BY bucket`,

	// The same message in the period compared with, beside it: 0 is new.
	"errors": `WITH m AS (
  SELECT {cw_pattern} AS pattern, {cw_kind} AS kind, log_group, log_stream, time, {cur} AS cur
  FROM {t}
  WHERE {prev_where} AND {cw_kind} <> 'other'
)
SELECT pattern, kind, count(*) FILTER (WHERE cur) AS events, count(*) FILTER (WHERE NOT cur) AS before,
       mode(log_group) FILTER (WHERE cur) AS log_group,
       count(DISTINCT log_stream) FILTER (WHERE cur) AS streams,
       strftime(min(time) FILTER (WHERE cur), '%b %d %H:%M') AS first_seen,
       strftime(max(time) FILTER (WHERE cur), '%b %d %H:%M') AS last_seen
FROM m
GROUP BY pattern, kind
HAVING count(*) FILTER (WHERE cur) > 0
ORDER BY kind, events DESC, pattern
LIMIT 20`,

	"log_groups": `SELECT log_group, count(*) AS events,
       count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
       round(100.0 * count(*) FILTER (WHERE {cw_kind} = 'error') / count(*), 1) AS "errors %",
       count(*) FILTER (WHERE {cw_kind} = 'warning') AS warnings,
       round(sum(strlen(message)) / 1e6, 1) AS mb,
       count(DISTINCT log_stream) AS streams
FROM {t}
WHERE {where} AND log_group IS NOT NULL
GROUP BY 1
ORDER BY errors DESC, events DESC, log_group
LIMIT 15`,

	"functions": `SELECT function_name AS "function", count(*) FILTER (WHERE {cw_report}) AS invocations,
       count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
       count(*) FILTER (WHERE {cw_timeout}) AS timeouts,
       count(*) FILTER (WHERE {cw_crash}) AS crashes,
       round(quantile_cont(duration_ms, 0.5), 1) AS p50_ms,
       round(quantile_cont(duration_ms, 0.95), 1) AS p95_ms,
       round(max(duration_ms), 1) AS max_ms,
       count(init_duration_ms) AS cold_starts,
       round(avg(init_duration_ms), 1) AS avg_cold_ms,
       round(100.0 * max(max_memory_used_mb / NULLIF(memory_size_mb, 0)), 0) AS "peak memory %",
       round(sum(billed_duration_ms / 1000 * memory_size_mb / 1024), 1) AS gb_seconds
FROM {t}
WHERE {where} AND function_name IS NOT NULL
GROUP BY function_name
ORDER BY timeouts + crashes DESC, errors DESC, invocations DESC, function_name
LIMIT 15`,

	"slowest": `SELECT request_id, function_name AS "function", duration_ms, init_duration_ms AS cold_ms,
       max_memory_used_mb AS memory_mb, memory_size_mb AS memory_size,
       strftime(time, '%b %d %H:%M:%S') AS ended
FROM {t}
WHERE {where} AND {cw_report} AND request_id IS NOT NULL AND duration_ms IS NOT NULL
ORDER BY duration_ms DESC, request_id
LIMIT 15`,

	"levels": `SELECT coalesce(level, '-') AS level, count(*) AS events,
       round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS "share %",
       count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
       count(DISTINCT log_group) AS log_groups
FROM {t}
WHERE {where}
GROUP BY 1
ORDER BY events DESC, level
LIMIT 15`,

	"streams": `SELECT log_stream AS stream, any_value(log_group) AS log_group, count(*) AS events,
       count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
       round(sum(strlen(message)) / 1e6, 1) AS mb,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND log_stream IS NOT NULL
GROUP BY log_stream
ORDER BY errors DESC, events DESC, stream
LIMIT 15`,

	"requests": `SELECT time, {cw_kind} AS kind, level, log_group, request_id, left(message, 500) AS message
FROM {t}
WHERE {where}{latest}
ORDER BY time DESC, event_id DESC
LIMIT 50`,
}

func init() {
	boards["cloudwatch"] = &boardSpec{
		kind:   "cloudwatch",
		group:  "log_group",
		labels: logformat.DashLabels{Group: "Log group", GroupAll: "All log groups"},
		filters: map[string]string{
			"action":   cwKind, // error, warning or other
			"level":    "coalesce(level, '-')",
			"function": "function_name",
			"stream":   "log_stream",
			"pattern":  cwPattern,
			"request":  "request_id",
		},
	}
	boardQueries["cloudwatch"] = cwQueries
	boardLatest["cloudwatch"] = cwKind + " <> 'other'"
	boardBad["cloudwatch"] = boardMeasure{cwKind + " = 'error'", "error", "events"}
	boardDims["cloudwatch"] = []changeDim{
		{key: "action", label: "Kind", expr: cwKind, trivial: true},
		{key: "level", label: "Level", expr: "coalesce(level, '-')", trivial: true},
		{key: "pattern", label: "Message", expr: "CASE WHEN " + cwKind + " <> 'other' THEN " + cwPattern + " END"},
		{key: "function", label: "Function", expr: "function_name", rates: true},
		{key: "stream", label: "Stream", expr: "log_stream", rates: true},
		{key: "group", label: "Log group", expr: "{group}", rates: true},
	}
}
