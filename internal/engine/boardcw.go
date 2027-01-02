package engine

import (
	"strings"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
)

// The board of CloudWatch Logs events: what applications and Lambda
// functions wrote, by how serious each event is.

// cwSays are how a plain-text event with no level in it says that it is an
// error, and a warning: how languages write what nothing caught, and how
// loggers mark a line in words cloudwatch.go doesn't take for a level. Each
// is what the event starts with, after the time if it has one, so an event
// that only quotes an error isn't one. All of an event's first line at most
// is read for them. What is hidden in an event reads as 0 (cwRead), so the
// name of a class may be one.
var cwSays = struct{ err, warn string }{
	err: strings.Join([]string{
		// Python; Java, Kotlin and Scala, whose loggers write "SEVERE: "; and
		// Node.js, Deno and Dart. "ValueError: …", "java.lang.…Exception: …",
		// "App\Exceptions\X…Exception: …", Rails' "NoMethodError (…):" and
		// "ActiveRecord::RecordNotFound (…):".
		`Traceback \(most recent call last\)`,
		`Exception in thread `, `SEVERE: `, `Terminating due to java\.lang\.`, `# A fatal error has been detected by the Java Runtime`,
		`(error: |\(node:\d+\) )?(Unhandled |Uncaught |UnhandledPromiseRejection)`,
		`[\w.$:\\]*(Error|Exception)\b(\s*(:|$)|\s\([^\n]*\):?\s*(\n|$))`,
		`[A-Z0]\w*(::[A-Z0]\w*)+ \([^\n]*\):\s*(\n|$)`,
		// Ruby: "app.rb:3:in 'Shop#pay': no card (CardError)", and Logger's
		// "E, [2026-12-21T05:00:00.000000 #1] ERROR -- : …".
		"[^\\s:]+\\.(rb|ru|rake|erb):\\d+:in [`''][^\\n]*(\\([A-Z0][\\w:]*\\)|: unhandled exception)\\s*(\\n|$)",
		`[EF], \[\d{4}-[^\]\n]*\]\s`,
		// PHP, as it logs and as it shows an error, alone and through
		// PHP-FPM; and Monolog (Laravel, Symfony): "production.ERROR: …".
		`((NOTICE: )?PHP message: )?PHP (Fatal|Parse|Core|Compile|Recoverable fatal) error:`, `(Parse|Fatal) error: `,
		`[\w-]+\.(ERROR|CRITICAL|ALERT|EMERGENCY): `,
		// Rust, Go (and the loggers glog and klog: "E1221 05:00:00.000000
		// 1 main.go:7] …"), Zig, and Swift.
		`thread ''[^''\n]*'' (\(\d+\) )?panicked at `, `thread \d+ panic: `,
		`panic: `, `fatal error: `, `runtime error: `, `http: panic serving `, `[EF]\d{4} \d\d:\d\d:\d\d\.\d+\s`,
		`[^\s:]+\.swift:\d+: Fatal error`,
		// .NET: the console's "fail: Shop.Pay[13]", Serilog's "[05:00:00 ERR]"
		// and Lambda's.
		`(fail|crit): [\w.]+\[\d+\]`, `\[\d\d:\d\d:\d\d (ERR|FTL)\]`, `[0-9a-f-]{36}\t(fail|crit)\t`,
		// Elixir and Erlang, Perl's die (and its warn, which reads the same),
		// R, and Clojure.
		`\*\* \([A-Z0][^)\n]*\) `, `=(ERROR|CRASH|SUPERVISOR) REPORT====`,
		`[^\n]* at \S+\.(pl|pm|cgi|psgi) line \d+[.,]`,
		`Error in [^\n]*: `, `Execution error (\([\w.]+\) )?at `,
		// C and C++, and what a shell or the kernel says of any process.
		`([^\n]*: line \d+:\s+\d+ )?(Segmentation fault|Bus error|Illegal instruction|Aborted|Killed)\b\s*(\(core dumped\)|\n|$)`,
		`([^\n]*: line \d+:\s+\d+ )(Segmentation fault|Bus error|Illegal instruction|Aborted|Killed) `,
		`terminate called `, `[^\n]*: Assertion [^\n]* failed\.`, `==\d+==\s?ERROR: `, `Out of memory: Killed process `,
		`\*\*\* (stack smashing|buffer overflow) detected `, `(free|malloc|realloc|munmap_chunk)\(\): `, `(double free|corrupted size|malloc_consolidate)`,
		// nginx and Apache ("[error]", "[php:error]"), zap, and command-line
		// programs.
		`\[([\w-]+:)?(error|crit|critical|alert|emerg|fatal)\]`, `(error|fatal|panic|dpanic)\t`, `(error|fatal): +\S+ +\S`,
	}, "|"),
	warn: strings.Join([]string{
		`((NOTICE: )?PHP message: )?PHP Warning:`, `Warning: `, `[\w-]+\.WARNING: `, `W, \[\d{4}-[^\]\n]*\]\s`, `W\d{4} \d\d:\d\d:\d\d\.\d+\s`,
		`warn: [\w.]+\[\d+\]`, `\[\d\d:\d\d:\d\d WRN\]`, `[0-9a-f-]{36}\twarn\t`, `\[([\w-]+:)?(warn|warning)\]`, `(warn|warning)\t`, `(warn|warning): +\S`,
		`\(node:\d+\) (\[\w+\] )?([A-TV-Z]\w*)?Warning\b`, `[^\n:]*\.py:\d+: \w*Warning: `,
		// Perl's own warnings, before what else it says "at x.pl line 3."
		`(Use of uninitialized value|Argument [^\n]* isn''t numeric|Odd number of elements|Useless use of|Deep recursion on|Subroutine [^\n]* redefined)\b`,
	}, "|"),
}

// cwTime is the time an event may start with: "2026-12-21T05:00:00.000Z ",
// "2026/12/21 05:00:00 ", "[21-Dec-2026 05:00:00 UTC] ",
// "[Mon Dec 21 05:00:00.000000 2026] " or "05:00:00.000 ".
const cwTime = `(\[[^\]\n]*\d\d:\d\d:\d\d[0-9.,]*(Z| ?[+-]\d\d:?\d\d| [A-Z]{2,5}| \d{4})?\]:?\s+|\[?(\d{4}[-/]\d\d[-/]\d\d[T ])?\d\d:\d\d:\d\d[0-9.,]*(Z| ?[+-]\d\d:?\d\d)?\]?\s+)`

// cwRead is an event's text as those patterns read it: what is hidden in it
// (--hide-paths) may have been a number, a name or a file.
const cwRead = `replace(left(message, 2000), '` + hidepaths.Hidden + `', '0')`

// cwStarts: the event's text starts with one of these, after its time.
func cwStarts(says string) string {
	return `regexp_matches(` + cwRead + `, '^\s*` + cwTime + `?(` + says + `)')`
}

var (
	// cwReport: Lambda's own summary of an invocation, one each.
	cwReport = `coalesce(platform_event IN ('REPORT', 'platform.report'), false)`
	// cwRanOut and cwDied: a Lambda invocation that ran out of time, and
	// one that died. In the text format they are lines of their own, beside
	// the REPORT line, which is not counted again; in JSON, the report's
	// status says.
	cwRanOut = `coalesce(CASE WHEN platform_event = 'platform.report' THEN fields->'record'->>'status' = 'timeout'
      WHEN platform_event IS NULL THEN contains(message, 'Task timed out after ') END, false)`
	cwDied = `coalesce(CASE WHEN platform_event = 'platform.report' THEN fields->'record'->>'status' IN ('error', 'failure')
      WHEN platform_event IS NULL THEN regexp_matches(message, 'Runtime exited |Runtime\.ExitError|Process exited before completing request') END, false)`
	// cwTimeout and cwCrash are those two, of a stored event: it is an error
	// or a warning then, which is quicker to see first.
	cwTimeout = `(CASE WHEN kind <> 'other' THEN ` + cwRanOut + ` ELSE false END)`
	cwCrash   = `(CASE WHEN kind <> 'other' THEN ` + cwDied + ` ELSE false END)`
	// cwUnhandled: a Lambda invocation whose function threw, as AWS's Python
	// and Node.js runtimes write it in the text format, once each: "[ERROR]
	// KeyError: 'id'" with its traceback, and "Invoke Error" with the error
	// as JSON. (A logger's own [ERROR] lines have a tab after it.) In JSON,
	// cwDied has them. A Node.js error no promise caught ends the runtime,
	// which cwDied has too.
	cwUnhandled = `coalesce(platform_event IS NULL AND regexp_matches(replace(message, '` + hidepaths.Hidden + `', '0'),
      '(?s)^\[ERROR\] [\w.]+(: .*)?\sTraceback \(most recent call last\):|^[^\t\n]*\t[^\t\n]*\tERROR\tInvoke Error\b'), false)`
	// cwSerious is how serious an event is: error, warning or other. It goes by
	// the level; 40, 50 and 60 are pino's. An event with no level is one of
	// them only when it starts as they do (cwSays).
	cwSerious = `(CASE WHEN level IN ('ERROR', 'FATAL', 'PANIC', 'SEVERE', 'ALERT', 'EMERG', 'EMERGENCY', '50', '60') THEN 'error'
    WHEN level IN ('WARN', '40') THEN 'warning'
    WHEN ` + cwRanOut + ` OR ` + cwDied + ` THEN 'error'
    WHEN level IS NOT NULL OR platform_event IS NOT NULL OR message IS NULL THEN 'other'
    WHEN ` + cwStarts(cwSays.warn) + ` THEN 'warning'
    WHEN ` + cwStarts(cwSays.err) + ` THEN 'error'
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
      '^(\[[A-Z]+\]\s+)?` + cwTime + `([0-9a-f-]{36}\s+)?([A-Z]+\t)?', ''),
      '[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F-]{22}|0x[0-9a-fA-F]+|\b[0-9a-f]{12,}\b|\d+(\.\d+)*', '#', 'g'),
      '[\s\p{Cc}\x{FFFD}]+', ' ', 'g'), 200))`
)

// cwKind is an event's cwSerious, as stored.
const cwKind = "kind"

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
       mode(log_group ORDER BY log_group) FILTER (WHERE cur) AS log_group,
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

	"streams": `SELECT log_stream AS stream, mode(log_group ORDER BY log_group) AS log_group, count(*) AS events,
       count(*) FILTER (WHERE {cw_kind} = 'error') AS errors,
       round(sum(strlen(message)) / 1e6, 1) AS mb,
       strftime(max(time), '%b %d %H:%M') AS last_seen
FROM {t}
WHERE {where} AND log_stream IS NOT NULL
GROUP BY log_stream
ORDER BY errors DESC, events DESC, stream
LIMIT 15`,

	// Errors and warnings, or in a log that has none, all there is. The
	// address in a line leads to what it did in the other logs.
	"requests": `SELECT time, kind, level, log_group, request_id, client_ip, left(message, 500) AS message
FROM (
  SELECT time, {cw_kind} AS kind, level, log_group, request_id, client_ip, left(message, 2000) AS message, event_id
  FROM {t}
  WHERE {where}
  ORDER BY {cw_first}time DESC, event_id DESC
  LIMIT 50
){cw_only}
ORDER BY time DESC, event_id DESC`,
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
	madeCols["cloudwatch"] = map[string]string{"kind": cwSerious, "login": whoRead(1), "client_ip": whoRead(2), "username": whoRead(3), "browser": whoRead(4)}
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
