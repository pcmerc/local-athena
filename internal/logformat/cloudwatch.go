package logformat

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// CloudWatch is what local-athena pulls from a CloudWatch Logs group whose
// events are no format it knows (Lambda, ECS and other application output):
// one JSON object per line, an event each, as the cloudwatch: source writes
// them ({"timestamp", "ingestionTime", "logGroup", "logStream", "id",
// "message"}, the shape of CloudWatch's own subscription records).
var CloudWatch = func() *Format {
	// The message, and the JSON object in it: the whole message, or what
	// follows the time, request ID and level Lambda's Node.js runtime puts
	// before it.
	msg := "(j->>'message')"
	lambdaTSV := `'^\d{4}-\d\d-\d\dT[0-9:.]+Z\t([0-9a-f-]{36})\t([A-Z]+)\t'`
	fields := "CASE WHEN json_valid(" + msg + ") AND starts_with(ltrim(" + msg + "), '{') THEN json(" + msg + ")" +
		" WHEN regexp_matches(" + msg + ", " + lambdaTSV + "||'\\s*\\{') AND json_valid(regexp_replace(" + msg + ", " + lambdaTSV + ", ''))" +
		" THEN json(regexp_replace(" + msg + ", " + lambdaTSV + ", '')) END"
	lvl := func(key string) string { return "f->>" + SQLString(key) }
	raw := "upper(coalesce(" + strings.Join([]string{
		lvl("level"), lvl("severity"), lvl("levelname"), lvl("log.level"), lvl("log_level"), lvl("lvl"), "f->'log'->>'level'",
		"NULLIF(regexp_extract(" + msg + ", " + lambdaTSV + ", 2), '')",
		`NULLIF(regexp_extract(` + msg + `, '^\[(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\]', 1), '')`,
		`NULLIF(regexp_extract(` + msg + `, '(?i)\blevel=([a-z]+)', 1), '')`,
		`NULLIF(regexp_extract(` + msg + `, '^(?:\S+\s+){0,2}?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b', 1), '')`,
	}, ", ") + "))"
	level := "CASE " + raw + " WHEN 'WARNING' THEN 'WARN' WHEN 'ERR' THEN 'ERROR' WHEN 'CRITICAL' THEN 'FATAL' WHEN 'CRIT' THEN 'FATAL'" +
		" WHEN 'INFORMATION' THEN 'INFO' WHEN 'DBG' THEN 'DEBUG' ELSE " + raw + " END"
	uuid := `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	requestID := "coalesce(" + strings.Join([]string{
		lvl("requestId"), lvl("request_id"), lvl("AWSRequestId"), lvl("awsRequestId"), lvl("aws_request_id"), "f->'record'->>'requestId'",
		`NULLIF(regexp_extract(` + msg + `, '^(?:START|END|REPORT) RequestId: (` + uuid + `)', 1), '')`,
		`NULLIF(regexp_extract(` + msg + `, '\t(` + uuid + `)\t', 1), '')`,
		// "Task timed out after 3.00 seconds" and "Error: Runtime exited"
		// name theirs otherwise, and Java's log4j2 layout puts it after the time.
		`NULLIF(regexp_extract(` + msg + `, '^(?:RequestId: |\[?\d{4}-\d\d-\d\d[T ][0-9:.,]+Z?\]? +)(` + uuid + `)\b', 1), '')`,
	}, ", ") + ")"
	// Lambda's REPORT line, as text or in the JSON log format.
	report := func(text, key, typ string) string {
		return "coalesce(TRY_CAST(NULLIF(regexp_extract(" + msg + ", '^REPORT RequestId: .*\\t" + text + ": ([0-9.]+) (ms|MB)', 1), '') AS " + typ + ")," +
			" CASE WHEN f->>'type' = 'platform.report' THEN TRY_CAST(f->'record'->'metrics'->>" + SQLString(key) + " AS " + typ + ") END)"
	}
	platform := "CASE WHEN starts_with(" + msg + ", 'START RequestId:') THEN 'START'" +
		" WHEN starts_with(" + msg + ", 'END RequestId:') THEN 'END'" +
		" WHEN starts_with(" + msg + ", 'REPORT RequestId:') THEN 'REPORT'" +
		" WHEN starts_with(" + msg + ", 'INIT_START ') THEN 'INIT_START'" +
		" WHEN starts_with(f->>'type', 'platform.') THEN f->>'type' END"
	ts := "epoch_ms(TRY_CAST(j->>'timestamp' AS BIGINT))"
	cols := []col{
		{"time", ts, "When the event happened, as its sender stamped it (UTC)"},
		{"ingestion_time", "epoch_ms(TRY_CAST(j->>'ingestionTime' AS BIGINT))", "When CloudWatch Logs took the event in (UTC)"},
		{"log_group", "j->>'logGroup'", "Log group the event is in"},
		{"log_stream", "j->>'logStream'", "Log stream the event is in"},
		{"event_id", "j->>'id'", "CloudWatch's ID for the event"},
		{"message", msg, "The event, as it was sent"},
		{"fields", "f", "The message as JSON, when it is a JSON object (or one after Lambda's time, request ID and level): fields->>'user_id'"},
		{"level", "NULLIF(" + level + ", '')", "Log level, from the JSON or the text: DEBUG, INFO, WARN, ERROR, FATAL, ... (NULL when the event does not say)"},
		// Made by the engine, once what is hidden in the message is.
		{"kind", "CAST(NULL AS VARCHAR)", "How serious the event is: error, warning or other. From its level; for text with none, from how it starts (a traceback, \"panic: \", \"[error]\", ...); and a Lambda timeout or crash is an error"},
		// So are these.
		{"login", "CAST(NULL AS VARCHAR)", "What the event tells of a login: failed, worked, or active when it only names a user as at work; NULL for none of them. As log_login(message)"},
		{"username", "CAST(NULL AS VARCHAR)", "The user the event names, such as jane in \"User: jane\" or user=jane; NULL for none. As log_user(message)"},
		{"client_ip", "CAST(NULL AS VARCHAR)", "The address the event gives for whom it is about; NULL for none. As log_ip(message)"},
		{"browser", "CAST(NULL AS VARCHAR)", "The browser or app in the event's user agent, and what it runs on, such as Chrome on Windows; NULL when it has none. As log_browser(message)"},
		{"request_id", requestID, "Request ID, from the JSON or Lambda's layout"},
		{"function_name", "NULLIF(regexp_extract(j->>'logGroup', '^/aws/lambda/(.+)$', 1), '')", "Lambda function, for a /aws/lambda/ group"},
		{"platform_event", platform, "Lambda's own lines: START, END, REPORT, INIT_START (platform.* in the JSON log format); NULL for the function's output"},
		{"duration_ms", report("Duration", "durationMs", "DOUBLE"), "Lambda REPORT: milliseconds the invocation ran"},
		{"billed_duration_ms", report("Billed Duration", "billedDurationMs", "DOUBLE"), "Lambda REPORT: milliseconds billed"},
		{"memory_size_mb", report("Memory Size", "memorySizeMB", "INTEGER"), "Lambda REPORT: memory configured, MB"},
		{"max_memory_used_mb", report("Max Memory Used", "maxMemoryUsedMB", "INTEGER"), "Lambda REPORT: most memory used, MB"},
		{"init_duration_ms", report("Init Duration", "initDurationMs", "DOUBLE"), "Lambda REPORT: milliseconds the cold start took (NULL when warm)"},
		{"day", "CAST(" + ts + " AS DATE)", "Date of the event (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
), e AS (
    SELECT *, %s AS f
    FROM j
)`, rel, fields)
	}
	ok := "j->>'timestamp' IS NOT NULL AND j->>'message' IS NOT NULL AND TRY_CAST(j->>'timestamp' AS BIGINT) IS NOT NULL"
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM e
WHERE %s
`, selectList(cols), src, ok)
	}
	f := &Format{
		Name:    "cloudwatch",
		Title:   "CloudWatch Logs events",
		Table:   "cloudwatch_logs",
		Columns: columnsOf(cols),
		parse:   parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM e
WHERE j IS NULL OR NOT (%s)
`, src, ok)
		},
		byName: func(b string) bool {
			m := chunkName.FindStringSubmatch(b)
			return m != nil && m[4] == "cloudwatch"
		},
		byLines: anyLine(regexp.MustCompile(`^\{"timestamp":\d+,"ingestionTime":\d+,"logGroup":"`)),
		Samples: []Sample{
			{"Events and errors per hour", `SELECT date_trunc('hour', time) AS hour, log_group, count(*) AS events,
       count(*) FILTER (WHERE level IN ('ERROR', 'FATAL')) AS errors,
       count(*) FILTER (WHERE level = 'WARN') AS warnings
FROM {table}
GROUP BY ALL
ORDER BY hour, log_group;`},
			// Numbers, IDs and hex blobs differ from one event to the next;
			// without them, the same error is one row.
			{"Most common errors", `SELECT log_group,
       regexp_replace(left(message, 300), '[0-9a-f]{8}-[0-9a-f-]{27}|0x[0-9a-f]+|\d+', '#', 'g') AS pattern,
       count(*) AS events, min(time) AS first, max(time) AS last, any_value(message) AS for_example
FROM {table}
WHERE level IN ('ERROR', 'FATAL') OR message ILIKE '%error%' OR message ILIKE '%exception%'
GROUP BY ALL
ORDER BY events DESC
LIMIT 25;`},
			{"Lambda invocations, durations and cold starts", `SELECT function_name, count(*) AS invocations,
       round(avg(duration_ms), 1) AS avg_ms,
       round(quantile_cont(duration_ms, 0.95), 1) AS p95_ms,
       round(max(duration_ms), 1) AS max_ms,
       count(init_duration_ms) AS cold_starts,
       round(avg(init_duration_ms), 1) AS avg_cold_start_ms,
       max(max_memory_used_mb) AS max_memory_mb, any_value(memory_size_mb) AS memory_size_mb
FROM {table}
WHERE platform_event IN ('REPORT', 'platform.report')
GROUP BY function_name
ORDER BY invocations DESC;`},
			{"Lambda timeouts and crashes", `SELECT time, function_name, request_id, message
FROM {table}
WHERE message LIKE '%Task timed out after%'
   OR message LIKE '%Runtime exited%'
   OR message LIKE '%Runtime.ExitError%'
   OR message LIKE '%Process exited before completing request%'
ORDER BY time DESC
LIMIT 100;`},
			{"A request's lines, in order", `SELECT time, log_stream, level, message
FROM {table}
WHERE request_id = 'c0ffee00-0000-4000-8000-000000000000'
ORDER BY time, event_id;`},
			{"Search the messages", `SELECT time, log_group, log_stream, level, message
FROM {table}
WHERE message ILIKE '%timeout%'
ORDER BY time DESC
LIMIT 100;`},
			{"Fields of JSON messages", `SELECT time, level, fields->>'msg' AS msg, fields->>'user_id' AS user_id, fields
FROM {table}
WHERE fields IS NOT NULL
ORDER BY time DESC
LIMIT 100;`},
			{"Busiest streams", `SELECT log_group, log_stream, count(*) AS events, sum(length(message)) AS bytes,
       min(time) AS first, max(time) AS last
FROM {table}
GROUP BY ALL
ORDER BY events DESC
LIMIT 25;`},
			{"Slow to arrive", `SELECT log_group, count(*) AS events,
       round(quantile_cont(epoch_ms(ingestion_time) - epoch_ms(time), 0.5) / 1000, 1) AS median_delay_s,
       round(max(epoch_ms(ingestion_time) - epoch_ms(time)) / 1000, 1) AS max_delay_s
FROM {table}
GROUP BY log_group
ORDER BY max_delay_s DESC;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("cloudwatch", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()

// chunkName is the name of a file of CloudWatch Logs events local-athena
// pulled: the hour (UTC) its events are from, the pull and its count, and
// the format of the events, so which table they go to never rests on a
// guess from their first lines.
var chunkName = regexp.MustCompile(`^(\d{8}T\d{2})_([0-9a-z]{1,20})_(\d{1,9})\.cw-([a-z0-9-]{1,32})\.gz$`)

// ChunkName names a file of events of format f from the hour of t (UTC),
// the seq'th file of the pull pull (lower-case letters and digits).
func ChunkName(t time.Time, pull string, seq int, f *Format) string {
	return fmt.Sprintf("%s_%s_%06d.cw-%s.gz", t.UTC().Format("20060102T15"), pull, seq, f.Name)
}

// FromChunkName is the format a ChunkName says its file holds, or nil for
// any other name.
func FromChunkName(base string) *Format {
	m := chunkName.FindStringSubmatch(base)
	if m == nil {
		return nil
	}
	for _, f := range All {
		if f.Name == m[4] {
			return f
		}
	}
	return nil
}
