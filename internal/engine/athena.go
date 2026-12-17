package engine

import "strings"

// Presto/Athena functions people reach for in ALB queries that DuckDB spells
// differently. Each becomes a macro only if DuckDB lacks a function by that name.
const dateFmt = "replace(replace(replace(replace(replace(replace(replace(replace(replace(" +
	"f, '%M', '%B'), '%i', '%M'), '%s', '%S'), '%W', '%A'), '%h', '%I')," +
	" '%e', '%-d'), '%c', '%-m'), '%T', '%H:%M:%S'), '%r', '%I:%M:%S %p')"

const urlAuthority = `^[a-zA-Z][a-zA-Z0-9+.\-]*://(?:[^@/?#]*@)?`

// AthenaMacros maps a function name to its DuckDB macro definition.
var AthenaMacros = map[string]string{
	"from_iso8601_timestamp": "(s) AS CAST(CAST(s AS TIMESTAMPTZ) AS TIMESTAMP)",
	"from_iso8601_date":      "(s) AS CAST(s AS DATE)",
	"to_iso8601":             "(t) AS strftime(CAST(t AS TIMESTAMP), '%Y-%m-%dT%H:%M:%S.%fZ')",
	"from_unixtime":          "(x) AS CAST(to_timestamp(x) AS TIMESTAMP)",
	"to_unixtime":            "(t) AS epoch(t)",
	"date_format":            "(t, f) AS strftime(t, " + dateFmt + ")",
	"date_parse":             "(s, f) AS strptime(s, " + dateFmt + ")",
	"day_of_week":            "(t) AS isodow(t)",
	"approx_distinct":        "(x) AS approx_count_distinct(x)",
	"approx_percentile":      "(x, p) AS approx_quantile(x, p)",
	"regexp_like":            "(s, p) AS regexp_matches(s, p)",
	"array_join":             "(a, sep) AS array_to_string(a, sep)",
	"json_extract_scalar":    "(j, p) AS json_extract_string(j, p)",
	"url_extract_protocol":   `(u) AS NULLIF(regexp_extract(u, '^([a-zA-Z][a-zA-Z0-9+.\-]*)://', 1), '')`,
	"url_extract_host":       `(u) AS NULLIF(regexp_extract(u, '` + urlAuthority + `(\[[^\]]*\]|[^:/?#]*)', 1), '')`,
	"url_extract_port":       `(u) AS TRY_CAST(regexp_extract(u, '` + urlAuthority + `(?:\[[^\]]*\]|[^:/?#]*):([0-9]+)', 1) AS INTEGER)`,
	"url_extract_path":       `(u) AS regexp_extract(u, '^(?:[a-zA-Z][a-zA-Z0-9+.\-]*://[^/?#]*)?([^?#]*)', 1)`,
	"url_extract_query":      `(u) AS NULLIF(regexp_extract(u, '\?([^#]*)', 1), '')`,
	"url_extract_fragment":   `(u) AS NULLIF(regexp_extract(u, '#(.*)$', 1), '')`,
	"url_extract_parameter": "(u, name) AS CASE WHEN regexp_matches(u, '[?&]' || regexp_escape(name) || '(=|&|#|$)')" +
		" THEN url_decode(regexp_extract(u, '[?&]' || regexp_escape(name) || '=([^&#]*)', 1)) END",
}

// Sample is a ready-made query shown in the UI and REPL.
type Sample struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

var sampleTemplates = []Sample{
	{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE elb_status_code >= 500) AS errors_5xx
FROM {table}
GROUP BY day
ORDER BY day;`},
	{"Status codes", `SELECT elb_status_code, target_status_code, count(*) AS requests
FROM {table}
GROUP BY ALL
ORDER BY requests DESC;`},
	{"Top client IPs", `SELECT client_ip, count(*) AS requests, sum(received_bytes) AS bytes_in,
       sum(sent_bytes) AS bytes_out
FROM {table}
GROUP BY client_ip
ORDER BY requests DESC
LIMIT 25;`},
	{"Slowest paths (p50 / p95 / p99)", `SELECT request_verb, url_extract_path(request_url) AS path, count(*) AS requests,
       round(quantile_cont(target_processing_time, 0.50), 3) AS p50,
       round(quantile_cont(target_processing_time, 0.95), 3) AS p95,
       round(quantile_cont(target_processing_time, 0.99), 3) AS p99
FROM {table}
WHERE target_processing_time >= 0
GROUP BY ALL
HAVING count(*) >= 10
ORDER BY p95 DESC
LIMIT 25;`},
	{"5xx errors", `SELECT time, client_ip, elb_status_code, target_status_code, request_verb,
       request_url, error_reason, target_ip, target_processing_time
FROM {table}
WHERE elb_status_code >= 500
ORDER BY time DESC
LIMIT 100;`},
	{"Traffic per minute", `SELECT date_trunc('minute', time) AS minute, count(*) AS requests,
       round(avg(target_processing_time) FILTER (WHERE target_processing_time >= 0), 4) AS avg_target_s
FROM {table}
GROUP BY minute
ORDER BY minute;`},
	{"Top user agents", `SELECT user_agent, count(*) AS requests
FROM {table}
GROUP BY user_agent
ORDER BY requests DESC
LIMIT 25;`},
	{"Requests per target", `SELECT target_group_arn, target_ip, target_port, count(*) AS requests,
       count(*) FILTER (WHERE target_status_code >= 500) AS target_5xx
FROM {table}
GROUP BY ALL
ORDER BY requests DESC;`},
	{"Lines that did not parse", `SELECT source_file, line
FROM {errors}
LIMIT 100;`},
}

// Samples returns the sample queries for the given table names.
func Samples(table, errors string) []Sample {
	out := make([]Sample, len(sampleTemplates))
	for i, s := range sampleTemplates {
		out[i] = Sample{s.Name, strings.NewReplacer("{table}", table, "{errors}", errors).Replace(s.SQL)}
	}
	return out
}
