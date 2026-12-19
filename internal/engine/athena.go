package engine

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
