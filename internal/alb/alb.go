// Package alb describes the Application Load Balancer access log format and
// builds the DuckDB SQL that turns raw log lines into typed columns.
//
// Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html
//
// Each entry is one line of space-separated fields; some fields are wrapped in
// double quotes. AWS has appended fields over the years, so the regex requires
// the fields every ALB log has had and makes each later field optional. Logs
// from any year parse the same way, and anything AWS adds after the last known
// field lands in the extra column instead of breaking the parse.
package alb

import (
	"fmt"
	"runtime"
	"strings"
)

// Pattern pieces, in RE2 syntax (which DuckDB uses). Quoted fields come in
// two flavours: the fast one assumes no embedded quotes; the slow one allows
// backslash-escaped quotes and is tried only on lines the fast one rejects.
const (
	plain        = `([^ ]*)`
	hostPort     = `([^ ]+?)(?::([0-9]+))?`
	quotedFast   = `"([^"]*)"`
	requestFast  = `"([^ "]*) ([^"]*) ([^ "]*)"`
	quotedSlow   = `"((?:[^"\\]|\\.)*)"`
	requestSlow  = `"([^ "]*) ((?:[^"\\]|\\.)*) ([^ "]*)"`
	kindPlain    = "plain"
	kindHostPort = "hostport"
	kindQuoted   = "quoted"
	kindRequest  = "request"
)

type field struct {
	kind string
	cols []string
}

var required = []field{
	{kindPlain, []string{"type"}},
	{kindPlain, []string{"time"}},
	{kindPlain, []string{"elb"}},
	{kindHostPort, []string{"client_ip", "client_port"}},
	{kindHostPort, []string{"target_ip", "target_port"}},
	{kindPlain, []string{"request_processing_time"}},
	{kindPlain, []string{"target_processing_time"}},
	{kindPlain, []string{"response_processing_time"}},
	{kindPlain, []string{"elb_status_code"}},
	{kindPlain, []string{"target_status_code"}},
	{kindPlain, []string{"received_bytes"}},
	{kindPlain, []string{"sent_bytes"}},
	{kindRequest, []string{"request_verb", "request_url", "request_proto"}},
	{kindQuoted, []string{"user_agent"}},
	{kindPlain, []string{"ssl_cipher"}},
	{kindPlain, []string{"ssl_protocol"}},
	{kindPlain, []string{"target_group_arn"}},
}

// Fields AWS added later, in order. Each is optional, but only if every field
// after it is missing too.
var optional = []field{
	{kindQuoted, []string{"trace_id"}},
	{kindQuoted, []string{"domain_name"}},
	{kindQuoted, []string{"chosen_cert_arn"}},
	{kindPlain, []string{"matched_rule_priority"}},
	{kindPlain, []string{"request_creation_time"}},
	{kindQuoted, []string{"actions_executed"}},
	{kindQuoted, []string{"redirect_url"}},
	{kindQuoted, []string{"error_reason"}},
	{kindQuoted, []string{"target_port_list"}},
	{kindQuoted, []string{"target_status_code_list"}},
	{kindQuoted, []string{"classification"}},
	{kindQuoted, []string{"classification_reason"}},
	{kindPlain, []string{"conn_trace_id"}},
	{kindQuoted, []string{"transformed_host"}},
	{kindQuoted, []string{"transformed_uri"}},
	{kindQuoted, []string{"request_transform_status"}},
}

var (
	fastPieces = map[string]string{kindPlain: plain, kindHostPort: hostPort, kindQuoted: quotedFast, kindRequest: requestFast}
	slowPieces = map[string]string{kindPlain: plain, kindHostPort: hostPort, kindQuoted: quotedSlow, kindRequest: requestSlow}
)

func buildRegex(pieces map[string]string) (string, []string) {
	var names, parts []string
	for _, f := range required {
		parts = append(parts, pieces[f.kind])
		names = append(names, f.cols...)
	}
	re := "^" + strings.Join(parts, " ")
	// Nest the optional fields: (?: f1(?: f2(?: f3)?)?)?
	tail := ""
	for i := len(optional) - 1; i >= 0; i-- {
		tail = "(?: " + pieces[optional[i].kind] + tail + ")?"
	}
	for _, f := range optional {
		names = append(names, f.cols...)
	}
	names = append(names, "extra")
	return re + tail + `(.*)$`, names
}

var (
	// Regex is the fast ALB line pattern; GroupNames names its capture groups.
	Regex, GroupNames = buildRegex(fastPieces)
	// RegexEscaped also accepts backslash-escaped quotes inside quoted fields.
	RegexEscaped, _ = buildRegex(slowPieces)
)

// Column is one column of the parsed table.
type Column struct {
	Name string
	Expr string // SQL over the regex struct m
	Doc  string
}

// ALB writes ISO-8601 UTC with a trailing Z; store a plain UTC TIMESTAMP.
func ts(c string) string       { return fmt.Sprintf("TRY_CAST(rtrim(m.%s, 'Z') AS TIMESTAMP)", c) }
func num(c, t string) string   { return fmt.Sprintf("TRY_CAST(m.%s AS %s)", c, t) }
func str(c string) string      { return fmt.Sprintf("NULLIF(m.%s, '')", c) }
func dashNull(c string) string { return fmt.Sprintf("NULLIF(NULLIF(m.%s, ''), '-')", c) }

// Columns lists the table's columns in order (source_file is added after).
var Columns = []Column{
	{"type", str("type"), "Request type: http, https, h2, grpcs, ws, wss"},
	{"time", ts("time"), "When the load balancer sent the response (UTC)"},
	{"elb", str("elb"), "Load balancer resource ID"},
	{"client_ip", str("client_ip"), "Client IP address"},
	{"client_port", num("client_port", "INTEGER"), "Client port"},
	{"target_ip", dashNull("target_ip"), "Target IP address (NULL if none)"},
	{"target_port", num("target_port", "INTEGER"), "Target port"},
	{"request_processing_time", num("request_processing_time", "DOUBLE"), "Seconds from request received to sent to target (-1 on failure)"},
	{"target_processing_time", num("target_processing_time", "DOUBLE"), "Seconds the target took to respond (-1 on failure)"},
	{"response_processing_time", num("response_processing_time", "DOUBLE"), "Seconds to send the response to the client (-1 on failure)"},
	{"elb_status_code", num("elb_status_code", "INTEGER"), "Status code returned by the load balancer"},
	{"target_status_code", num("target_status_code", "INTEGER"), "Status code returned by the target (NULL if none)"},
	{"received_bytes", num("received_bytes", "BIGINT"), "Request size in bytes"},
	{"sent_bytes", num("sent_bytes", "BIGINT"), "Response size in bytes"},
	{"request_verb", str("request_verb"), "HTTP method"},
	{"request_url", str("request_url"), "Full request URL"},
	{"request_proto", str("request_proto"), "HTTP protocol version"},
	{"user_agent", str("user_agent"), "User-Agent header"},
	{"ssl_cipher", str("ssl_cipher"), "TLS cipher ('-' for plain HTTP)"},
	{"ssl_protocol", str("ssl_protocol"), "TLS protocol ('-' for plain HTTP)"},
	{"target_group_arn", str("target_group_arn"), "Target group ARN"},
	{"trace_id", str("trace_id"), "X-Amzn-Trace-Id header"},
	{"domain_name", str("domain_name"), "SNI domain from the TLS handshake"},
	{"chosen_cert_arn", str("chosen_cert_arn"), "Certificate presented to the client"},
	{"matched_rule_priority", str("matched_rule_priority"), "Priority of the rule that matched (0 = default)"},
	{"request_creation_time", ts("request_creation_time"), "When the load balancer received the request (UTC)"},
	{"actions_executed", str("actions_executed"), "Actions taken, comma separated"},
	{"redirect_url", str("redirect_url"), "Redirect target URL"},
	{"error_reason", str("error_reason"), "Error reason code"},
	{"target_port_list", str("target_port_list"), "Space-separated target ip:port list"},
	{"target_status_code_list", str("target_status_code_list"), "Space-separated target status codes"},
	{"classification", str("classification"), "Desync mitigation classification"},
	{"classification_reason", str("classification_reason"), "Classification reason code"},
	{"conn_trace_id", str("conn_trace_id"), "Connection traceability ID"},
	{"transformed_host", str("transformed_host"), "Host header after a header-modification transform"},
	{"transformed_uri", str("transformed_uri"), "URI after a URL-rewrite transform"},
	{"request_transform_status", str("request_transform_status"), "Status of the rewrite transform"},
	{"extra", "NULLIF(trim(m.extra), '')", "Any trailing fields this tool does not know about yet"},
	{"day", "CAST(" + ts("time") + " AS DATE)", "UTC date of `time`; filter on it like an Athena partition"},
}

// ColumnDocs maps column name to its description.
var ColumnDocs = func() map[string]string {
	m := map[string]string{"source_file": "Log file the row came from"}
	for _, c := range Columns {
		m[c.Name] = c.Doc
	}
	return m
}()

// SQLString quotes s as a SQL string literal.
func SQLString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// SQLPath quotes a file's path for DuckDB's readers (read_csv,
// read_parquet, ...), which take a path as a glob: *, ? and [ in a name are
// written as a one-character class, [*], [?] and [[], so the path matches
// that file alone. A path GlobSafe refuses can't be written this way.
func SQLPath(p string) string {
	if strings.ContainsAny(p, "*?[") {
		p = globEscaper.Replace(p)
	}
	return SQLString(p)
}

var globEscaper = strings.NewReplacer("*", "[*]", "?", "[?]", "[", "[[]")

// GlobSafe reports whether SQLPath can name p. DuckDB does not match a
// backslash next to a glob character the way the file is named, and
// outside Windows a backslash is part of a name.
func GlobSafe(p string) bool {
	return runtime.GOOS == "windows" || !strings.Contains(p, `\`) || !strings.ContainsAny(p, "*?[")
}

// SQLIdent quotes s as a SQL identifier.
func SQLIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func groupNameList() string {
	q := make([]string, len(GroupNames))
	for i, n := range GroupNames {
		q[i] = SQLString(n)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// ParseSelectSQL returns SQL that turns a relation of (line, filename) into
// typed ALB columns plus source_file (filename passed through sourceExpr,
// an SQL expression over the column "filename"). Lines that do not look like
// ALB entries are dropped; UnparsedSelectSQL returns those.
func ParseSelectSQL(linesRelation, sourceExpr string) string {
	cols := make([]string, len(Columns))
	for i, c := range Columns {
		cols[i] = c.Expr + " AS " + c.Name
	}
	names := groupNameList()
	// MATERIALIZED keeps DuckDB from re-running the regex for every column
	// that reads the struct. A fast match that leaves text over in extra may
	// have stopped at an escaped quote, so those lines get the slow regex.
	return fmt.Sprintf(`
WITH fast AS MATERIALIZED (
    SELECT regexp_extract(line, %s, %s) AS m, line, filename
    FROM %s
), parsed AS MATERIALIZED (
    SELECT CASE WHEN m.type <> '' AND m.extra = '' THEN m
                ELSE regexp_extract(line, %s, %s) END AS m,
           filename
    FROM fast
)
SELECT
    %s,
    %s AS source_file
FROM parsed
WHERE m.type <> ''
`, SQLString(Regex), names, linesRelation, SQLString(RegexEscaped), names,
		strings.Join(cols, ",\n    "), sourceExpr)
}

// UnparsedSelectSQL returns SQL selecting (source_file, line) for every
// non-blank line that is not an ALB entry.
func UnparsedSelectSQL(linesRelation, sourceExpr string) string {
	return fmt.Sprintf(`
SELECT %s AS source_file, line
FROM %s
WHERE trim(line) <> ''
  AND NOT regexp_matches(line, %s)
  AND NOT regexp_matches(line, %s)
`, sourceExpr, linesRelation, SQLString(Regex), SQLString(RegexEscaped))
}
