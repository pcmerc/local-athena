package logformat

import (
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"slices"
	"sort"
	"strings"
)

// Dash maps the incident dashboard onto a format: each field is a SQL
// expression over the format's table.
type Dash struct {
	Status   string // HTTP status code returned to the client (INTEGER)
	Upstream string // the backend's status, NULL when the front end answered itself; "" if not logged
	Latency  string // seconds spent waiting on the backend or serving; >= 0 when valid
	Path     string // request path, before {n} / {uuid} grouping
	Target   string // what the "targets" panel groups by
	// Backend is SQL for the server that answered (ip:port), NULL when none
	// did; "" if the format's targets aren't servers a deploy replaces. New
	// ones turning up and old ones going quiet mark deploys on the charts.
	Backend string
	// Phases split a request's time, in seconds, into parts that add up:
	// at the load balancer, at the target, sending the response. A part is
	// negative when not measured, and the request is left out.
	Phases    []Phase
	Client    string // client IP
	UserAgent string
	Bytes     string // bytes sent to the client
	Group     string // what the picker in the bar chooses between (a load balancer, a bucket)
	Detail    string // extra error detail for the errors panel ("" for none)
	// TLSProtocol and TLSCipher: the TLS version and cipher of a request,
	// "-" or empty when it wasn't over TLS; "" if the format doesn't log them.
	TLSProtocol string
	TLSCipher   string
	// TLSKnown is SQL for whether a row says if it was over TLS, for a
	// format some of whose lines don't ("" if every line does): the TLS
	// panels and filter leave the others out, rather than call them plain.
	TLSKnown string
	// Desync and DesyncReason: what the load balancer made of how the
	// request was written, and why (Severe, Ambiguous, …: request
	// smuggling); "" if it doesn't say.
	Desync, DesyncReason string
	// Fingerprints are the columns with a client's TLS fingerprint, JA4 and
	// JA3, as SQL's IN takes them; "" if the format doesn't log them.
	Fingerprints string
	Labels       DashLabels
}

// A Phase is one part of a request's time: its name, a short column name
// and SQL for seconds.
type Phase struct {
	Name string
	Col  string
	SQL  string
}

// Trace says how a format's rows name one request, for the trace view:
// the same request in other logs, and what its client did around it.
type Trace struct {
	ID     string // SQL: the request's ID ("" if the format logs none)
	IDName string // what the ID is called, as a column name
	XRay   bool   // ID is an X-Amzn-Trace-Id header (Root=1-...;Self=1-...); rows match on any X-Ray ID in it
	Client string // SQL: the client's IP address
	// Also are other columns with an ID of the request, which another log
	// may know it by: a Lambda function's, its X-Ray trace.
	Also []string
	// Summary is the select list for a short row: time first.
	Summary string
	// Method, URL and UserAgent are SQL for the request as curl would send
	// it again: the URL whole (scheme, host, path and query) where the log
	// has it; "" where a format doesn't log one.
	Method, URL, UserAgent string
}

// DashLabels are the words the dashboard uses for a format.
type DashLabels struct {
	Group        string `json:"group"`         // "Load balancer"
	GroupAll     string `json:"group_all"`     // "All load balancers"
	Target       string `json:"target"`        // "Target"
	Targets      string `json:"targets"`       // panel title
	TargetsHint  string `json:"targets_hint"`  // panel hint
	Own5xx       string `json:"own_5xx"`       // "from the load balancer"; "" without Upstream
	Latency      string `json:"latency"`       // "target time"
	LatencyChart string `json:"latency_chart"` // "Target response time"
	Detail       string `json:"detail"`        // column title for Detail
}

func hashOf(parts ...string) string {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---- regex formats ------------------------------------------------------

// rfield is one piece of a line: a regex with one capture group per name.
type rfield struct {
	pat   string
	names []string
}

const (
	reTok    = `([^ ]*)`
	reQuoted = `"((?:[^"\\]|\\.)*)"`
	// "quoted" or a bare -, as S3 writes them
	reQuotedOrDash = `(?:"((?:[^"\\]|\\.)*)"|-)`
	// ip:port, [v6]:port or -
	reHostPort = `(\[[^\]]*\]|[^ ]*?):?([0-9]*)`
)

func tok(name string) rfield                    { return rfield{reTok, []string{name}} }
func quoted(name string) rfield                 { return rfield{reQuoted, []string{name}} }
func quotedOrDash(name string) rfield           { return rfield{reQuotedOrDash, []string{name}} }
func hostPort(host, port string) rfield         { return rfield{reHostPort, []string{host, port}} }
func custom(pat string, names ...string) rfield { return rfield{pat, names} }

// regexSpec is a space-separated format: fields every line has, then
// fields AWS added over time (optional, nested so each needs the last),
// then anything newer, kept in extra.
type regexSpec struct {
	required []rfield
	optional []rfield
	cols     []col  // expressions over m.<name>
	key      string // a group that is non-empty in every entry
}

// col is a column: its SQL over the parsed fields, and its description.
type col struct {
	name, expr, doc string
}

// jsonPaths are the values to read of a JSON document, by their paths: it
// is gone through once for all of them.
type jsonPaths []string

// value is SQL for the value at path, as text.
func (p *jsonPaths) value(path string) string {
	i := slices.Index(*p, path)
	if i < 0 {
		i, *p = len(*p), append(*p, path)
	}
	return fmt.Sprintf("x[%d]", i+1)
}

// first is SQL for the value at the first of paths that has one.
func (p *jsonPaths) first(paths ...string) string {
	out := make([]string, len(paths))
	for i, path := range paths {
		out[i] = "NULLIF(" + p.value(path) + ", '')"
	}
	if len(out) == 1 {
		return out[0]
	}
	return "coalesce(" + strings.Join(out, ", ") + ")"
}

// from is SQL for x, the list value and first read, of the document doc.
func (p jsonPaths) from(doc string) string {
	q := make([]string, len(p))
	for i, path := range p {
		q[i] = SQLString("$." + path)
	}
	return "json_extract_string(" + doc + ", [" + strings.Join(q, ", ") + "])"
}

func (s regexSpec) regex() (string, []string) {
	var parts, names []string
	for _, f := range s.required {
		parts = append(parts, f.pat)
		names = append(names, f.names...)
	}
	tail := ""
	for i := len(s.optional) - 1; i >= 0; i-- {
		tail = "(?: " + s.optional[i].pat + tail + ")?"
	}
	for _, f := range s.optional {
		names = append(names, f.names...)
	}
	names = append(names, "extra")
	return "^" + strings.Join(parts, " ") + tail + `(.*)$`, names
}

func sqlList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = SQLString(n)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func selectList(cols []col) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = c.expr + " AS " + quoteIdent(c.name)
	}
	return strings.Join(out, ",\n    ")
}

var reserved = map[string]bool{"end": true, "start": false, "type": false}

func quoteIdent(n string) string {
	if reserved[n] {
		return `"` + n + `"`
	}
	return n
}

func (s regexSpec) apply(f *Format) {
	re, names := s.regex()
	applyRegex(f, re, names, s.cols, s.key)
}

// applyRegex makes f read lines that match re, whose groups are names,
// into cols; key is a group every entry fills.
func applyRegex(f *Format, re string, names []string, cols []col, key string) {
	f.parse = func(rel, src string) string {
		return fmt.Sprintf(`
WITH p AS MATERIALIZED (
    SELECT regexp_extract(line, %s, %s) AS m, filename
    FROM %s
)
SELECT
    %s,
    %s AS source_file
FROM p
WHERE m.%s <> ''
`, SQLString(re), sqlList(names), rel, selectList(cols), src, key)
	}
	f.unparsed = func(rel, src string) string {
		return fmt.Sprintf(`
SELECT %s AS source_file, line
FROM %s
WHERE trim(line) <> ''
  AND NOT regexp_matches(line, %s)
`, src, rel, SQLString(re))
	}
	f.Columns = columnsOf(cols)
	f.layout = hashOf(append([]string{"regex", re, f.parse("REL", "SRC")}, names...)...)
}

func columnsOf(cols []col) []Column {
	out := make([]Column, len(cols))
	for i, c := range cols {
		out[i] = Column{c.name, c.doc}
	}
	return out
}

// Expressions over a regex match m.
func mStr(n string) string    { return fmt.Sprintf("NULLIF(NULLIF(m.%s, ''), '-')", n) }
func mNum(n, t string) string { return fmt.Sprintf("TRY_CAST(m.%s AS %s)", n, t) }
func mUnquote(n string) string {
	return fmt.Sprintf(`NULLIF(NULLIF(replace(m.%s, '\"', '"'), ''), '-')`, n)
}
func mISOTime(n string) string { return fmt.Sprintf("TRY_CAST(rtrim(m.%s, 'Z') AS TIMESTAMP)", n) }

// ---- delimited formats with a header ------------------------------------

// delimSpec is a format whose files name their fields in a header line
// (CloudFront's #Fields:, the first line of a VPC flow log), so the
// columns can come in any order and any subset. Files without a header
// get the default field list.
type delimSpec struct {
	sep      string // SQL expression for the separator
	isHeader string // SQL condition on line: the line names the fields
	names    string // SQL expression over line: the header's field names
	skip     string // SQL condition on line: other lines to ignore ("" for none)
	defaults []string
	cols     []col  // expressions use {field-name} for a field's value
	valid    string // SQL condition (may use {field} and nf, the field count)
	// rest: a column reads the fields none names, which AWS adds over time:
	// v[i] for each i in rest_at, whose name is names[i].
	rest bool
}

var fieldRef = func() func(string) []string {
	return func(s string) []string {
		var out []string
		for {
			i := strings.Index(s, "{")
			if i < 0 {
				return out
			}
			j := strings.Index(s[i:], "}")
			if j < 0 {
				return out
			}
			out = append(out, s[i+1:i+j])
			s = s[i+j+1:]
		}
	}
}()

func (s delimSpec) apply(f *Format) {
	// Every field any column reads, with a struct key for its position.
	seen := map[string]bool{}
	var fields []string
	add := func(expr string) {
		for _, n := range fieldRef(expr) {
			if !seen[n] {
				seen[n] = true
				fields = append(fields, n)
			}
		}
	}
	for _, c := range s.cols {
		add(c.expr)
	}
	add(s.valid)
	sort.Strings(fields)
	key := map[string]string{}
	for i, n := range fields {
		key[n] = fmt.Sprintf("f%d", i)
	}
	subst := func(expr string) string {
		for _, n := range fields {
			expr = strings.ReplaceAll(expr, "{"+n+"}", fmt.Sprintf("NULLIF(NULLIF(v[p.%s], '-'), '')", key[n]))
		}
		return expr
	}
	pos := make([]string, len(fields))
	def := make([]string, len(fields))
	for i, n := range fields {
		pos[i] = fmt.Sprintf("%s: list_position(names, %s)::INTEGER", SQLString(key[n]), SQLString(n))
		at := "NULL"
		for j, d := range s.defaults {
			if d == n {
				at = fmt.Sprint(j + 1)
			}
		}
		def[i] = fmt.Sprintf("%s: %s::INTEGER", SQLString(key[n]), at)
	}
	cols := make([]col, len(s.cols))
	for i, c := range s.cols {
		cols[i] = col{c.name, subst(c.expr), c.doc}
	}
	valid := subst(s.valid)
	skip := "false"
	if s.skip != "" {
		skip = s.skip
	}
	restH, restD := "", ""
	if s.rest {
		restH = ", names, list_filter(range(1, len(names) + 1), lambda i: names[i] <> '' AND NOT list_contains(" + sqlList(fields) +
			", names[i]) AND list_position(names, names[i]) = i) AS rest_at"
		restD = ", h.names, h.rest_at"
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH l AS MATERIALIZED (
    SELECT line, filename, (%[2]s) AS hdr
    FROM %[1]s
    WHERE trim(line) <> ''
), h AS (
    SELECT filename, len(names) AS nf, {%[3]s} AS p%[9]s
    FROM (SELECT filename, any_value(%[4]s) AS names FROM l WHERE hdr GROUP BY filename)
), d AS MATERIALIZED (
    SELECT string_split(l.line, %[5]s) AS v, l.line, l.filename,
           coalesce(h.p, {%[6]s}) AS p, coalesce(h.nf, %[7]d) AS nf%[10]s
    FROM l LEFT JOIN h USING (filename)
    WHERE NOT l.hdr AND NOT (%[8]s)
)`, rel, s.isHeader, strings.Join(pos, ", "), s.names, s.sep, strings.Join(def, ", "), len(s.defaults), skip, restH, restD)
	}
	f.parse = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM d
WHERE %s
`, selectList(cols), src, valid)
	}
	f.unparsed = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM d
WHERE NOT coalesce(%s, false)
`, src, valid)
	}
	f.Columns = columnsOf(s.cols)
	f.layout = hashOf("delim", f.parse("REL", "SRC"), f.unparsed("REL", "SRC"))
}
