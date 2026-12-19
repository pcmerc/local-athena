package logformat

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Web server access logs: Nginx and Apache. Without a layout they are read
// as the "combined" and "common" formats both servers ship with (and
// Debian's vhost_combined), with a response time picked up from the usual
// additions at the end of the line. With one, from --web-log-format, any
// nginx log_format or Apache LogFormat is read.
//
// Every layout gives the same columns, NULL where the layout doesn't log
// that, so the dashboard and saved queries work across servers.

// webCol is one of the web table's columns.
type webCol struct {
	name, typ, doc string
}

var webCols = []webCol{
	{"time", "TIMESTAMP", "When the request was received (UTC)"},
	{"client_ip", "VARCHAR", "Client IP address"},
	{"remote_user", "VARCHAR", "User name from HTTP authentication"},
	{"method", "VARCHAR", "HTTP method"},
	{"url", "VARCHAR", "Request target as sent: path and query"},
	{"path", "VARCHAR", "Path, without the query string"},
	{"query", "VARCHAR", "Query string, without the ?"},
	{"protocol", "VARCHAR", "HTTP version"},
	{"status", "INTEGER", "HTTP status code"},
	{"bytes_sent", "BIGINT", "Response body bytes"},
	{"referrer", "VARCHAR", "Referer header"},
	{"user_agent", "VARCHAR", "User-Agent header"},
	{"request_time", "DOUBLE", "Seconds from the first byte read to the last byte sent (NULL if not logged)"},
	{"upstream_time", "DOUBLE", "Seconds the upstream (back end) took, all tries added up (NULL if not logged)"},
	{"upstream_addr", "VARCHAR", "Upstream server that answered (the last try)"},
	{"upstream_status", "INTEGER", "Upstream's status code (the last try; NULL if none answered)"},
	{"host", "VARCHAR", "Host the request was for (Host header or virtual host)"},
	{"x_forwarded_for", "VARCHAR", "X-Forwarded-For header"},
	{"ssl_protocol", "VARCHAR", "TLS version"},
	{"ssl_cipher", "VARCHAR", "TLS cipher"},
	{"request_id", "VARCHAR", "Request ID"},
	{"request_length", "BIGINT", "Request bytes, headers and body"},
	{"fields", "MAP(VARCHAR, VARCHAR)", "Other fields the layout logs, by name: fields['gzip_ratio']"},
	{"extra", "VARCHAR", "What follows the fields read, if anything"},
}

// Web is the web server access log. ConfigureWeb sets its layout.
var Web = func() *Format {
	f, err := newWeb("")
	if err != nil {
		panic(err)
	}
	return f
}()

// ConfigureWeb makes Web read layout: an nginx log_format or Apache
// LogFormat (the directive's line, or what is in its quotes), or one of
// WebPresets: combined, common, and so on. "" goes back
// to reading combined and common as found.
func ConfigureWeb(layout string) error {
	f, err := newWeb(layout)
	if err != nil {
		return err
	}
	*Web = *f
	return nil
}

// WebLayout is the layout Web reads, "" for combined and common.
func WebLayout() string { return webLayout }

var webLayout string

// webPresets are the layouts both servers name.
var webPresets = map[string]string{
	// nginx's own default, as its sample config names it.
	"main":           `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"`,
	"common":         `%h %l %u %t "%r" %>s %b`,
	"combined":       `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"`,
	"combinedio":     `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %I %O`,
	"vhost_combined": `%v:%p %h %l %u %t "%r" %>s %O "%{Referer}i" "%{User-Agent}i"`,
}

// WebPresets lists the layout names --web-log-format takes.
func WebPresets() []string {
	out := make([]string, 0, len(webPresets))
	for k := range webPresets {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// combinedStart is how a combined or common line begins, with Debian's
// vhost:port in front or not.
var combinedStart = regexp.MustCompile(`^(?:[^ ]+:\d+ )?[^ ]+ [^ ]+ [^ ]+ \[\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "`)

func webFormat() *Format {
	return &Format{
		Name:  "web",
		Title: "Web server (Nginx, Apache)",
		Table: "web_logs",
		Samples: []Sample{
			{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       count(*) FILTER (WHERE status = 499) AS client_gave_up
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Status codes", `SELECT status, count(*) AS requests
FROM {table}
GROUP BY status
ORDER BY requests DESC;`},
			{"Top paths", `SELECT method, path, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Top client IPs", `SELECT client_ip, count(*) AS requests, sum(bytes_sent) AS bytes_out
FROM {table}
GROUP BY client_ip
ORDER BY requests DESC
LIMIT 25;`},
			{"Slowest paths (p95)", `SELECT path, count(*) AS requests,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
WHERE request_time >= 0
GROUP BY path
HAVING count(*) >= 10
ORDER BY p95_s DESC
LIMIT 25;`},
			{"5xx errors", `SELECT time, client_ip, status, upstream_status, method, url, upstream_addr
FROM {table}
WHERE status >= 500
ORDER BY time DESC
LIMIT 100;`},
			{"Referrers", `SELECT referrer, count(*) AS requests
FROM {table}
WHERE referrer IS NOT NULL
GROUP BY referrer
ORDER BY requests DESC
LIMIT 25;`},
			unparsedSample(),
		},
	}
}

// newWeb builds the web format for a layout ("" for combined and common).
func newWeb(layout string) (*Format, error) {
	f := webFormat()
	have := map[string]bool{}
	var exprs map[string]string
	if strings.TrimSpace(layout) == "" {
		exprs = combinedExprs()
		applyRegex(f, combinedRegex, combinedNames, webColumns(exprs), "when")
		f.byLines = anyLine(combinedStart)
	} else {
		l, err := compileLayout(layout)
		if err != nil {
			return nil, err
		}
		exprs = l.exprs
		applyRegex(f, l.re, l.names, webColumns(exprs), l.key)
		match := regexp.MustCompile(l.re)
		f.byLines = anyLine(match)
	}
	if strings.TrimSpace(layout) == "" {
		// A combined line has no upstream or TLS fields; key=value
		// additions are read, but can't be counted on.
		have["host"] = true
	} else {
		for k, v := range exprs {
			if v != "" && v != "NULL" {
				have[k] = true
			}
		}
	}
	f.Dash, f.Trace = webDash(have), webTrace(have)
	webLayout = strings.TrimSpace(layout)
	return f, nil
}

// The combined and common formats, and Debian's vhost_combined: groups
// for the virtual host, client, identity, user, time, request line,
// status, bytes, then referrer and user agent if there.
const combinedRegex = `^(?:([^ ]+:[0-9]+) )?([^ ]+) ([^ ]+) ([^ ]+) \[([^\]]*)\] "((?:[^"\\]|\\.)*)" ([0-9]{3}|-) ([0-9]+|-)` +
	`(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?(.*)$`

var combinedNames = []string{"vhost", "client", "ident", "user", "when", "request", "status", "bytes", "referer", "agent", "extra"}

// webTime reads a time as nginx's $time_local and Apache's %t write it.
const webTime = "CAST(try_strptime(%s, '%%d/%%b/%%Y:%%H:%%M:%%S %%z') AS TIMESTAMP)"

// combinedExprs are the columns of a combined line. What servers add at
// the end is read where it is unmistakable: key=value pairs (nginx's
// rt= and urt=, or request_time=), or a decimal number of seconds after
// the user agent (nginx's $request_time, then $upstream_response_time).
// A bare whole number is left alone: it may be Apache's %D microseconds,
// %T seconds or %I/%O bytes.
func combinedExprs() map[string]string {
	// A value may be quoted, and then has spaces ("0.010, 0.020").
	kv := func(keys, val string) string {
		v := fmt.Sprintf(`trim(regexp_extract(m.extra, '(?:^|\s)(?:%s)=("[^"]*"|[^\s"]+)', 1), '"')`, keys)
		return fmt.Sprintf(`NULLIF(NULLIF(regexp_extract(%s, '^(%s)$', 1), ''), '-')`, v, val)
	}
	// Quoted strings after the user agent (X-Forwarded-For, say), then numbers.
	bare := func(n int) string {
		return fmt.Sprintf(`NULLIF(regexp_extract(m.extra, '^\s+(?:"(?:[^"\\]|\\.)*"\s+)*%s([0-9]+\.[0-9]+)(?:\s|$)', 1), '')`,
			strings.Repeat(`"?[0-9]+\.[0-9]+"?\s+`, n))
	}
	request := "replace(m.request, '\\\"', '\"')"
	e := map[string]string{
		"time":            fmt.Sprintf(webTime, "m.when"),
		"client_ip":       mStr("client"),
		"remote_user":     mStr("user"),
		"method":          "NULLIF(split_part(" + request + ", ' ', 1), '')",
		"url":             "NULLIF(NULLIF(split_part(" + request + ", ' ', 2), ''), '-')",
		"protocol":        "NULLIF(split_part(" + request + ", ' ', 3), '')",
		"status":          mNum("status", "INTEGER"),
		"bytes_sent":      mNum("bytes", "BIGINT"),
		"referrer":        mUnquote("referer"),
		"user_agent":      mUnquote("agent"),
		"request_time":    fmt.Sprintf("TRY_CAST(coalesce(%s, %s) AS DOUBLE)", kv("rt|request_time", `[0-9.]+`), bare(0)),
		"upstream_time":   fmt.Sprintf("coalesce(%s, TRY_CAST(%s AS DOUBLE))", secondsList(kv("urt|upstream_response_time", `[0-9.]+(?:\s*[,:]\s*[0-9.]+)*`)), bare(1)),
		"upstream_addr":   lastOf(kv("ua|upstream_addr|upstream", `[^"]+`)),
		"upstream_status": fmt.Sprintf("TRY_CAST(regexp_extract(%s, '([0-9]{3})\\s*$', 1) AS INTEGER)", kv("us|upstream_status", `[0-9]{3}(?:\s*[,:]\s*[0-9]{3})*`)),
		"host":            "coalesce(" + kv("host|vhost", `[^" ]+`) + ", NULLIF(regexp_replace(m.vhost, ':[0-9]+$', ''), ''))",
		"x_forwarded_for": "NULL",
		"ssl_protocol":    "NULL",
		"ssl_cipher":      "NULL",
		"request_id":      kv("request_id|rid", `[^" ]+`),
		"request_length":  "NULL",
		"fields":          "NULL",
		"extra":           "NULLIF(trim(m.extra), '')",
	}
	e["path"] = "NULLIF(split_part(" + e["url"] + ", '?', 1), '')"
	e["query"] = "NULLIF(split_part(" + e["url"] + ", '?', 2), '')"
	return e
}

// secondsList adds up a list of times as nginx writes them for several
// tries ("0.010, 0.020 : 0.005").
func secondsList(expr string) string {
	return "list_sum(list_transform(regexp_extract_all(" + expr + ", '[0-9]+(?:\\.[0-9]+)?'), lambda v: TRY_CAST(v AS DOUBLE)))"
}

// lastOf is the last of a list as nginx writes it for several tries.
func lastOf(expr string) string {
	return "NULLIF(NULLIF(trim(list_last(regexp_split_to_array(" + expr + ", '\\s*,\\s*|\\s+:\\s+'))), ''), '-')"
}

// webColumns puts exprs in the table's column order, NULL of the right type
// for what the layout doesn't log, and adds day.
func webColumns(exprs map[string]string) []col {
	var out []col
	for _, c := range webCols {
		e := exprs[c.name]
		if e == "" || e == "NULL" {
			e = "CAST(NULL AS " + c.typ + ")"
		} else if c.typ != "VARCHAR" && !strings.HasPrefix(c.typ, "MAP") {
			e = "TRY_CAST(" + e + " AS " + c.typ + ")"
		}
		out = append(out, col{c.name, e, c.doc})
	}
	t := exprs["time"]
	if t == "" {
		t = "NULL"
	}
	return append(out, col{"day", "CAST(" + t + " AS DATE)", "Date of the request (UTC)"})
}

// webDash maps the dashboard onto what the layout logs.
func webDash(have map[string]bool) *Dash {
	d := &Dash{
		Status:    "status",
		Latency:   "request_time",
		Path:      "path",
		Client:    "client_ip",
		UserAgent: "user_agent",
		Bytes:     "bytes_sent",
		Group:     "host",
		Target:    "coalesce(method, '-')",
		Labels: DashLabels{
			Group: "Host", GroupAll: "All hosts",
			Target: "Method", Targets: "Methods",
			TargetsHint:  "HTTP methods: log $upstream_addr (nginx) to see back ends here",
			Latency:      "request time",
			LatencyChart: "Request time",
		},
	}
	if have["ssl_protocol"] {
		d.TLSProtocol, d.TLSCipher = "ssl_protocol", "ssl_cipher"
		if !have["ssl_cipher"] {
			d.TLSCipher = "NULL"
		}
	}
	if have["upstream_addr"] {
		d.Target = "coalesce(upstream_addr, '(none)')"
		d.Backend = "upstream_addr"
		d.Labels.Target, d.Labels.Targets = "Upstream", "Upstreams"
		d.Labels.TargetsHint = "Back ends the server proxied to; (none): it answered itself"
	}
	if have["upstream_status"] {
		d.Upstream = "upstream_status"
		d.Labels.Own5xx = "from the server itself"
	}
	if have["upstream_time"] && have["request_time"] {
		d.Phases = []Phase{
			{"The server", "server", "request_time - coalesce(upstream_time, 0)"},
			{"Upstream", "upstream", "coalesce(upstream_time, 0)"},
		}
	}
	return d
}

func webTrace(have map[string]bool) *Trace {
	t := &Trace{
		Client:    "client_ip",
		Summary:   "time, status, method, url, request_time, upstream_addr, user_agent",
		Method:    "method",
		URL:       "url",
		UserAgent: "user_agent",
	}
	if have["host"] {
		// The scheme isn't logged: https is the likelier.
		t.URL = "CASE WHEN host IS NULL THEN url ELSE 'https://' || host || coalesce(url, '/') END"
	}
	if have["request_id"] {
		t.ID, t.IDName = "request_id", "request_id"
		t.Summary += ", request_id"
	}
	return t
}

// ---- layouts ------------------------------------------------------------

// A compiled layout: the regex for a line, its groups, the SQL for each
// column over them, and a group every line fills.
type compiledLayout struct {
	re    string
	names []string
	exprs map[string]string
	key   string
}

const (
	maxLayout     = 4096
	maxLayoutVars = 100
)

// unwrapLayout takes the layout out of a pasted directive: nginx's
// log_format name [escape=…] '…' '…'; or Apache's LogFormat "…" name.
func unwrapLayout(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ";")
	switch {
	case strings.HasPrefix(s, "log_format "):
		var b strings.Builder
		rest := s
		for {
			i := strings.IndexAny(rest, `'"`)
			if i < 0 {
				break
			}
			q := rest[i]
			j := i + 1
			for j < len(rest) && rest[j] != q {
				if rest[j] == '\\' {
					j++
				}
				j++
			}
			if j > len(rest) {
				j = len(rest)
			}
			b.WriteString(rest[i+1 : j])
			if j >= len(rest) {
				break
			}
			rest = rest[j+1:]
		}
		return strings.ReplaceAll(strings.ReplaceAll(b.String(), `\"`, `"`), `\'`, `'`)
	case strings.HasPrefix(s, "LogFormat ") || strings.HasPrefix(s, "CustomLog "):
		i, j := strings.Index(s, `"`), strings.LastIndex(s, `"`)
		if i >= 0 && j > i {
			return strings.ReplaceAll(s[i+1:j], `\"`, `"`)
		}
	}
	// One quoted string, as pasted from a config file: the quotes go.
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		inner := strings.ReplaceAll(s[1:len(s)-1], `\`+s[:1], "")
		if !strings.Contains(inner, s[:1]) {
			return strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`)
		}
	}
	return s
}

// A layout piece: literal text, or a variable with what follows and
// precedes it, which decide what it can contain.
type piece struct {
	lit    string
	v      *layoutVar
	quoted bool // between double quotes
}

// layoutVar is a variable: nginx's $name, or Apache's %{arg}X.
type layoutVar struct {
	nginx bool
	name  string // nginx variable, or Apache directive letter (">s" as "s")
	arg   string // Apache's {arg}
	text  string // as written
}

var nginxVar = regexp.MustCompile(`^\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))`)

// apacheVar: % then conditions or < >, an optional {arg}, the letter.
var apacheVar = regexp.MustCompile(`^%[<>!0-9,]*(?:\{([^}]*)\})?[<>]?([A-Za-z%])`)

func splitLayout(s string) ([]piece, error) {
	var out []piece
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			out = append(out, piece{lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		if s[i] == '$' {
			if m := nginxVar.FindStringSubmatch(s[i:]); m != nil {
				flush()
				name := m[1] + m[2]
				out = append(out, piece{v: &layoutVar{nginx: true, name: strings.ToLower(name), text: m[0]}})
				i += len(m[0])
				continue
			}
		}
		if s[i] == '%' {
			m := apacheVar.FindStringSubmatch(s[i:])
			if m == nil {
				return nil, fmt.Errorf("cannot read %q in the layout", s[i:min(len(s), i+12)])
			}
			if m[2] == "%" {
				lit.WriteByte('%')
			} else {
				flush()
				out = append(out, piece{v: &layoutVar{name: m[2], arg: m[1], text: m[0]}})
			}
			i += len(m[0])
			continue
		}
		lit.WriteByte(s[i])
		i++
	}
	flush()
	for i := range out {
		if out[i].v == nil {
			continue
		}
		before := i > 0 && out[i-1].v == nil && strings.HasSuffix(out[i-1].lit, `"`)
		after := i+1 < len(out) && out[i+1].v == nil && strings.HasPrefix(out[i+1].lit, `"`)
		out[i].quoted = before && after
	}
	return out, nil
}

// The kinds of value a variable holds, which decide its pattern and SQL.
const (
	kText     = iota // no spaces
	kSpaced          // may have spaces: matched up to what follows
	kBracket         // Apache's %t: [time], brackets included
	kTimeLoc         // 10/Oct/2000:13:55:36 -0700
	kTimeISO         // 2000-10-10T13:55:36-07:00
	kTimeEpS         // Unix seconds, with a fraction
	kTimeEpMS        // Unix milliseconds
	kTimeEpUS        // Unix microseconds
	kTimeFmt         // strftime, as given
)

// varMeaning is what a variable is: the column it fills and how.
type varMeaning struct {
	col  string // a web column; "" for fields
	kind int
	conv string // SQL over %s, the captured text; "" for text
	fmt  string // kTimeFmt's strftime
	pat  string // the value's own pattern, if it has one
}

// nginx writes a value per try, "a, b" (or "a : b" across an internal
// redirect): lists of these patterns, so two lists in a row split right.
func listOf(item string) string {
	return "(?:" + item + ")(?:(?:, | : )(?:" + item + "))*"
}

var (
	patSeconds = listOf(`[0-9.]+|-`)
	patAddrs   = listOf(`[^ ,"]+`)
	patStatus  = listOf(`[0-9]{3}|-`)
)

// SQL conversions of a captured value.
const (
	cvText    = "NULLIF(NULLIF(%s, ''), '-')"
	cvQuoted  = `NULLIF(NULLIF(replace(replace(%s, '\x22', '"'), '\"', '"'), ''), '-')`
	cvSeconds = "TRY_CAST(NULLIF(%s, '-') AS DOUBLE)"
	cvMillis  = "TRY_CAST(NULLIF(%s, '-') AS DOUBLE) / 1e3"
	cvMicros  = "TRY_CAST(NULLIF(%s, '-') AS DOUBLE) / 1e6"
	cvInt     = "TRY_CAST(NULLIF(%s, '-') AS BIGINT)"
)

var nginxVars = map[string]varMeaning{
	"remote_addr":            {col: "client_ip"},
	"realip_remote_addr":     {col: "client_ip"},
	"remote_user":            {col: "remote_user"},
	"time_local":             {col: "time", kind: kTimeLoc},
	"time_iso8601":           {col: "time", kind: kTimeISO},
	"msec":                   {col: "time", kind: kTimeEpS},
	"request":                {col: "request", kind: kSpaced},
	"request_method":         {col: "method"},
	"request_uri":            {col: "url"},
	"uri":                    {col: "path"},
	"document_uri":           {col: "path"},
	"args":                   {col: "query"},
	"query_string":           {col: "query"},
	"server_protocol":        {col: "protocol"},
	"status":                 {col: "status", conv: cvInt},
	"body_bytes_sent":        {col: "bytes_sent", conv: cvInt},
	"bytes_sent":             {col: "bytes_total", conv: cvInt},
	"http_referer":           {col: "referrer", kind: kSpaced},
	"http_user_agent":        {col: "user_agent", kind: kSpaced},
	"http_x_forwarded_for":   {col: "x_forwarded_for", kind: kSpaced, pat: patAddrs},
	"request_time":           {col: "request_time", conv: cvSeconds},
	"upstream_response_time": {col: "upstream_time", kind: kSpaced, conv: "list", pat: patSeconds},
	"upstream_addr":          {col: "upstream_addr", kind: kSpaced, conv: "last", pat: patAddrs},
	"upstream_status":        {col: "upstream_status", kind: kSpaced, conv: "laststatus", pat: patStatus},
	"host":                   {col: "host"},
	"http_host":              {col: "http_host"},
	"server_name":            {col: "server_name"},
	"ssl_protocol":           {col: "ssl_protocol"},
	"ssl_cipher":             {col: "ssl_cipher"},
	"request_id":             {col: "request_id"},
	"http_x_request_id":      {col: "request_id"},
	"http_x_amzn_trace_id":   {col: "request_id"},
	"request_length":         {col: "request_length", conv: cvInt},
}

func apacheMeaning(v *layoutVar) (varMeaning, string) {
	arg := strings.ToLower(v.arg)
	switch v.name {
	case "h", "a":
		if v.name == "a" && arg == "c" {
			return varMeaning{col: "peer_ip"}, "peer_ip"
		}
		return varMeaning{col: "client_ip"}, ""
	case "l":
		return varMeaning{}, "ident"
	case "u":
		return varMeaning{col: "remote_user"}, ""
	case "t":
		switch {
		case v.arg == "":
			return varMeaning{col: "time", kind: kBracket}, ""
		default:
			f := strings.TrimPrefix(strings.TrimPrefix(v.arg, "begin:"), "end:")
			switch f {
			case "sec":
				return varMeaning{col: "time", kind: kTimeEpS}, ""
			case "msec":
				return varMeaning{col: "time", kind: kTimeEpMS}, ""
			case "usec":
				return varMeaning{col: "time", kind: kTimeEpUS}, ""
			case "msec_frac", "usec_frac":
				return varMeaning{}, "time_" + f
			}
			return varMeaning{col: "time", kind: kTimeFmt, fmt: f}, ""
		}
	case "r":
		return varMeaning{col: "request", kind: kSpaced}, ""
	case "s":
		return varMeaning{col: "status", conv: cvInt}, ""
	case "b", "B":
		return varMeaning{col: "bytes_sent", conv: cvInt}, ""
	case "O":
		return varMeaning{col: "bytes_total", conv: cvInt}, ""
	case "I":
		return varMeaning{col: "request_length", conv: cvInt}, ""
	case "S":
		return varMeaning{}, "bytes_transferred"
	case "D":
		return varMeaning{col: "request_time", conv: cvMicros}, ""
	case "T":
		switch arg {
		case "ms":
			return varMeaning{col: "request_time", conv: cvMillis}, ""
		case "us":
			return varMeaning{col: "request_time", conv: cvMicros}, ""
		}
		return varMeaning{col: "request_time", conv: cvSeconds}, ""
	case "v":
		return varMeaning{col: "server_name"}, ""
	case "V":
		return varMeaning{col: "host"}, ""
	case "m":
		return varMeaning{col: "method"}, ""
	case "U":
		return varMeaning{col: "path"}, ""
	case "q":
		return varMeaning{col: "query", conv: "NULLIF(NULLIF(ltrim(%s, '?'), ''), '-')"}, ""
	case "H":
		return varMeaning{col: "protocol"}, ""
	case "L":
		return varMeaning{col: "request_id"}, ""
	case "i":
		switch arg {
		case "referer", "referrer":
			return varMeaning{col: "referrer", kind: kSpaced}, ""
		case "user-agent":
			return varMeaning{col: "user_agent", kind: kSpaced}, ""
		case "x-forwarded-for":
			return varMeaning{col: "x_forwarded_for", kind: kSpaced, pat: patAddrs}, ""
		case "host":
			return varMeaning{col: "http_host"}, ""
		case "x-request-id", "x-amzn-trace-id":
			return varMeaning{col: "request_id"}, ""
		}
		return varMeaning{kind: kSpaced}, "header_" + fieldName(arg)
	case "e", "n", "o", "C", "x", "^":
		return varMeaning{kind: kSpaced}, fieldName(arg)
	case "p":
		return varMeaning{}, "port"
	}
	return varMeaning{kind: kSpaced}, fieldName(v.name)
}

func fieldName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "field"
	}
	return b.String()
}

// strftimeOK keeps an Apache %{…}t format to what DuckDB's strptime reads.
var strftimeOK = regexp.MustCompile(`^(?:[^%]|%-?[aAbBdHIjmMpSyYzZf%])*$`)

// compileLayout turns a layout into the regex and SQL that read it.
func compileLayout(layout string) (*compiledLayout, error) {
	if len(layout) > maxLayout {
		return nil, fmt.Errorf("--web-log-format: the layout is longer than %d characters", maxLayout)
	}
	name := strings.ToLower(strings.TrimSpace(layout))
	if p, ok := webPresets[name]; ok {
		layout = p
	}
	s := unwrapLayout(layout)
	for _, r := range s {
		if r < ' ' && r != '\t' {
			return nil, errors.New("--web-log-format: the layout has a control character in it")
		}
	}
	pieces, err := splitLayout(s)
	if err != nil {
		return nil, fmt.Errorf("--web-log-format: %w", err)
	}
	vars := 0
	for _, p := range pieces {
		if p.v != nil {
			vars++
		}
	}
	switch {
	case vars == 0:
		return nil, errors.New("--web-log-format: the layout has no variables ($remote_addr, %h, …): give an nginx log_format or Apache LogFormat")
	case vars > maxLayoutVars:
		return nil, fmt.Errorf("--web-log-format: the layout has more than %d variables", maxLayoutVars)
	}

	var re strings.Builder
	re.WriteString("^")
	var names []string
	got := map[string]string{} // column -> SQL
	fields := map[string]string{}
	var fieldOrder []string
	key := ""
	for i, p := range pieces {
		if p.v == nil {
			// Spaces in the layout match one or more in the line.
			for j, part := range strings.Split(p.lit, " ") {
				if j > 0 {
					re.WriteString(" +")
				}
				re.WriteString(regexp.QuoteMeta(part))
			}
			continue
		}
		var m varMeaning
		field := ""
		if p.v.nginx {
			var ok bool
			if m, ok = nginxVars[p.v.name]; !ok {
				// Headers and the like may have spaces: they run to what
				// the layout has next.
				m, field = varMeaning{kind: kSpaced}, p.v.name
			}
		} else {
			m, field = apacheMeaning(p.v)
		}
		g := fmt.Sprintf("v%d", len(names))
		names = append(names, g)
		ref := "m." + g
		// The pattern: what's between quotes is anything but an unescaped
		// quote; what's in brackets, anything but the bracket; otherwise no
		// spaces, unless the value may have them, when it runs to what
		// comes next.
		next := ""
		if i+1 < len(pieces) && pieces[i+1].v == nil {
			next = pieces[i+1].lit
		}
		inBrackets := i > 0 && pieces[i-1].v == nil && strings.HasSuffix(pieces[i-1].lit, "[") && strings.HasPrefix(next, "]")
		switch {
		case m.kind == kBracket:
			re.WriteString(`\[([^\]]*)\]`)
		case p.quoted:
			re.WriteString(`((?:[^"\\]|\\.)*)`)
		case inBrackets:
			re.WriteString(`([^\]]*)`)
		case m.pat != "":
			re.WriteString("(" + m.pat + ")")
		case m.kind == kTimeLoc:
			re.WriteString(`([^ ]+ [+-][0-9]{4})`)
		case m.kind == kSpaced || m.kind == kTimeFmt:
			if next == "" {
				re.WriteString(`(.*)`)
			} else {
				re.WriteString(`(.*?)`)
			}
		default:
			re.WriteString(`([^ ]*)`)
		}
		if key == "" && (m.col == "time" || m.col == "status") {
			key = g
		}
		conv := m.conv
		val := ""
		switch {
		case m.kind == kTimeLoc || m.kind == kBracket:
			val = fmt.Sprintf(webTime, ref)
		case m.kind == kTimeISO:
			val = "CAST(TRY_CAST(" + ref + " AS TIMESTAMPTZ) AS TIMESTAMP)"
		case m.kind == kTimeEpS:
			val = "CAST(to_timestamp(TRY_CAST(" + ref + " AS DOUBLE)) AS TIMESTAMP)"
		case m.kind == kTimeEpMS:
			val = "CAST(epoch_ms(TRY_CAST(" + ref + " AS BIGINT)) AS TIMESTAMP)"
		case m.kind == kTimeEpUS:
			val = "CAST(make_timestamp(TRY_CAST(" + ref + " AS BIGINT)) AS TIMESTAMP)"
		case m.kind == kTimeFmt:
			if !strftimeOK.MatchString(m.fmt) {
				return nil, fmt.Errorf("--web-log-format: can't read times written as %q", m.fmt)
			}
			val = "CAST(try_strptime(" + ref + ", " + SQLString(m.fmt) + ") AS TIMESTAMP)"
		case conv == "list":
			val = secondsList(ref)
		case conv == "last":
			val = lastOf(ref)
		case conv == "laststatus":
			val = "TRY_CAST(regexp_extract(" + ref + ", '([0-9]{3})\\s*$', 1) AS INTEGER)"
		case conv != "":
			val = fmt.Sprintf(conv, ref)
		case p.quoted:
			val = fmt.Sprintf(cvQuoted, ref)
		default:
			val = fmt.Sprintf(cvText, ref)
		}
		if m.col == "" {
			if _, dup := fields[field]; !dup {
				fieldOrder = append(fieldOrder, field)
			}
			fields[field] = val
			continue
		}
		if _, dup := got[m.col]; !dup {
			got[m.col] = val
		}
	}
	re.WriteString("(.*)$")
	names = append(names, "extra")
	if _, ok := got["time"]; !ok {
		return nil, errors.New("--web-log-format: the layout has no time ($time_local, $time_iso8601, $msec, %t), which every chart needs")
	}
	if key == "" {
		key = names[0]
	}
	if _, err := regexp.Compile(re.String()); err != nil {
		return nil, fmt.Errorf("--web-log-format: %w", err)
	}

	e := map[string]string{"extra": "NULLIF(trim(m.extra), '')"}
	for _, c := range webCols {
		if v, ok := got[c.name]; ok {
			e[c.name] = v
		}
	}
	if r, ok := got["request"]; ok {
		parts := func(i int) string {
			return fmt.Sprintf("NULLIF(NULLIF(split_part(%s, ' ', %d), ''), '-')", r, i)
		}
		if e["method"] == "" {
			e["method"] = parts(1)
		}
		if e["url"] == "" {
			e["url"] = parts(2)
		}
		if e["protocol"] == "" {
			e["protocol"] = parts(3)
		}
	}
	if e["url"] == "" && e["path"] != "" {
		e["url"] = e["path"]
		if e["query"] != "" {
			e["url"] = e["path"] + " || coalesce('?' || " + e["query"] + ", '')"
		}
	}
	if e["url"] != "" {
		if e["path"] == "" {
			e["path"] = "NULLIF(split_part(" + e["url"] + ", '?', 1), '')"
		}
		if e["query"] == "" {
			e["query"] = "NULLIF(split_part(" + e["url"] + ", '?', 2), '')"
		}
	}
	if e["bytes_sent"] == "" && got["bytes_total"] != "" {
		e["bytes_sent"] = got["bytes_total"]
	}
	if e["host"] == "" {
		for _, alt := range []string{"http_host", "server_name"} {
			if got[alt] != "" {
				e["host"] = "regexp_replace(" + got[alt] + ", ':[0-9]+$', '')"
				break
			}
		}
	}
	// What else the layout logs, kept by name.
	for _, k := range []string{"bytes_total", "http_host", "server_name", "peer_ip"} {
		if v, ok := got[k]; ok {
			if _, dup := fields[k]; !dup {
				fieldOrder = append(fieldOrder, k)
				fields[k] = v
			}
		}
	}
	if len(fieldOrder) > 0 {
		var kv []string
		for _, k := range fieldOrder {
			kv = append(kv, SQLString(k)+": CAST("+fields[k]+" AS VARCHAR)")
		}
		e["fields"] = "MAP {" + strings.Join(kv, ", ") + "}"
	}
	return &compiledLayout{re: re.String(), names: names, exprs: e, key: key}, nil
}
