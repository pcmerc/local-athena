package logformat

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The access logs of proxies and a CDN: HAProxy, Envoy (and Istio),
// Traefik and Cloudflare. Each gets its own table, with the web table's
// column names where a value means the same (time, client_ip, method, url,
// path, status, bytes_sent, user_agent, request_time, upstream_time,
// upstream_addr, host, request_id, …), then its own fields, so the
// dashboard and the queries people write carry across.
//
// A line may come as the proxy wrote it, or as a container runtime keeps
// it: behind Kubernetes' (CRI's) "time stream F", or inside Docker's
// json-file {"log": "…"}.

// criPrefix is what Kubernetes' container runtimes put before each line.
const criPrefix = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9:]+) (?:stdout|stderr) [FP] `

var criLine = regexp.MustCompile(criPrefix)

// unwrapContainer is l without a container runtime's wrapping.
func unwrapContainer(l string) string {
	if loc := criLine.FindStringIndex(l); loc != nil {
		return l[loc[1]:]
	}
	if strings.HasPrefix(l, `{"log":`) {
		var d struct {
			Log    *string `json:"log"`
			Stream string  `json:"stream"`
		}
		if json.Unmarshal([]byte(l), &d) == nil && d.Log != nil && d.Stream != "" {
			return strings.TrimRight(*d.Log, "\r\n")
		}
	}
	return l
}

// bodySQL is SQL for a line without a container runtime's wrapping.
var bodySQL = `CASE WHEN starts_with(line, '{"log":') AND json_valid(line) AND json_exists(line, '$.stream') ` +
	`THEN rtrim(json_extract_string(line, '$.log'), chr(13) || chr(10)) ELSE regexp_replace(line, ` + SQLString(criPrefix) + `, '') END`

// anyUnwrapped reports whether one of the lines, unwrapped, is like ok.
func anyUnwrapped(ok func(string) bool) func([]string) bool {
	return func(lines []string) bool {
		for _, l := range lines {
			if ok(unwrapContainer(l)) {
				return true
			}
		}
		return false
	}
}

// pfield is a value of an entry: SQL for it from a text line's match m,
// and from a JSON entry j ("" where that form doesn't have it). Both are
// the same type.
type pfield struct{ name, text, json string }

// proxySpec is a format whose entries are text lines a regex reads, JSON
// objects, or either. Its columns are SQL over the fields by name, and j
// (the JSON entry, NULL for a text line).
type proxySpec struct {
	re     string // "" for JSON only
	names  []string
	key    string // a group every text entry fills
	isJSON string // SQL over j: a JSON entry ("" for text only)
	fields []pfield
	cols   []col
}

// jsonField is a value read out of an entry by its name.
var jsonField = regexp.MustCompile(`\bj->>('(?:[^']|'')*')`)

func (s proxySpec) apply(f *Format) {
	f.parse, f.unparsed = s.sql(false)
	// The layout, which says whether tables made before still fit, goes by
	// the SQL as it was written: how the values are read makes no difference
	// to them.
	f.layout = hashOf(f.Name, f.parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	f.parse, f.unparsed = s.sql(true)
	f.Columns = columnsOf(s.cols)
}

// sql is the SQL that parses the entries, and that for the lines that aren't
// any. With once, an entry is read once for all of its values: DuckDB reads
// it whole again for each j->>'name', and NULLIF, which most have around
// theirs, writes it twice more. That took a gigabyte for a thousand lines.
func (s proxySpec) sql(once bool) (parse, unparsed func(rel, src string) string) {
	j := "CAST(NULL AS JSON)"
	if s.isJSON != "" {
		j = "CASE WHEN starts_with(ltrim(body), '{') AND json_valid(body) THEN json(body) END"
	}
	m := ""
	if s.re != "" {
		m = fmt.Sprintf(", CASE WHEN j IS NULL THEN regexp_extract(body, %s, %s) END AS m", SQLString(s.re), sqlList(s.names))
	}
	vals := make([]string, len(s.fields))
	for i, fl := range s.fields {
		text, js := fl.text, fl.json
		if text == "" {
			text = "NULL"
		}
		if js == "" {
			js = "NULL"
		}
		vals[i] = fmt.Sprintf("CASE WHEN j IS NOT NULL THEN %s ELSE %s END AS %s", js, text, quoteIdent(fl.name))
	}
	var ok []string
	if s.isJSON != "" {
		ok = append(ok, "(j IS NOT NULL AND coalesce("+s.isJSON+", false))")
	}
	if s.re != "" {
		ok = append(ok, "(j IS NULL AND coalesce(m."+s.key+" <> '', false))")
	}
	values, isOK := strings.Join(vals, ",\n        "), strings.Join(ok, " OR ")
	x := ""
	if once {
		var keys []string
		read := func(sql string) string {
			return jsonField.ReplaceAllStringFunc(sql, func(m string) string {
				k := strings.TrimPrefix(m, "j->>")
				i := slices.Index(keys, k)
				if i < 0 {
					i = len(keys)
					keys = append(keys, k)
				}
				return fmt.Sprintf("x[%d]", i+1)
			})
		}
		if values, isOK = read(values), read(isOK); len(keys) > 0 {
			x = ", json_extract_string(j, [" + strings.Join(keys, ", ") + "]) AS x"
		}
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH l AS MATERIALIZED (
    SELECT line, filename, %[2]s AS body
    FROM %[1]s
    WHERE trim(line) <> ''
), b AS (
    SELECT line, filename, body, %[3]s AS j FROM l
), r AS MATERIALIZED (
    SELECT line, filename, j%[7]s%[4]s FROM b
), v AS (
    SELECT line, filename, j,
        %[5]s,
        %[6]s AS ok
    FROM r
)`, rel, bodySQL, j, m, values, isOK, x)
	}
	parse = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM v
WHERE ok
`, selectList(s.cols), src)
	}
	unparsed = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM v
WHERE NOT ok
`, src)
	}
	return parse, unparsed
}

// SQL helpers over a proxy's fields.

// isoTime reads an ISO 8601 time, with any offset and up to nanoseconds,
// as UTC.
func isoTime(e string) string {
	return `CAST(TRY_CAST(regexp_replace(` + e + `, '(\.[0-9]{6})[0-9]+', '\1') AS TIMESTAMPTZ) AS TIMESTAMP)`
}

// reqPart is the nth part (1: method, 2: target, 3: protocol) of an HTTP
// request line.
//
// A client that doesn't encode the spaces in a path has more than three
// words: all between the method and the protocol is the target then, so
// that no piece of a name is taken for the protocol.
func reqPart(e string, n int) string {
	part := func(i int) string { return fmt.Sprintf("split_part(%s, ' ', %d)", e, i) }
	const proto = `\s+([A-Za-z]{1,9}/[0-9][0-9.]*)\s*$`
	three := fmt.Sprintf("%s = '' AND (%s IN ('', '-') OR starts_with(%s, 'HTTP/'))", part(4), part(3), part(3))
	v := part(n)
	switch n {
	case 2:
		v = fmt.Sprintf("CASE WHEN %s THEN %s ELSE trim(regexp_replace(substr(%s, length(%s) + 2), '%s', '')) END", three, v, e, part(1), proto)
	case 3:
		v = fmt.Sprintf("CASE WHEN %s THEN %s ELSE regexp_extract(%s, '%s', 1) END", three, v, e, proto)
	}
	return "NULLIF(NULLIF(" + v + ", ''), '-')"
}

// pathOf and queryOf split a request target at its ?.
func pathOf(url string) string { return "NULLIF(split_part(" + url + ", '?', 1), '')" }
func queryOf(url string) string {
	return "CASE WHEN strpos(" + url + ", '?') > 0 THEN NULLIF(substr(" + url + ", strpos(" + url + ", '?') + 1), '') END"
}

// hostOf is the address of host:port, [v6]:port, or an address alone.
func hostOf(e string) string {
	return "CASE WHEN starts_with(" + e + ", '[') THEN regexp_extract(" + e + `, '^\[([^\]]*)\]', 1) ` +
		"WHEN length(" + e + ") - length(replace(" + e + ", ':', '')) = 1 THEN split_part(" + e + ", ':', 1) ELSE " + e + " END"
}

// privateAddr is a SQL test that the address e is private (RFC 1918 or
// fc00::/7), shared (100.64.0.0/10, which Kubernetes networks use too),
// loopback or link-local: another hop in your own network, such as an
// ingress gateway, rather than a client on the internet.
func privateAddr(e string) string {
	return "regexp_matches(" + e + `, '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1$|[fF][cCdD][0-9a-fA-F]{2}:|[fF][eE][89aAbB][0-9a-fA-F]:)')`
}

// msToSeconds is milliseconds as seconds, NULL when negative (not measured).
func msToSeconds(e string) string {
	return "CASE WHEN TRY_CAST(" + e + " AS DOUBLE) >= 0 THEN TRY_CAST(" + e + " AS DOUBLE) / 1000.0 END"
}

// tlsName writes a TLS version as the other logs do: TLSv1.3.
func tlsName(e string) string {
	return "CASE WHEN regexp_matches(" + e + ", '^[0-9.]+$') THEN 'TLSv' || " + e + " WHEN lower(" + e + ") IN ('none', '-', '') THEN NULL ELSE " + e + " END"
}

// webDescs are the web table's descriptions, for the columns the proxies
// share with it.
var webDescs = func() map[string]string {
	m := map[string]string{}
	for _, c := range webCols {
		m[c.name] = c.doc
	}
	return m
}()

// pcol is a column: its name, type, SQL and, for a column the web table
// has too, "" to take its description.
func pcol(name, typ, expr, doc string) col {
	if doc == "" {
		doc = webDescs[name]
	}
	if typ != "" && typ != "VARCHAR" && !strings.HasPrefix(expr, "TRY_CAST(") && !strings.HasPrefix(expr, "CAST(") {
		expr = "TRY_CAST(" + expr + " AS " + typ + ")"
	}
	return col{name, expr, doc}
}

// proxySamples are queries every proxy's table answers.
func proxySamples(extra ...Sample) []Sample {
	s := []Sample{
		{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       count(*) FILTER (WHERE status >= 500 AND upstream_status IS NULL) AS own_5xx
FROM {table}
GROUP BY day
ORDER BY day;`},
		{"Top paths", `SELECT method, path, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
		{"Back ends", `SELECT upstream_addr, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(upstream_time, 0.95), 3) AS upstream_p95_s
FROM {table}
GROUP BY upstream_addr
ORDER BY requests DESC
LIMIT 25;`},
		{"Top client IPs", `SELECT client_ip, count(*) AS requests, sum(bytes_sent) AS bytes_out
FROM {table}
GROUP BY client_ip
ORDER BY requests DESC
LIMIT 25;`},
	}
	return append(append(s, extra...), unparsedSample())
}

// ---- HAProxy --------------------------------------------------------------

// haproxyRe reads option httplog's line (and httpslog's, whose TLS fields
// follow the request), after a syslog header or none: the client, the
// time it was received, the frontend (~ for TLS), backend/server, the
// timers TR/Tw/Tc/Tr/Ta, the status, bytes, captured cookies, the
// termination state, the connection counts, the queues, the captured
// headers and the request line. HAProxy before 1.9 logged Tq/Tw/Tc/Tr/Tt,
// which read the same.
const haproxyRe = `^(?:.*?(?:: | - - ))?(\[[^\]]*\]|[^ \[]+):([0-9]+) \[([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]+))?\] ` +
	`([^ ]+) ([^ /]+)/([^ ]+) (-?[0-9]+)/(-?[0-9]+)/(-?[0-9]+)/(-?[0-9]+)/\+?(-?[0-9]+) (-?[0-9]+) \+?([0-9]+) ([^ ]+) ([^ ]+) ([^ ]{4}) ` +
	`([0-9]+)/([0-9]+)/([0-9]+)/([0-9]+)/\+?([0-9]+) ([0-9]+)/([0-9]+)(?: \{([^}]*)\})?(?: \{([^}]*)\})? "((?:[^"\\]|\\.)*)"(.*)$`

var haproxyNames = []string{"client", "cport", "ts", "frac", "frontend", "backend", "server", "t_req", "t_queue", "t_conn", "t_resp", "t_total",
	"status", "bytes", "reqcookie", "respcookie", "term", "actconn", "feconn", "beconn", "srvconn", "retries", "srvqueue", "bkqueue",
	"reqhdrs", "resphdrs", "request", "extra"}

// haproxySSL reads httpslog's fields after the request: the errors, the
// session's reuse, then SNI/version/cipher.
const haproxySSL = `'^ [^ /]*/[^ /]*/[^ /]*/[^ /]*/[^ /]* ([^ /]*)/([^ /]*)/([^ ]*)'`

// HAProxy is HAProxy's HTTP log.
var HAProxy = func() *Format {
	f := &Format{
		Name:  "haproxy",
		Title: "HAProxy",
		Table: "haproxy_logs",
		Samples: proxySamples(
			Sample{"Where the time goes, by server", `SELECT backend, server, count(*) AS requests,
       round(avg(time_queue_ms)) AS queue_ms, round(avg(time_connect_ms)) AS connect_ms,
       round(avg(time_response_ms)) AS response_ms, round(avg(time_total_ms)) AS total_ms
FROM {table}
WHERE time_response_ms >= 0
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			Sample{"Termination states", `SELECT termination_state, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx
FROM {table}
GROUP BY termination_state
ORDER BY requests DESC;`},
		),
	}
	hdrs := "string_split(request_headers, '|')"
	cols := []col{
		pcol("time", "TIMESTAMP", "time", "When HAProxy received the request (UTC: HAProxy writes its own local time, read here as UTC)"),
		pcol("client_ip", "", "client", ""),
		pcol("client_port", "INTEGER", "cport", "Client port"),
		pcol("method", "", reqPart("request", 1), ""),
		pcol("url", "", reqPart("request", 2), ""),
		pcol("path", "", pathOf(reqPart("request", 2)), ""),
		pcol("query", "", queryOf(reqPart("request", 2)), ""),
		pcol("protocol", "", reqPart("request", 3), ""),
		pcol("status", "INTEGER", "NULLIF(TRY_CAST(status AS INTEGER), -1)", "HTTP status code (NULL if none was sent)"),
		pcol("bytes_sent", "BIGINT", "bytes", "Bytes sent to the client, headers included"),
		pcol("referrer", "", "list_filter("+hdrs+", lambda h: regexp_matches(h, '^https?://'))[1]",
			"Referer header, if it is among the captured request headers"),
		pcol("user_agent", "", "list_filter("+hdrs+", lambda h: regexp_matches(h, '^[A-Za-z][A-Za-z0-9._+-]*/[0-9]'))[1]",
			"User-Agent header, if it is among the captured request headers"),
		pcol("request_time", "DOUBLE", msToSeconds("t_total"), "Seconds from the request's first byte to the response's last (Ta)"),
		pcol("upstream_time", "DOUBLE", msToSeconds("t_resp"), "Seconds the server took to send its response headers (Tr; NULL if it sent none)"),
		pcol("upstream_addr", "", "backend || '/' || server", "Backend and server that answered (backend/server)"),
		pcol("upstream_status", "INTEGER", "CASE WHEN server IS NOT NULL AND substr(term, 2, 1) IN ('D', 'L', '-') THEN NULLIF(TRY_CAST(status AS INTEGER), -1) END",
			"The status, if the server sent it; NULL when HAProxy answered itself (no server, a timeout, an error)"),
		pcol("host", "", "coalesce(regexp_replace(list_filter("+hdrs+`, lambda h: regexp_full_match(h, '[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:[0-9]+)?') AND regexp_matches(h, '[A-Za-z]'))[1], ':[0-9]+$', ''), sni)`,
			"Host the request was for: a captured Host header, or TLS's server name"),
		pcol("ssl_protocol", "", "sslv", "TLS version (option httpslog)"),
		pcol("ssl_cipher", "", "sslc", "TLS cipher (option httpslog)"),
		pcol("sni", "", "sni", "TLS server name the client asked for (option httpslog)"),
		pcol("frontend", "", "rtrim(frontend, '~')", "Frontend that took the request"),
		pcol("tls", "BOOLEAN", "CAST(ends_with(frontend, '~') AS BOOLEAN)", "Whether the client connected over TLS"),
		pcol("backend", "", "backend", "Backend the request went to"),
		pcol("server", "", "server", "Server that handled it (NULL for <NOSRV>: none did)"),
		pcol("time_request_ms", "INTEGER", "t_req", "Milliseconds to receive the request's headers (TR; -1 if it never came whole)"),
		pcol("time_queue_ms", "INTEGER", "t_queue", "Milliseconds in the queues (Tw; -1 if it never got out)"),
		pcol("time_connect_ms", "INTEGER", "t_conn", "Milliseconds to connect to the server (Tc; -1 if it didn't)"),
		pcol("time_response_ms", "INTEGER", "t_resp", "Milliseconds for the server's response headers (Tr; -1 if none came)"),
		pcol("time_total_ms", "INTEGER", "t_total", "Milliseconds in all (Ta, or Tt before HAProxy 1.9)"),
		pcol("termination_state", "", "term", "How the session ended: who ended it, at what stage, then persistence (---- when all went well)"),
		pcol("actconn", "INTEGER", "actconn", "Connections on the process when it was logged"),
		pcol("feconn", "INTEGER", "feconn", "Connections on the frontend"),
		pcol("beconn", "INTEGER", "beconn", "Connections on the backend"),
		pcol("srv_conn", "INTEGER", "srvconn", "Connections on the server"),
		pcol("retries", "INTEGER", "retries", "Connection retries to the server"),
		pcol("srv_queue", "INTEGER", "srvqueue", "Requests ahead of this one in the server's queue"),
		pcol("backend_queue", "INTEGER", "bkqueue", "Requests ahead of this one in the backend's queue"),
		pcol("request_cookie", "", "reqcookie", "Captured request cookie"),
		pcol("response_cookie", "", "respcookie", "Captured response cookie"),
		pcol("request_headers", "", "request_headers", "Captured request headers, | between them"),
		pcol("response_headers", "", "response_headers", "Captured response headers, | between them"),
		pcol("extra", "", "NULLIF(trim(extra), '')", ""),
		pcol("day", "DATE", "CAST(time AS DATE)", "Date of the request (UTC)"),
	}
	ssl := func(n int) string {
		return fmt.Sprintf("NULLIF(NULLIF(regexp_extract(m.extra, %s, %d), ''), '-')", haproxySSL, n)
	}
	proxySpec{
		re: haproxyRe, names: haproxyNames, key: "ts",
		fields: []pfield{
			{"time", `try_strptime(m.ts, '%d/%b/%Y:%H:%M:%S') + to_microseconds(coalesce(TRY_CAST(rpad(left(m.frac, 6), 6, '0') AS BIGINT), 0))`, ""},
			{"client", "trim(m.client, '[]')", ""},
			{"cport", "m.cport", ""},
			{"frontend", "m.frontend", ""},
			{"backend", mStr("backend"), ""},
			{"server", "NULLIF(NULLIF(m.server, '<NOSRV>'), '')", ""},
			{"t_req", "m.t_req", ""}, {"t_queue", "m.t_queue", ""}, {"t_conn", "m.t_conn", ""}, {"t_resp", "m.t_resp", ""}, {"t_total", "m.t_total", ""},
			{"status", "m.status", ""},
			{"bytes", "m.bytes", ""},
			{"reqcookie", mStr("reqcookie"), ""}, {"respcookie", mStr("respcookie"), ""},
			{"term", "m.term", ""},
			{"actconn", "m.actconn", ""}, {"feconn", "m.feconn", ""}, {"beconn", "m.beconn", ""}, {"srvconn", "m.srvconn", ""},
			{"retries", "m.retries", ""}, {"srvqueue", "m.srvqueue", ""}, {"bkqueue", "m.bkqueue", ""},
			{"request_headers", "NULLIF(m.reqhdrs, '')", ""},
			{"response_headers", "NULLIF(m.resphdrs, '')", ""},
			{"request", `replace(m.request, '\"', '"')`, ""},
			{"sni", ssl(1), ""}, {"sslv", ssl(2), ""}, {"sslc", ssl(3), ""},
			{"extra", "m.extra", ""},
		},
		cols: cols,
	}.apply(f)
	match := regexp.MustCompile(haproxyRe)
	f.byLines = anyUnwrapped(match.MatchString)
	f.Dash = &Dash{
		Status:   "status",
		Upstream: "upstream_status",
		Latency:  "request_time",
		Path:     "path",
		Target:   "coalesce(upstream_addr, '(none)')",
		Backend:  "upstream_addr",
		Phases: []Phase{
			{"Receiving the request", "request", "time_request_ms / 1000.0"},
			{"In the queue", "queue", "time_queue_ms / 1000.0"},
			{"Connecting to the server", "connect", "time_connect_ms / 1000.0"},
			{"The server", "server", "time_response_ms / 1000.0"},
			{"Sending the response", "sending", "(time_total_ms - time_request_ms - time_queue_ms - time_connect_ms - time_response_ms) / 1000.0"},
		},
		Client:    "client_ip",
		UserAgent: "user_agent",
		Bytes:     "bytes_sent",
		Group:     "frontend",
		Detail:    "NULLIF(termination_state, '----')",
		// The frontend's ~ says whether a request was over TLS; httpslog
		// says which version.
		TLSProtocol: "CASE WHEN tls THEN coalesce(ssl_protocol, 'TLS (version not logged)') END",
		TLSCipher:   "ssl_cipher",
		Labels: DashLabels{
			Group: "Frontend", GroupAll: "All frontends",
			Target: "Server", Targets: "Servers",
			TargetsHint:  "Backend/server that answered; (none): HAProxy answered itself",
			Own5xx:       "from HAProxy itself",
			Latency:      "total time",
			LatencyChart: "Total time (Ta)",
			Detail:       "termination",
		},
	}
	f.Trace = &Trace{
		Client:    "client_ip",
		Summary:   "time, status, method, url, request_time, upstream_addr, termination_state",
		Method:    "method",
		URL:       "CASE WHEN host IS NULL THEN url ELSE CASE WHEN tls THEN 'https://' ELSE 'http://' END || host || coalesce(url, '/') END",
		UserAgent: "user_agent",
	}
	return f
}()

// ---- Envoy ----------------------------------------------------------------

// envoyRe reads Envoy's default access log line, and Istio's: the start
// time, the request line, the status and response flags, (Istio:) the
// response code's and the connection termination's details and the
// upstream's failure reason, the bytes received and sent, the duration,
// then, each if there: the upstream's time, X-Forwarded-For, the user
// agent, the request ID, the authority and the upstream host, and
// (Istio:) the upstream cluster, the local and remote addresses, the SNI
// and the route.
var envoyRe = `^\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[^\]]+)\] ` + reQuoted + ` ([0-9]+|-) ([^ ]+)(?: ([^ "]+) ([^ "]+) ` + reQuoted + `)? ` +
	`([0-9]+|-) ([0-9]+|-) ([0-9]+|-)` +
	`(?: ([0-9]+|-)(?: ` + reQuoted + `(?: ` + reQuoted + `(?: ` + reQuoted + `(?: ` + reQuoted + `(?: ` + reQuoted +
	`(?: ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+))?)?)?)?)?)?)?(.*)$`

var envoyNames = []string{"ts", "request", "status", "flags", "details", "termination", "failure", "received", "sent", "duration",
	"ust", "xff", "agent", "reqid", "authority", "uhost", "ucluster", "ulocal", "dlocal", "dremote", "sni", "route", "extra"}

// envoyKeys are the names a JSON access log gives Envoy's values: Istio's,
// and the headers' own.
var envoyKeys = map[string][]string{
	"time":        {"start_time", "startTime", "timestamp"},
	"method":      {"method", `$.":method"`, "request_method"},
	"url":         {"path", `$."x-envoy-original-path"`, `$.":path"`, "request_path", "uri"},
	"protocol":    {"protocol"},
	"status":      {"response_code", "status", "status_code"},
	"flags":       {"response_flags"},
	"details":     {"response_code_details"},
	"termination": {"connection_termination_details"},
	"failure":     {"upstream_transport_failure_reason"},
	"received":    {"bytes_received"},
	"sent":        {"bytes_sent"},
	"duration":    {"duration", "duration_ms"},
	"ust":         {"upstream_service_time", `$."x-envoy-upstream-service-time"`},
	"xff":         {"x_forwarded_for", `$."x-forwarded-for"`},
	"agent":       {"user_agent", `$."user-agent"`},
	"reqid":       {"request_id", `$."x-request-id"`},
	"authority":   {"authority", `$.":authority"`, "host"},
	"uhost":       {"upstream_host"},
	"ucluster":    {"upstream_cluster"},
	"ulocal":      {"upstream_local_address"},
	"dlocal":      {"downstream_local_address"},
	"dremote":     {"downstream_remote_address"},
	"sni":         {"requested_server_name"},
	"route":       {"route_name"},
	"tlsv":        {"downstream_tls_version", "tls_version"},
	"tlsc":        {"downstream_tls_cipher", "tls_cipher"},
}

// Envoy is Envoy's HTTP access log, as its default format, Istio's, or
// JSON with Istio's names.
var Envoy = func() *Format {
	f := &Format{
		Name:  "envoy",
		Title: "Envoy (and Istio)",
		Table: "envoy_logs",
		Samples: proxySamples(
			Sample{"Response flags", `SELECT response_flags, response_code_details, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx
FROM {table}
WHERE response_flags IS NOT NULL
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			Sample{"Upstream clusters", `SELECT upstream_cluster, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(upstream_time, 0.95), 3) AS upstream_p95_s
FROM {table}
GROUP BY upstream_cluster
ORDER BY requests DESC
LIMIT 25;`},
		),
	}
	req := `replace(m.request, '\"', '"')`
	text := map[string]string{
		"time": isoTime("m.ts"), "method": reqPart(req, 1), "url": reqPart(req, 2), "protocol": reqPart(req, 3),
		"status": mStr("status"), "flags": mStr("flags"), "details": mStr("details"), "termination": mStr("termination"), "failure": mUnquote("failure"),
		"received": mStr("received"), "sent": mStr("sent"), "duration": mStr("duration"), "ust": mStr("ust"),
		"xff": mUnquote("xff"), "agent": mUnquote("agent"), "reqid": mUnquote("reqid"), "authority": mUnquote("authority"), "uhost": mUnquote("uhost"),
		"ucluster": mStr("ucluster"), "ulocal": mStr("ulocal"), "dlocal": mStr("dlocal"), "dremote": mStr("dremote"), "sni": mStr("sni"), "route": mStr("route"),
	}
	order := []string{"time", "method", "url", "protocol", "status", "flags", "details", "termination", "failure", "received", "sent", "duration", "ust",
		"xff", "agent", "reqid", "authority", "uhost", "ucluster", "ulocal", "dlocal", "dremote", "sni", "route", "tlsv", "tlsc"}
	var fields []pfield
	for _, n := range order {
		js := apigwValue(envoyKeys[n])
		if n == "time" {
			js = isoTime(js)
		}
		fields = append(fields, pfield{n, text[n], js})
	}
	fields = append(fields, pfield{"extra", "NULLIF(trim(m.extra), '')", ""})
	cols := []col{
		pcol("time", "TIMESTAMP", "time", "When Envoy started on the request (UTC)"),
		pcol("client_ip", "", "CASE WHEN "+hostOf("dremote")+" IS NOT NULL AND NOT "+privateAddr(hostOf("dremote"))+" THEN "+hostOf("dremote")+
			" ELSE coalesce(NULLIF(trim(list_last(string_split(xff, ','))), ''), "+hostOf("dremote")+") END",
			"Client IP address: the downstream remote address; when that is another hop in your network (a private address, such as an Istio gateway's) "+
				"or isn't logged, X-Forwarded-For's last entry, the one that hop added"),
		pcol("method", "", "method", ""),
		pcol("url", "", "url", ""),
		pcol("path", "", pathOf("url"), ""),
		pcol("query", "", queryOf("url"), ""),
		pcol("protocol", "", "protocol", ""),
		pcol("status", "INTEGER", "status", "HTTP status code (0: no response was sent)"),
		pcol("bytes_sent", "BIGINT", "sent", ""),
		pcol("user_agent", "", "agent", ""),
		pcol("request_time", "DOUBLE", msToSeconds("duration"), "Seconds from the request's first byte to the response's last"),
		pcol("upstream_time", "DOUBLE", msToSeconds("ust"), "Seconds the upstream took (x-envoy-upstream-service-time)"),
		pcol("upstream_addr", "", "regexp_replace(uhost, '^tcp://', '')", "Upstream host that answered"),
		pcol("upstream_status", "INTEGER", "CASE WHEN details = 'via_upstream' OR details IS NULL AND uhost IS NOT NULL AND flags IS NULL THEN TRY_CAST(status AS INTEGER) END",
			"The status, if the upstream sent it; NULL when Envoy answered itself (its response flags or details say so)"),
		pcol("host", "", "authority", "Host the request was for (:authority)"),
		pcol("x_forwarded_for", "", "xff", ""),
		pcol("ssl_protocol", "", tlsName("tlsv"), "TLS version (JSON logs with downstream_tls_version)"),
		pcol("ssl_cipher", "", "tlsc", "TLS cipher (JSON logs with downstream_tls_cipher)"),
		pcol("request_id", "", "reqid", "Request ID (x-request-id), the same across the proxies a request goes through"),
		pcol("bytes_received", "BIGINT", "received", "Request body bytes"),
		pcol("response_flags", "", "flags", "Envoy's response flags: UH no healthy upstream, UF connection failure, UT timeout, NR no route, …"),
		pcol("response_code_details", "", "details", "Why the response has its status (via_upstream: the upstream's)"),
		pcol("connection_termination_details", "", "termination", "Why Envoy closed the connection"),
		pcol("upstream_transport_failure_reason", "", "failure", "Why the connection to the upstream failed"),
		pcol("upstream_cluster", "", "ucluster", "Upstream cluster"),
		pcol("upstream_local_address", "", "ulocal", "Envoy's address on the upstream connection"),
		pcol("downstream_local_address", "", "dlocal", "Address the client connected to"),
		pcol("downstream_remote_address", "", "dremote", "Address the connection came from"),
		pcol("sni", "", "sni", "TLS server name the client asked for"),
		pcol("route_name", "", "route", "Route that matched"),
		pcol("record", "", "j", "The whole entry, for JSON logs: record->>'yourField'"),
		pcol("extra", "", "extra", ""),
		pcol("day", "DATE", "CAST(time AS DATE)", "Date of the request (UTC)"),
	}
	proxySpec{
		re: envoyRe, names: envoyNames, key: "ts",
		isJSON: apigwValue(envoyKeys["status"]) + " IS NOT NULL AND coalesce(" + apigwValue(envoyKeys["method"]) + ", " + apigwValue(envoyKeys["uhost"]) + ", " +
			apigwValue(envoyKeys["duration"]) + ") IS NOT NULL",
		fields: fields,
		cols:   cols,
	}.apply(f)
	text1 := regexp.MustCompile(envoyRe)
	f.byLines = anyUnwrapped(func(l string) bool {
		if strings.HasPrefix(l, "{") {
			return envoyJSON.MatchString(l)
		}
		return text1.MatchString(l)
	})
	f.Dash = &Dash{
		Status:   "status",
		Upstream: "upstream_status",
		Latency:  "request_time",
		Path:     "path",
		Target:   "coalesce(upstream_cluster, upstream_addr, '(none)')",
		Backend:  "upstream_addr",
		Phases: []Phase{
			{"Envoy", "envoy", "coalesce(request_time - upstream_time, -1)"},
			{"Upstream", "upstream", "coalesce(upstream_time, -1)"},
		},
		Client:    "client_ip",
		UserAgent: "user_agent",
		Bytes:     "bytes_sent",
		Group:     "host",
		Detail:    "NULLIF(concat_ws(' ', response_flags, NULLIF(response_code_details, 'via_upstream')), '')",
		// Only JSON logs that name a TLS version say whether a request
		// was over TLS.
		TLSProtocol: "ssl_protocol",
		TLSCipher:   "ssl_cipher",
		TLSKnown:    "ssl_protocol IS NOT NULL OR json_exists(record, '$.downstream_tls_version') OR json_exists(record, '$.tls_version')",
		Labels: DashLabels{
			Group: "Host", GroupAll: "All hosts",
			Target: "Upstream", Targets: "Upstreams",
			TargetsHint:  "Upstream clusters, or hosts where no cluster is logged; (none): Envoy answered itself",
			Own5xx:       "from Envoy itself",
			Latency:      "duration",
			LatencyChart: "Duration",
			Detail:       "flags",
		},
	}
	f.Trace = &Trace{
		ID: "request_id", IDName: "request_id", Client: "client_ip",
		Summary:   "time, status, method, url, request_time, upstream_addr, response_flags, request_id",
		Method:    "method",
		URL:       "CASE WHEN host IS NULL THEN url ELSE 'https://' || host || coalesce(url, '/') END",
		UserAgent: "user_agent",
	}
	return f
}()

var envoyJSON = regexp.MustCompile(`"response_code"\s*:.*"(?:upstream_host|response_flags|upstream_cluster)"\s*:|"(?:upstream_host|response_flags|upstream_cluster)"\s*:.*"response_code"\s*:`)

// ---- Traefik --------------------------------------------------------------

// traefikRe reads Traefik's common log format: the combined format, then
// the requests since Traefik started, the router, the server's URL and
// the duration.
var traefikRe = `^([^ ]+) - ([^ ]+) \[([^\]]+)\] ` + reQuoted + ` ([0-9]{3}|-) ([0-9]+|-) ` + reQuoted + ` ` + reQuoted + ` ([0-9]+|-) ` +
	reQuoted + ` ` + reQuoted + ` ([0-9]+)ms(.*)$`

var traefikNames = []string{"client", "ruser", "ts", "request", "status", "bytes", "referer", "agent", "reqcount", "router", "service", "ms", "extra"}

// Traefik is Traefik's access log, in its common format or JSON.
var Traefik = func() *Format {
	f := &Format{
		Name:  "traefik",
		Title: "Traefik",
		Table: "traefik_logs",
		Samples: proxySamples(
			Sample{"Routers and services", `SELECT router, service, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
		),
	}
	req := `replace(m.request, '\"', '"')`
	jv := func(keys ...string) string { return apigwValue(keys) }
	fields := []pfield{
		{"time", fmt.Sprintf(webTime, "m.ts"), isoTime(jv("StartUTC", "StartLocal", "time"))},
		{"client", mStr("client"), jv("ClientHost")},
		{"cport", "", jv("ClientPort")},
		{"ruser", mStr("ruser"), jv("ClientUsername")},
		{"method", reqPart(req, 1), jv("RequestMethod")},
		{"url", reqPart(req, 2), jv("RequestPath")},
		{"protocol", reqPart(req, 3), jv("RequestProtocol")},
		{"scheme", "", jv("RequestScheme")},
		{"status", mStr("status"), jv("DownstreamStatus")},
		{"bytes", mStr("bytes"), jv("DownstreamContentSize")},
		{"referer", mUnquote("referer"), jv(`$."request_Referer"`)},
		{"agent", mUnquote("agent"), jv(`$."request_User-Agent"`)},
		{"reqcount", mStr("reqcount"), jv("RequestCount")},
		{"router", mUnquote("router"), jv("RouterName")},
		{"service_url", mUnquote("service"), jv("ServiceURL")},
		{"duration_ms", "TRY_CAST(m.ms AS DOUBLE)", "TRY_CAST(" + jv("Duration") + " AS DOUBLE) / 1e6"},
		{"origin_ms", "", "TRY_CAST(" + jv("OriginDuration") + " AS DOUBLE) / 1e6"},
		{"origin_status", "", jv("OriginStatus")},
		{"service", "", jv("ServiceName")},
		{"service_addr", "", jv("ServiceAddr")},
		{"host", "", jv("RequestHost")},
		{"entrypoint", "", jv("entryPointName", "EntryPointName")},
		{"retries", "", jv("RetryAttempts")},
		{"request_size", "", jv("RequestContentSize")},
		{"tlsv", "", jv("TLSVersion")},
		{"tlsc", "", jv("TLSCipher")},
		{"xff", "", jv(`$."request_X-Forwarded-For"`)},
		{"reqid", "", jv(`$."request_X-Request-Id"`, `$."request_X-Request-ID"`)},
		{"trace_id", "", jv("trace_id", "TraceId")},
		{"extra", "NULLIF(trim(m.extra), '')", ""},
	}
	serverOf := `regexp_extract(service_url, '^[A-Za-z][A-Za-z0-9+.-]*://([^/]+)', 1)`
	cols := []col{
		pcol("time", "TIMESTAMP", "time", "When Traefik started on the request (UTC)"),
		pcol("client_ip", "", "client", "Client IP address: the connection's, which a client can't write"),
		pcol("client_port", "INTEGER", "cport", "Client port (JSON logs)"),
		pcol("remote_user", "", "ruser", ""),
		pcol("method", "", "method", ""),
		pcol("url", "", "url", ""),
		pcol("path", "", pathOf("url"), ""),
		pcol("query", "", queryOf("url"), ""),
		pcol("protocol", "", "protocol", ""),
		pcol("scheme", "", "scheme", "http or https (JSON logs)"),
		pcol("status", "INTEGER", "status", "HTTP status code sent to the client"),
		pcol("bytes_sent", "BIGINT", "bytes", ""),
		pcol("referrer", "", "referer", "Referer header (in JSON logs, if headers are kept)"),
		pcol("user_agent", "", "agent", "User-Agent header (in JSON logs, if headers are kept)"),
		pcol("request_time", "DOUBLE", "duration_ms / 1000.0", "Seconds Traefik took over the request, the server's time included"),
		pcol("upstream_time", "DOUBLE", "origin_ms / 1000.0", "Seconds the server took (JSON logs)"),
		pcol("upstream_addr", "", "coalesce(service_addr, NULLIF("+serverOf+", ''))", "Server that answered (ip:port)"),
		pcol("upstream_status", "INTEGER", "CASE WHEN j IS NOT NULL THEN TRY_CAST(origin_status AS INTEGER) "+
			"WHEN service_url IS NOT NULL AND TRY_CAST(status AS INTEGER) NOT IN (502, 504) THEN TRY_CAST(status AS INTEGER) END",
			"The server's status; NULL when Traefik answered itself. The common format doesn't log it: there, a request that reached a server is taken to have its status, unless a 502 or 504, taken to be Traefik's"),
		pcol("host", "", "host", "Host the request was for (JSON logs)"),
		pcol("x_forwarded_for", "", "xff", "X-Forwarded-For header (JSON logs, if headers are kept)"),
		pcol("ssl_protocol", "", tlsName("tlsv"), "TLS version (JSON logs)"),
		pcol("ssl_cipher", "", "tlsc", "TLS cipher (JSON logs)"),
		pcol("request_id", "", "reqid", "X-Request-Id header (JSON logs, if headers are kept)"),
		pcol("router", "", "router", "Router that matched"),
		pcol("service", "", "service", "Service that handled it (JSON logs)"),
		pcol("service_url", "", "service_url", "Server's URL"),
		pcol("entrypoint", "", "entrypoint", "Entry point the request came in on (JSON logs)"),
		pcol("retries", "INTEGER", "retries", "Retries to the service (JSON logs)"),
		pcol("request_count", "BIGINT", "reqcount", "Requests Traefik had taken since it started"),
		pcol("request_content_size", "BIGINT", "request_size", "Request body bytes (JSON logs)"),
		pcol("trace_id", "", "trace_id", "Trace ID (JSON logs, with tracing on)"),
		pcol("record", "", "j", "The whole entry, for JSON logs: record->>'yourField'"),
		pcol("extra", "", "extra", ""),
		pcol("day", "DATE", "CAST(time AS DATE)", "Date of the request (UTC)"),
	}
	proxySpec{
		re: traefikRe, names: traefikNames, key: "ts",
		isJSON: "coalesce(" + jv("DownstreamStatus") + ", " + jv("RequestMethod") + ") IS NOT NULL AND coalesce(" +
			jv("ClientHost") + ", " + jv("ClientAddr") + ", " + jv("RouterName") + ", " + jv("StartUTC") + ") IS NOT NULL",
		fields: fields,
		cols:   cols,
	}.apply(f)
	text1 := regexp.MustCompile(traefikRe)
	f.byLines = anyUnwrapped(func(l string) bool {
		if strings.HasPrefix(l, "{") {
			return traefikJSON.MatchString(l)
		}
		return text1.MatchString(l)
	})
	f.Dash = &Dash{
		Status:   "status",
		Upstream: "upstream_status",
		Latency:  "request_time",
		Path:     "path",
		Target:   "coalesce(router, '-')",
		Backend:  "upstream_addr",
		Phases: []Phase{
			{"Traefik", "traefik", "coalesce(request_time - upstream_time, -1)"},
			{"The server", "server", "coalesce(upstream_time, -1)"},
		},
		Client:    "client_ip",
		UserAgent: "user_agent",
		Bytes:     "bytes_sent",
		Group:     "host",
		// The common format doesn't say whether a request was over TLS.
		TLSProtocol: "ssl_protocol",
		TLSCipher:   "ssl_cipher",
		TLSKnown:    "record IS NOT NULL",
		Labels: DashLabels{
			Group: "Host", GroupAll: "All hosts",
			Target: "Router", Targets: "Routers",
			TargetsHint:  "Traefik's routers",
			Own5xx:       "from Traefik itself",
			Latency:      "duration",
			LatencyChart: "Duration",
		},
	}
	f.Trace = &Trace{
		Client:    "client_ip",
		Summary:   "time, status, method, url, request_time, router, upstream_addr",
		Method:    "method",
		URL:       "CASE WHEN host IS NULL THEN url ELSE coalesce(scheme, 'https') || '://' || host || coalesce(url, '/') END",
		UserAgent: "user_agent",
	}
	return f
}()

var traefikJSON = regexp.MustCompile(`"DownstreamStatus"\s*:|"RequestMethod"\s*:.*"RouterName"\s*:|"RouterName"\s*:.*"RequestMethod"\s*:`)

// ---- Cloudflare -----------------------------------------------------------

// logpushTime reads a Logpush time: RFC 3339, or Unix seconds, milliseconds,
// microseconds or nanoseconds, as the job's timestamp_format has it.
func logpushTime(e string) string {
	return "CASE WHEN regexp_full_match(" + e + ", '[0-9]+') THEN make_timestamp(CASE WHEN length(" + e + ") >= 18 THEN TRY_CAST(" + e + " AS BIGINT) // 1000 " +
		"WHEN length(" + e + ") >= 15 THEN TRY_CAST(" + e + " AS BIGINT) WHEN length(" + e + ") >= 12 THEN TRY_CAST(" + e + " AS BIGINT) * 1000 " +
		"ELSE TRY_CAST(" + e + " AS BIGINT) * 1000000 END) ELSE " + isoTime(e) + " END"
}

// logpushFine: a Logpush time finer than a second.
func logpushFine(e string) string {
	return "(regexp_full_match(" + e + ", '[0-9]{12,}') OR strpos(" + e + ", '.') > 0)"
}

// Cloudflare is Cloudflare's HTTP request logs, as Logpush writes them:
// a JSON object a line, with the fields the job picked.
var Cloudflare = func() *Format {
	f := &Format{
		Name:  "cloudflare",
		Title: "Cloudflare HTTP requests",
		Table: "cloudflare_logs",
		Samples: proxySamples(
			Sample{"Cache", `SELECT cache_status, count(*) AS requests, sum(bytes_sent) AS bytes_out,
       count(*) FILTER (WHERE upstream_status IS NOT NULL) AS to_origin
FROM {table}
GROUP BY cache_status
ORDER BY requests DESC;`},
			Sample{"Security actions", `SELECT security_action, security_rule_id, count(*) AS requests, count(DISTINCT client_ip) AS clients
FROM {table}
WHERE security_action IS NOT NULL AND security_action NOT IN ('unknown', 'skip')
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			Sample{"Data centers", `SELECT colo, count(*) AS requests, round(quantile_cont(request_time, 0.95), 3) AS p95_s
FROM {table}
GROUP BY colo
ORDER BY requests DESC
LIMIT 25;`},
		),
	}
	jv := func(keys ...string) string { return apigwValue(keys) }
	start, end := jv("EdgeStartTimestamp"), jv("EdgeEndTimestamp")
	fields := []pfield{
		{"time", "", logpushTime(start)},
		{"end_time", "", logpushTime(end)},
		{"fine", "", logpushFine(start) + " AND " + logpushFine(end)},
		{"client", "", jv("ClientIP")},
		{"cport", "", jv("ClientSrcPort")},
		{"method", "", jv("ClientRequestMethod")},
		{"uri", "", jv("ClientRequestURI")},
		{"rpath", "", jv("ClientRequestPath")},
		{"protocol", "", jv("ClientRequestProtocol")},
		{"scheme", "", jv("ClientRequestScheme")},
		{"host", "", jv("ClientRequestHost")},
		{"status", "", jv("EdgeResponseStatus")},
		{"body_bytes", "", jv("EdgeResponseBodyBytes")},
		{"resp_bytes", "", jv("EdgeResponseBytes")},
		{"referer", "", jv("ClientRequestReferer")},
		{"agent", "", jv("ClientRequestUserAgent")},
		{"origin_ms", "", "coalesce(TRY_CAST(" + jv("OriginResponseDurationMs") + " AS DOUBLE), TRY_CAST(" + jv("OriginResponseTime") + " AS DOUBLE) / 1e6)"},
		{"origin_ip", "", jv("OriginIP")},
		{"origin_status", "", jv("OriginResponseStatus")},
		{"sslp", "", jv("ClientSSLProtocol")},
		{"sslc", "", jv("ClientSSLCipher")},
		{"ray", "", jv("RayID")},
		{"req_bytes", "", jv("ClientRequestBytes")},
		{"country", "", jv("ClientCountry")},
		{"asn", "", jv("ClientASN")},
		{"device", "", jv("ClientDeviceType")},
		{"colo", "", jv("EdgeColoCode")},
		{"cache", "", jv("CacheCacheStatus")},
		{"sec_action", "", jv("SecurityAction", "WAFAction")},
		{"sec_rule", "", jv("SecurityRuleID", "WAFRuleID")},
		{"sec_desc", "", jv("SecurityRuleDescription")},
		{"bot_score", "", jv("BotScore")},
		{"ja3", "", jv("JA3Hash")},
		{"ja4", "", jv("JA4")},
		{"ttfb", "", jv("EdgeTimeToFirstByteMs")},
		{"zone_name", "", jv("ZoneName")},
		{"worker", "", jv("WorkerSubrequest")},
	}
	url := "coalesce(uri, rpath)"
	cols := []col{
		pcol("time", "TIMESTAMP", "time", "When Cloudflare's edge got the request (UTC)"),
		pcol("client_ip", "", "client", ""),
		pcol("client_port", "INTEGER", "cport", "Client port"),
		pcol("method", "", "method", ""),
		pcol("url", "", url, "Request target as sent: path and query (ClientRequestURI)"),
		pcol("path", "", "coalesce(rpath, "+pathOf(url)+")", ""),
		pcol("query", "", queryOf(url), ""),
		pcol("protocol", "", "protocol", ""),
		pcol("scheme", "", "scheme", "http or https"),
		pcol("status", "INTEGER", "status", "HTTP status code the edge sent"),
		pcol("bytes_sent", "BIGINT", "coalesce(body_bytes, resp_bytes)", "Response body bytes (or, without EdgeResponseBodyBytes, the whole response's)"),
		pcol("response_bytes", "BIGINT", "resp_bytes", "Response bytes, headers included"),
		pcol("referrer", "", "referer", ""),
		pcol("user_agent", "", "agent", ""),
		pcol("request_time", "DOUBLE", "CASE WHEN fine THEN date_diff('microsecond', time, end_time) / 1e6 ELSE "+msToSeconds("ttfb")+" END",
			"Seconds from the edge's start to its end; to the first byte where the job's times are to the second only"),
		pcol("upstream_time", "DOUBLE", "CASE WHEN TRY_CAST(origin_status AS INTEGER) > 0 THEN origin_ms / 1000.0 END", "Seconds the origin took (NULL when it wasn't asked)"),
		pcol("upstream_addr", "", "NULLIF(origin_ip, '')", "Origin server's address"),
		pcol("upstream_status", "INTEGER", "NULLIF(TRY_CAST(origin_status AS INTEGER), 0)", "Origin's status; NULL when Cloudflare answered itself (the cache, a block, an error)"),
		pcol("host", "", "host", ""),
		pcol("ssl_protocol", "", tlsName("sslp"), "TLS version (NULL: plain HTTP)"),
		pcol("ssl_cipher", "", "NULLIF(NULLIF(sslc, 'NONE'), 'none')", "TLS cipher"),
		pcol("request_id", "", "ray", "Cloudflare's Ray ID"),
		pcol("request_length", "BIGINT", "req_bytes", ""),
		pcol("country", "", "upper(country)", "Client's country, by Cloudflare"),
		pcol("asn", "BIGINT", "asn", "Client's autonomous system number"),
		pcol("device_type", "", "device", "Client's device type"),
		pcol("colo", "", "colo", "Data center that served it (airport code)"),
		pcol("cache_status", "", "cache", "Cache status: hit, miss, expired, dynamic, …"),
		pcol("security_action", "", "sec_action", "What Cloudflare's security did: block, managedChallenge, …"),
		pcol("security_rule_id", "", "sec_rule", "Rule that acted"),
		pcol("security_rule_description", "", "sec_desc", "The rule's description"),
		pcol("bot_score", "INTEGER", "bot_score", "Bot score, 1 (bot) to 99 (human)"),
		// Named as AWS WAF's are.
		pcol("ja3fingerprint", "", "NULLIF(ja3, '')", "JA3 TLS fingerprint (JA3Hash; for zones with Bot Management)"),
		pcol("ja4fingerprint", "", "NULLIF(ja4, '')", "JA4 TLS fingerprint (for zones with Bot Management)"),
		pcol("ttfb_ms", "DOUBLE", "ttfb", "Milliseconds to the response's first byte"),
		pcol("zone", "", "zone_name", "Zone"),
		pcol("worker_subrequest", "BOOLEAN", "worker", "Whether a Worker sent it"),
		pcol("record", "", "j", "The whole entry: record->>'YourField' for fields not read above"),
		pcol("day", "DATE", "CAST(time AS DATE)", "Date of the request (UTC)"),
	}
	proxySpec{
		isJSON: "coalesce(" + jv("RayID") + ", " + start + ") IS NOT NULL AND coalesce(" + jv("EdgeResponseStatus") + ", " + jv("ClientRequestURI") + ", " +
			jv("ClientRequestHost") + ") IS NOT NULL",
		fields: fields,
		cols:   cols,
	}.apply(f)
	f.byLines = anyUnwrapped(func(l string) bool {
		return strings.HasPrefix(l, "{") && cloudflareJSON.MatchString(l) && strings.Contains(l, `"Client`)
	})
	f.Dash = &Dash{
		Status:   "status",
		Upstream: "upstream_status",
		Latency:  "request_time",
		Path:     "path",
		Target:   "coalesce(colo, '-')",
		Phases: []Phase{
			{"Cloudflare", "edge", "coalesce(request_time - upstream_time, -1)"},
			{"The origin", "origin", "coalesce(upstream_time, -1)"},
		},
		Client:       "client_ip",
		UserAgent:    "user_agent",
		Bytes:        "bytes_sent",
		Group:        "host",
		Detail:       "coalesce(NULLIF(NULLIF(security_action, 'unknown'), 'skip'), cache_status)",
		TLSProtocol:  "ssl_protocol",
		TLSCipher:    "ssl_cipher",
		TLSKnown:     "json_exists(record, '$.ClientSSLProtocol')",
		Fingerprints: "ja4fingerprint, ja3fingerprint",
		Labels: DashLabels{
			Group: "Host", GroupAll: "All hosts",
			Target: "Data center", Targets: "Data centers",
			TargetsHint:  "Where Cloudflare served the requests from (airport code)",
			Own5xx:       "from Cloudflare itself",
			Latency:      "edge time",
			LatencyChart: "Edge time",
			Detail:       "action",
		},
	}
	f.Trace = &Trace{
		ID: "request_id", IDName: "request_id", Client: "client_ip",
		Summary:   "time, status, method, url, request_time, cache_status, colo, request_id",
		Method:    "method",
		URL:       "CASE WHEN host IS NULL THEN url ELSE coalesce(scheme, 'https') || '://' || host || coalesce(url, '/') END",
		UserAgent: "user_agent",
	}
	return f
}()

var cloudflareJSON = regexp.MustCompile(`"RayID"\s*:.*"(?:EdgeStartTimestamp|EdgeResponseStatus)"\s*:|"(?:EdgeStartTimestamp|EdgeResponseStatus)"\s*:.*"RayID"\s*:`)
