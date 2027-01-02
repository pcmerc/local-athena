package logformat

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// CloudFront real-time logs reach S3 through Kinesis Data Streams and
// Firehose: a line per request, its fields separated by tabs, with no
// header. Which fields a line holds is the real-time log configuration's
// choice, and they always come in the order AWS documents, whatever order
// the configuration lists them in.

// cfRealtimeFields are the fields, in the order AWS documents and delivers
// them. A configuration that takes every one has 43 (the newer fields after
// these are listed for --cloudfront-realtime-fields).
var cfRealtimeFields = strings.Fields(`timestamp c-ip time-to-first-byte sc-status sc-bytes cs-method cs-protocol cs-host
cs-uri-stem cs-bytes x-edge-location x-edge-request-id x-host-header time-taken cs-protocol-version c-ip-version
cs-user-agent cs-referer cs-cookie cs-uri-query x-edge-response-result-type x-forwarded-for ssl-protocol ssl-cipher
x-edge-result-type fle-encrypted-fields fle-status sc-content-type sc-content-len sc-range-start sc-range-end c-port
x-edge-detailed-result-type c-country cs-accept-encoding cs-accept cache-behavior-path-pattern cs-headers
cs-header-names cs-headers-count origin-fbl origin-lbl asn`)

// cfRealtimeNewer are fields AWS added later: a configuration naming them
// says where they are.
var cfRealtimeNewer = strings.Fields(`primary-distribution-id primary-distribution-dns-name
cmcd-encoded-bitrate cmcd-buffer-length cmcd-buffer-starvation cmcd-content-id cmcd-object-duration cmcd-deadline
cmcd-measured-throughput cmcd-next-object-request cmcd-next-range-request cmcd-object-type cmcd-playback-rate
cmcd-requested-maximum-throughput cmcd-streaming-format cmcd-session-id cmcd-stream-type cmcd-startup cmcd-top-bitrate
cmcd-version`)

// cfRealtimeConfig is the fields --cloudfront-realtime-fields names, in
// the records' order; nil reads lines that hold every field.
var cfRealtimeConfig []string

// ConfigureCloudFrontRealtime sets which fields CloudFront real-time log
// lines hold, as the real-time log configuration lists them (aws
// cloudfront get-realtime-log-config gives them in the records' order),
// separated by commas or spaces. "" reads lines that hold all 43 fields.
func ConfigureCloudFrontRealtime(fields string) error {
	names := strings.FieldsFunc(strings.ToLower(fields), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	if len(names) == 0 {
		cfRealtimeConfig = nil
		*CloudFrontRealtime = *cfRealtime(nil)
		return nil
	}
	order := map[string]int{}
	for i, n := range cfRealtimeFields {
		order[n] = i
	}
	seen := map[string]bool{}
	last := ""
	for _, n := range names {
		if !cfFieldName.MatchString(n) {
			return fmt.Errorf("--cloudfront-realtime-fields: %q is not a field name (they look like cs-uri-stem)", n)
		}
		if seen[n] {
			return fmt.Errorf("--cloudfront-realtime-fields: %s is listed twice", n)
		}
		seen[n] = true
		// The fields AWS documents come in its order; a list in another
		// order would put every value under the wrong name.
		if i, ok := order[n]; ok {
			if last != "" && order[last] > i {
				return fmt.Errorf("--cloudfront-realtime-fields: CloudFront sends %s before %s, whatever order the configuration lists them in: give them in the order aws cloudfront get-realtime-log-config shows", n, last)
			}
			last = n
		}
	}
	if !seen["timestamp"] {
		return fmt.Errorf("--cloudfront-realtime-fields: the configuration needs timestamp, or no row has a time")
	}
	if len(names) > 100 {
		return fmt.Errorf("--cloudfront-realtime-fields: %d fields is more than CloudFront has", len(names))
	}
	cfRealtimeConfig = names
	*CloudFrontRealtime = *cfRealtime(names)
	return nil
}

var cfFieldName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)

// CloudFrontRealtimeFields is what --cloudfront-realtime-fields set, "" for
// the default.
func CloudFrontRealtimeFields() string { return strings.Join(cfRealtimeConfig, ",") }

// CloudFrontRealtime is the CloudFront real-time log, as Firehose writes it
// to S3.
var CloudFrontRealtime = cfRealtime(nil)

// cfColName is a field's column: c-ip-version is c_ip_version.
func cfColName(field string) string { return strings.ReplaceAll(field, "-", "_") }

func cfRealtime(fields []string) *Format {
	str := func(n string) string { return "{" + n + "}" }
	num := func(n, t string) string { return "TRY_CAST({" + n + "} AS " + t + ")" }
	ts := "epoch_ms(CAST(round(TRY_CAST({timestamp} AS DOUBLE) * 1000) AS BIGINT))"
	// Values are URL-encoded where they could hold a tab or a space.
	decoded := func(n string) string {
		return "CASE WHEN contains({" + n + "}, '%') THEN url_decode({" + n + "}) ELSE {" + n + "} END"
	}
	cols := []col{
		{"timestamp", num("timestamp", "DOUBLE"), "When the edge finished the response, in Unix seconds"},
		{"time", ts, "When the edge finished the response (UTC)"},
		{"request_ip", str("c-ip"), "Viewer IP address (or its proxy's)"},
		{"time_to_first_byte", num("time-to-first-byte", "DOUBLE"), "Seconds to the first byte of the response"},
		{"status", num("sc-status", "INTEGER"), "HTTP status code (NULL if the viewer went away)"},
		{"bytes", num("sc-bytes", "BIGINT"), "Bytes sent to the viewer, headers included"},
		{"method", str("cs-method"), "HTTP method"},
		{"request_protocol", str("cs-protocol"), "http, https, ws or wss"},
		{"host_header", str("cs-host"), "Host header the viewer sent"},
		{"uri_stem", str("cs-uri-stem"), "Path and query string, as the log has it"},
		{"uri", "split_part({cs-uri-stem}, '?', 1)", "Path, without the query string"},
		{"request_bytes", num("cs-bytes", "BIGINT"), "Bytes in the request, headers included"},
		{"location", str("x-edge-location"), "Edge location, such as IAD89-C1"},
		{"request_id", str("x-edge-request-id"), "Request ID (the x-amz-cf-id header)"},
		{"host", str("x-host-header"), "Distribution domain name (dxxxx.cloudfront.net)"},
		{"time_taken", num("time-taken", "DOUBLE"), "Seconds from request to the last byte sent"},
		{"http_version", str("cs-protocol-version"), "HTTP version"},
		{"ip_version", str("c-ip-version"), "IPv4 or IPv6"},
		{"user_agent", decoded("cs-user-agent"), "User-Agent header"},
		{"referrer", decoded("cs-referer"), "Referer header"},
		{"cookie", str("cs-cookie"), "Cookie header (if logged)"},
		{"query_string", "coalesce({cs-uri-query}, NULLIF(split_part({cs-uri-stem}, '?', 2), ''))", "Query string"},
		{"response_result_type", str("x-edge-response-result-type"), "Result type when the response was sent"},
		{"xforwarded_for", str("x-forwarded-for"), "X-Forwarded-For, when the viewer came through a proxy"},
		{"ssl_protocol", str("ssl-protocol"), "TLS version (HTTPS)"},
		{"ssl_cipher", str("ssl-cipher"), "TLS cipher (HTTPS)"},
		{"result_type", str("x-edge-result-type"), "Hit, RefreshHit, Miss, LimitExceeded, CapacityExceeded, Error or Redirect"},
		{"fle_encrypted_fields", num("fle-encrypted-fields", "INTEGER"), "Field-level encrypted fields"},
		{"fle_status", str("fle-status"), "Field-level encryption status"},
		{"sc_content_type", str("sc-content-type"), "Content-Type of the response"},
		{"sc_content_len", num("sc-content-len", "BIGINT"), "Content-Length of the response"},
		{"sc_range_start", num("sc-range-start", "BIGINT"), "Start of a range response"},
		{"sc_range_end", num("sc-range-end", "BIGINT"), "End of a range response"},
		{"c_port", num("c-port", "INTEGER"), "Viewer port"},
		{"x_edge_detailed_result_type", str("x-edge-detailed-result-type"), "Detailed result type, such as OriginShieldHit or OriginCommError"},
		{"c_country", str("c-country"), "Viewer country"},
		{"accept_encoding", str("cs-accept-encoding"), "Accept-Encoding header"},
		{"accept", str("cs-accept"), "Accept header"},
		{"cache_behavior_path_pattern", str("cache-behavior-path-pattern"), "Path pattern of the cache behavior that matched"},
		{"headers", str("cs-headers"), "Request headers, names and values"},
		{"header_names", str("cs-header-names"), "Request header names"},
		{"headers_count", num("cs-headers-count", "INTEGER"), "How many request headers there were"},
		{"origin_fbl", num("origin-fbl", "DOUBLE"), "Seconds to the origin's first byte"},
		{"origin_lbl", num("origin-lbl", "DOUBLE"), "Seconds to the origin's last byte"},
		{"asn", num("asn", "BIGINT"), "Viewer's autonomous system number"},
	}
	for _, n := range cfRealtimeNewer {
		cols = append(cols, col{cfColName(n), str(n), "Field " + n + " (when the configuration has it)"})
	}
	// Fields AWS added since, named in the configuration: a column each.
	known := map[string]bool{}
	for _, n := range append(append([]string{}, cfRealtimeFields...), cfRealtimeNewer...) {
		known[n] = true
	}
	taken := map[string]bool{}
	for _, c := range cols {
		taken[c.name] = true
	}
	for _, n := range fields {
		if !known[n] && !taken[cfColName(n)] {
			taken[cfColName(n)] = true
			cols = append(cols, col{cfColName(n), str(n), "Field " + n})
		}
	}
	cols = append(cols, col{"day", "CAST(" + ts + " AS DATE)", "Date of the request (UTC)"})

	// What a line holds: the configured fields, or all 43.
	layouts := [][]string{fields}
	if fields == nil {
		layouts = [][]string{cfRealtimeFields}
	}
	refs := map[string]bool{}
	for _, c := range cols {
		for _, n := range fieldRef(c.expr) {
			refs[n] = true
		}
	}
	var used []string
	for n := range refs {
		used = append(used, n)
	}
	sort.Strings(used)
	key := map[string]string{}
	for i, n := range used {
		key[n] = fmt.Sprintf("f%d", i)
	}
	var cases []string
	for _, l := range layouts {
		pos := make([]string, len(used))
		for i, n := range used {
			at := "NULL"
			for j, f := range l {
				if f == n {
					at = fmt.Sprint(j + 1)
				}
			}
			pos[i] = fmt.Sprintf("%s: %s::INTEGER", SQLString(key[n]), at)
		}
		cases = append(cases, fmt.Sprintf("WHEN %d THEN {%s}", len(l), strings.Join(pos, ", ")))
	}
	subst := func(expr string) string {
		for _, n := range used {
			expr = strings.ReplaceAll(expr, "{"+n+"}", fmt.Sprintf("NULLIF(NULLIF(v[p.%s], '-'), '')", key[n]))
		}
		return expr
	}
	sub := make([]col, len(cols))
	for i, c := range cols {
		sub[i] = col{c.name, subst(c.expr), c.doc}
	}
	valid := "p IS NOT NULL AND " + subst(ts) + " IS NOT NULL"
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH d AS MATERIALIZED (
    SELECT v, line, filename, CASE len(v) %s END AS p
    FROM (SELECT string_split(rtrim(line, chr(13)), chr(9)) AS v, line, filename FROM %s WHERE trim(line) <> '')
)`, strings.Join(cases, " "), rel)
	}
	// The same columns as the standard logs' table, so the same dashboard.
	dash := *CloudFront.Dash
	f := &Format{
		Name:  "cloudfront-realtime",
		Title: "CloudFront real-time",
		Table: "cloudfront_realtime_logs",
		// Firehose names files by stream and time, which says nothing of
		// what is in them; a line starts with a Unix time and a tab.
		byLines: anyLine(regexp.MustCompile(`^1[0-9]{9}\.[0-9]{3}\t`)),
		Samples: []Sample{
			{"Requests per minute", `SELECT date_trunc('minute', time) AS minute, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       round(quantile_cont(time_taken, 0.95), 3) AS p95_s
FROM {table}
GROUP BY minute
ORDER BY minute DESC
LIMIT 120;`},
			{"Cache hit ratio per behavior", `SELECT coalesce(cache_behavior_path_pattern, '-') AS behavior, count(*) AS requests,
       round(100.0 * count(*) FILTER (WHERE result_type IN ('Hit', 'RefreshHit')) / count(*), 1) AS "hit %",
       round(quantile_cont(origin_fbl, 0.95), 3) AS origin_p95_s
FROM {table}
GROUP BY behavior
ORDER BY requests DESC;`},
			{"Slowest paths (p95)", `SELECT uri, count(*) AS requests,
       round(quantile_cont(time_taken, 0.95), 3) AS p95_s,
       round(quantile_cont(time_to_first_byte, 0.95), 3) AS p95_ttfb_s
FROM {table}
GROUP BY uri
HAVING count(*) >= 10
ORDER BY p95_s DESC
LIMIT 25;`},
			{"Errors by edge location", `SELECT location, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       mode(x_edge_detailed_result_type ORDER BY x_edge_detailed_result_type) FILTER (WHERE status >= 500) AS usual_error
FROM {table}
GROUP BY location
ORDER BY errors_5xx DESC
LIMIT 25;`},
			{"Top viewers", `SELECT request_ip, c_country, count(*) AS requests, sum(bytes) AS bytes_sent
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			unparsedSample(),
		},
		Trace: CloudFront.Trace,
		Dash:  &dash,
	}
	f.parse = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM d
WHERE %s
`, selectList(sub), src, valid)
	}
	f.unparsed = func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM d
WHERE NOT coalesce(%s, false)
`, src, valid)
	}
	f.Columns = columnsOf(cols)
	f.layout = hashOf("cloudfront-realtime", f.parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}
