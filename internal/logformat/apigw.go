package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// API Gateway access logs, in JSON. Their fields are whatever the stage's
// log format names them, so each column is read from the names AWS's
// presets and docs use ($context.requestId as requestId, and so on), in
// camelCase or snake_case; the whole entry is kept in record for the rest.
//
// The lines can be the entries themselves (Firehose straight from API
// Gateway, run together or not, or with CloudWatch's message extraction),
// a CloudWatch Logs export (a time, a space, the entry), or CloudWatch Logs
// subscription records (DATA_MESSAGE, with the entries in logEvents).

// apigwKey lists the names a column's value may have; $.a.b is a path.
var apigwKeys = []struct {
	col, typ, doc string
	keys          []string
}{
	{"request_id", "VARCHAR", "Request ID ($context.requestId)", []string{"requestId", "request_id", "requestid", "$.context.requestId"}},
	{"extended_request_id", "VARCHAR", "Extended request ID (REST APIs)", []string{"extendedRequestId", "extended_request_id"}},
	{"client_ip", "VARCHAR", "Client IP address ($context.identity.sourceIp)", []string{"ip", "sourceIp", "source_ip", "clientIp", "client_ip", "$.identity.sourceIp"}},
	{"method", "VARCHAR", "HTTP method", []string{"httpMethod", "http_method", "method", "$.context.httpMethod"}},
	{"path", "VARCHAR", "Path requested ($context.path)", []string{"path", "requestPath", "request_path", "uri"}},
	{"route", "VARCHAR", "Resource path (REST) or route key (HTTP API), as configured", []string{"resourcePath", "resource_path", "routeKey", "route_key", "resource"}},
	{"protocol", "VARCHAR", "HTTP version", []string{"protocol"}},
	{"status", "INTEGER", "Status code returned to the client", []string{"status", "statusCode", "status_code", "httpStatus"}},
	{"response_length", "BIGINT", "Response payload bytes", []string{"responseLength", "response_length"}},
	{"response_latency_ms", "DOUBLE", "Milliseconds from request received to response sent ($context.responseLatency)", []string{"responseLatency", "response_latency", "latency", "responseLatencyMs"}},
	{"integration_latency_ms", "DOUBLE", "Milliseconds the integration (the back end) took", []string{"integrationLatency", "integration_latency", "$.integration.latency"}},
	{"integration_status", "INTEGER", "Status the integration returned (NULL when API Gateway answered itself)", []string{"integrationStatus", "integration_status", "integrationStatusCode", "$.integration.status"}},
	{"integration_request_id", "VARCHAR", "The integration's own ID for the request ($context.integration.requestId): for a Lambda function, the invocation's request ID in its logs", []string{"integrationRequestId", "integration_request_id", "awsEndpointRequestId", "aws_endpoint_request_id", "$.integration.requestId"}},
	{"error_message", "VARCHAR", "API Gateway's error message ($context.error.message)", []string{"errorMessage", "error_message", "$.error.message"}},
	{"integration_error", "VARCHAR", "The integration's error message", []string{"integrationErrorMessage", "integration_error_message", "integrationError", "$.integration.error"}},
	{"user_agent", "VARCHAR", "User-Agent header", []string{"userAgent", "user_agent", "$.identity.userAgent"}},
	{"domain_name", "VARCHAR", "Domain name the client called", []string{"domainName", "domain_name"}},
	{"api_id", "VARCHAR", "API ID", []string{"apiId", "api_id"}},
	{"stage", "VARCHAR", "Stage", []string{"stage"}},
	{"caller", "VARCHAR", "Caller's identity (IAM)", []string{"caller"}},
	{"user", "VARCHAR", "User's identity (IAM)", []string{"user"}},
	{"xray_trace_id", "VARCHAR", "X-Ray trace ID", []string{"xrayTraceId", "xray_trace_id", "traceId"}},
	{"waf_status", "INTEGER", "Status WAF answered with, if it blocked the request", []string{"wafResponseCode", "waf_response_code", "$.waf.status"}},
	{"authorizer_error", "VARCHAR", "The authorizer's error message", []string{"authorizerError", "authorizer_error", "$.authorizer.error"}},
}

// apigwValue is SQL for the first of keys that j has, NULL for "-" (what
// API Gateway writes for a value it doesn't have) and "".
func apigwValue(keys []string) string {
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("NULLIF(NULLIF(j->>%s, '-'), '')", SQLString(k)))
	}
	if len(out) == 1 {
		return out[0]
	}
	return "coalesce(" + strings.Join(out, ", ") + ")"
}

// APIGateway is the API Gateway access log.
var APIGateway = func() *Format {
	val := map[string]string{}
	var cols []col
	for _, k := range apigwKeys {
		v := apigwValue(k.keys)
		if k.typ != "VARCHAR" {
			v = "TRY_CAST(" + v + " AS " + k.typ + ")"
		}
		val[k.col] = v
	}
	// A route key says the method too ("GET /pets/{id}").
	route := "regexp_replace(" + val["route"] + `, '^[A-Z]+ +', '')`
	val["method"] = "coalesce(" + val["method"] + ", NULLIF(regexp_extract(" + val["route"] + ", '^([A-Z]+) ', 1), ''))"
	val["path"] = "coalesce(" + val["path"] + ", " + route + ")"
	val["route"] = route
	timeSQL := "coalesce(CAST(epoch_ms(TRY_CAST(" + apigwValue([]string{"requestTimeEpoch", "request_time_epoch"}) + " AS BIGINT)) AS TIMESTAMP), " +
		"CAST(try_strptime(" + apigwValue([]string{"requestTime", "request_time"}) + ", '%d/%b/%Y:%H:%M:%S %z') AS TIMESTAMP), " +
		"CAST(epoch_ms(ts_ms) AS TIMESTAMP))"
	cols = append(cols, col{"time", timeSQL, "When API Gateway got the request (UTC)"})
	for _, k := range apigwKeys {
		cols = append(cols, col{k.col, val[k.col], k.doc})
	}
	cols = append(cols,
		col{"record", "j", "The whole entry (JSON): record->>'yourField' for fields not read above"},
		col{"day", "CAST(" + timeSQL + " AS DATE)", "Date of the request (UTC)"},
	)
	isEntry := "j IS NOT NULL AND " + apigwValue(apigwKeys[0].keys) + " IS NOT NULL"
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH l AS MATERIALIZED (
    SELECT line, filename, starts_with(ltrim(line), '{"messageType"') AS envelope
    FROM %s
    WHERE trim(line) <> ''
), env AS (
    SELECT filename, json(doc) AS e
    FROM (SELECT filename, unnest(string_split(replace(line, '}{"messageType"', '}' || chr(10) || '{"messageType"'), chr(10))) AS doc
          FROM l WHERE envelope)
    WHERE json_valid(doc)
), plain AS (
    SELECT filename, line,
           CASE WHEN regexp_matches(line, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+ +\{') THEN ltrim(substr(line, strpos(line, ' ') + 1)) ELSE line END AS body,
           CASE WHEN regexp_matches(line, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+ +\{') THEN epoch_ms(TRY_CAST(split_part(line, ' ', 1) AS TIMESTAMPTZ)) END AS ts_ms
    FROM l
    WHERE NOT envelope
), msgs AS (
    SELECT filename, NULL AS line, ev->>'message' AS msg, TRY_CAST(ev->>'timestamp' AS BIGINT) AS ts_ms
    FROM (SELECT filename, unnest(CAST(e->'logEvents' AS JSON[])) AS ev FROM env WHERE e->>'messageType' = 'DATA_MESSAGE')
    UNION ALL
    -- Firehose may have run entries together with nothing between them.
    SELECT filename, line,
           unnest(CASE WHEN strpos(body, '}{"') = 0 OR json_valid(body) THEN [body]
                       ELSE string_split(replace(body, '}{"', '}' || chr(10) || '{"'), chr(10)) END),
           ts_ms
    FROM plain
), r AS MATERIALIZED (
    SELECT filename, line, ts_ms, CASE WHEN json_valid(msg) THEN json(msg) END AS j
    FROM msgs
)`, rel)
	}
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`
SELECT
    %s,
    %s AS source_file
FROM r
WHERE %s
`, selectList(cols), src, isEntry)
	}
	f := &Format{
		Name:    "apigw",
		Title:   "API Gateway access",
		Table:   "apigw_logs",
		Columns: columnsOf(cols),
		parse:   parse,
		unparsed: func(rel, src string) string {
			// An envelope's entries are counted, not its line.
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM r
WHERE line IS NOT NULL AND NOT coalesce(%s, false)
`, src, isEntry)
		},
		byLines: func(lines []string) bool {
			for _, l := range lines {
				if apigwLine.MatchString(l) && apigwField.MatchString(l) && !strings.Contains(l, `"webaclId"`) && !strings.Contains(l, `"eventVersion"`) {
					return true
				}
			}
			return false
		},
		Trace: &Trace{
			ID: "request_id", IDName: "request_id", Client: "client_ip",
			Also:      []string{"integration_request_id", "xray_trace_id", "extended_request_id"},
			Summary:   "time, status, method, path, route, response_latency_ms, integration_status, error_message, request_id",
			Method:    "method",
			URL:       "CASE WHEN domain_name IS NULL THEN path ELSE 'https://' || domain_name || coalesce(path, '/') END",
			UserAgent: "user_agent",
		},
		Dash: &Dash{
			Status:   "status",
			Upstream: "integration_status",
			Latency:  "response_latency_ms / 1000.0",
			Path:     "path",
			Target:   "coalesce(route, '-')",
			Phases: []Phase{
				{"API Gateway", "gateway", "(response_latency_ms - integration_latency_ms) / 1000.0"},
				{"Integration", "integration", "integration_latency_ms / 1000.0"},
			},
			Client:    "client_ip",
			UserAgent: "user_agent",
			Bytes:     "response_length",
			Group:     "coalesce(domain_name, api_id || coalesce('/' || stage, ''))",
			Detail:    "coalesce(error_message, integration_error)",
			Labels: DashLabels{
				Group: "API", GroupAll: "All APIs",
				Target: "Route", Targets: "Routes",
				TargetsHint:  "Resource paths (REST APIs) or route keys (HTTP APIs); gw_5xx: API Gateway answered 5xx itself (log integrationStatus to tell)",
				Own5xx:       "from API Gateway",
				Latency:      "response latency",
				LatencyChart: "Response latency",
				Detail:       "error",
			},
		},
		Samples: []Sample{
			{"Requests per day", `SELECT day, count(*) AS requests,
       count(*) FILTER (WHERE status >= 500) AS errors_5xx,
       count(*) FILTER (WHERE status = 429) AS throttled
FROM {table}
GROUP BY day
ORDER BY day;`},
			{"Routes", `SELECT method, route, count(*) AS requests,
       count(*) FILTER (WHERE status >= 400) AS errors,
       round(quantile_cont(response_latency_ms, 0.95)) AS p95_ms,
       round(quantile_cont(integration_latency_ms, 0.95)) AS integration_p95_ms
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Errors by message", `SELECT status, coalesce(error_message, integration_error) AS error, count(*) AS requests
FROM {table}
WHERE status >= 400
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Throttled clients (429)", `SELECT client_ip, count(*) AS throttled
FROM {table}
WHERE status = 429
GROUP BY client_ip
ORDER BY throttled DESC
LIMIT 25;`},
			{"Time in API Gateway vs the integration", `SELECT route,
       round(avg(integration_latency_ms)) AS integration_ms,
       round(avg(response_latency_ms - integration_latency_ms)) AS gateway_ms
FROM {table}
WHERE integration_latency_ms >= 0
GROUP BY route
ORDER BY integration_ms DESC
LIMIT 25;`},
			{"A field of your own", `SELECT record->>'yourField' AS your_field, count(*) AS requests
FROM {table}
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("apigw", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()

// An API Gateway entry: a JSON object, or a CloudWatch export's time and
// one, or a subscription record of them, with a request ID and a method
// or route in it (escaped, in a record's messages).
var (
	apigwLine  = regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+ +)?\{`)
	apigwField = regexp.MustCompile(`\\?"(?:requestId|request_id)\\?"\s*:.*\\?"(?:httpMethod|http_method|routeKey|route_key|resourcePath|resource_path)\\?"\s*:|\\?"(?:httpMethod|http_method|routeKey|route_key|resourcePath|resource_path)\\?"\s*:.*\\?"(?:requestId|request_id)\\?"\s*:`)
)
