package logformat

import (
	"fmt"
	"regexp"
	"strings"
)

// The parts of httpRequest that Athena's waf_logs table types, as a
// DuckDB struct, so httprequest.clientip works as it does there.
const wafRequestType = `{"clientIp":"VARCHAR","country":"VARCHAR","headers":[{"name":"VARCHAR","value":"VARCHAR"}],` +
	`"uri":"VARCHAR","args":"VARCHAR","httpVersion":"VARCHAR","httpMethod":"VARCHAR","requestId":"VARCHAR",` +
	`"fragment":"VARCHAR","scheme":"VARCHAR","host":"VARCHAR"}`

func wafHeader(name string) string {
	return fmt.Sprintf("list_filter(req.headers, lambda h: lower(h.name) = %s)[1].value", SQLString(name))
}

// WAF is the AWS WAF web ACL log: one JSON object per line.
var WAF = func() *Format {
	cols := []col{
		{"timestamp", "TRY_CAST(j->>'timestamp' AS BIGINT)", "When WAF saw the request, in Unix milliseconds"},
		{"time", "epoch_ms(TRY_CAST(j->>'timestamp' AS BIGINT))", "When WAF saw the request (UTC)"},
		{"formatversion", "TRY_CAST(j->>'formatVersion' AS INTEGER)", "Log format version"},
		{"webaclid", "j->>'webaclId'", "Web ACL ARN"},
		{"terminatingruleid", "j->>'terminatingRuleId'", "Rule that ended the inspection (Default_Action if none)"},
		{"terminatingruletype", "j->>'terminatingRuleType'", "REGULAR, RATE_BASED, GROUP, MANAGED_RULE_GROUP"},
		{"action", "j->>'action'", "ALLOW, BLOCK, CAPTCHA or CHALLENGE"},
		{"terminatingrulematchdetails", "j->'terminatingRuleMatchDetails'", "What the terminating rule matched (JSON)"},
		{"httpsourcename", "j->>'httpSourceName'", "Source of the request: ALB, CF, APIGW, APPSYNC, ..."},
		{"httpsourceid", "j->>'httpSourceId'", "ID of the source resource"},
		{"rulegrouplist", "j->'ruleGroupList'", "Rule groups evaluated (JSON)"},
		{"ratebasedrulelist", "j->'rateBasedRuleList'", "Rate-based rules evaluated (JSON)"},
		{"nonterminatingmatchingrules", "j->'nonTerminatingMatchingRules'", "Rules that matched without ending the inspection, such as COUNT (JSON)"},
		{"requestheadersinserted", "j->'requestHeadersInserted'", "Headers WAF added (JSON)"},
		{"responsecodesent", "TRY_CAST(j->>'responseCodeSent' AS INTEGER)", "Status of a custom response, if any"},
		{"httprequest", "req", "The request: clientip, country, headers, uri, args, httpmethod, ... (struct)"},
		{"labels", `json_transform(j->'labels', '[{"name":"VARCHAR"}]')`, "Labels rules added (list of {name})"},
		{"captcharesponse", "j->'captchaResponse'", "CAPTCHA outcome (JSON)"},
		{"challengeresponse", "j->'challengeResponse'", "Challenge outcome (JSON)"},
		{"ja3fingerprint", "j->>'ja3Fingerprint'", "JA3 TLS fingerprint"},
		{"ja4fingerprint", "j->>'ja4Fingerprint'", "JA4 TLS fingerprint"},
		{"oversizefields", "j->'oversizeFields'", "Parts of the request too big to inspect (JSON)"},
		{"requestbodysize", "TRY_CAST(j->>'requestBodySize' AS BIGINT)", "Request body size"},
		{"requestbodysizeinspectedbywaf", "TRY_CAST(j->>'requestBodySizeInspectedByWAF' AS BIGINT)", "Bytes of the body WAF inspected"},
		{"client_ip", "req.clientIp", "Shortcut for httprequest.clientip"},
		{"country", "req.country", "Shortcut for httprequest.country"},
		{"host", "coalesce(req.host, " + wafHeader("host") + ")", "Host the request was for"},
		{"httpmethod", "req.httpMethod", "Shortcut for httprequest.httpmethod"},
		{"uri", "req.uri", "Shortcut for httprequest.uri"},
		{"args", "NULLIF(req.args, '')", "Shortcut for httprequest.args (the query string)"},
		{"user_agent", wafHeader("user-agent"), "User-Agent header"},
		{"day", "CAST(epoch_ms(TRY_CAST(j->>'timestamp' AS BIGINT)) AS DATE)", "Date of the request (UTC)"},
	}
	ctes := func(rel string) string {
		return fmt.Sprintf(`
WITH j AS MATERIALIZED (
    SELECT CASE WHEN json_valid(line) THEN json(line) END AS j, line, filename
    FROM %s
    WHERE trim(line) <> ''
)`, rel)
	}
	parse := func(rel, src string) string {
		return ctes(rel) + fmt.Sprintf(`, r AS MATERIALIZED (
    SELECT j, filename, json_transform(j->'httpRequest', %s) AS req
    FROM j
    WHERE j->>'webaclId' IS NOT NULL
)
SELECT
    %s,
    %s AS source_file
FROM r
`, SQLString(wafRequestType), selectList(cols), src)
	}
	f := &Format{
		Name:    "waf",
		Title:   "AWS WAF",
		Table:   "waf_logs",
		Columns: columnsOf(cols),
		Trace: &Trace{
			ID: "httprequest.requestid", IDName: "requestid", Client: "client_ip",
			Summary: "time, action, terminatingruleid AS rule, httpsourcename AS source, httpmethod AS method, host, uri, httprequest.requestid AS requestid",
			Method:  "httpmethod",
			URL: "CASE lower(httprequest.scheme) WHEN 'http' THEN 'http' ELSE 'https' END || '://' || host || " +
				"coalesce(uri, '/') || coalesce('?' || args, '')",
			UserAgent: "user_agent",
		},
		parse: parse,
		unparsed: func(rel, src string) string {
			return ctes(rel) + fmt.Sprintf(`
SELECT %s AS source_file, line
FROM j
WHERE j IS NULL OR j->>'webaclId' IS NULL
`, src)
		},
		byName: func(b string) bool {
			return strings.Contains(strings.ToLower(b), "_waflogs_")
		},
		byLines: func(lines []string) bool {
			// A CloudTrail file is one line, and a WAF call in it can name a web ACL.
			return anyLine(regexp.MustCompile(`^\s*\{.*"webaclId"\s*:`))(lines) && !CloudTrail.byLines(lines)
		},
		Samples: []Sample{
			{"Actions per day", `SELECT day, action, count(*) AS requests
FROM {table}
GROUP BY ALL
ORDER BY day, requests DESC;`},
			{"Top blocking rules", `SELECT terminatingruleid, terminatingruletype, count(*) AS blocked
FROM {table}
WHERE action = 'BLOCK'
GROUP BY ALL
ORDER BY blocked DESC
LIMIT 25;`},
			{"Most blocked clients", `SELECT httprequest.clientip AS client_ip, httprequest.country AS country,
       count(*) AS blocked, count(DISTINCT terminatingruleid) AS rules
FROM {table}
WHERE action = 'BLOCK'
GROUP BY ALL
ORDER BY blocked DESC
LIMIT 25;`},
			{"Blocked requests by URI", `SELECT host, httpmethod, uri, count(*) AS blocked
FROM {table}
WHERE action = 'BLOCK'
GROUP BY ALL
ORDER BY blocked DESC
LIMIT 25;`},
			{"Labels added", `SELECT l.name AS label, count(*) AS requests
FROM {table}, unnest(labels) AS t(l)
GROUP BY label
ORDER BY requests DESC
LIMIT 25;`},
			{"Rules counting but not blocking", `SELECT r->>'ruleId' AS rule_id, r->>'action' AS action, count(*) AS requests
FROM {table}, unnest(CAST(nonterminatingmatchingrules AS JSON[])) AS t(r)
GROUP BY ALL
ORDER BY requests DESC
LIMIT 25;`},
			{"Requests from one IP", `SELECT time, action, terminatingruleid, httpmethod, host, uri, args, user_agent
FROM {table}
WHERE client_ip = '203.0.113.7'
ORDER BY time DESC
LIMIT 100;`},
			unparsedSample(),
		},
	}
	f.layout = hashOf("waf", parse("REL", "SRC"), f.unparsed("REL", "SRC"))
	return f
}()
