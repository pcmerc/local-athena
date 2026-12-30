package logformat

import (
	"encoding/hex"
	"hash/fnv"
	"io"
	"regexp"
	"strings"

	"github.com/pcmerc/local-athena/internal/alb"
)

// ALB is the Application Load Balancer access log.
var ALB = func() *Format {
	f := &Format{
		Name:     "alb",
		Title:    "Application Load Balancer",
		Table:    "alb_logs",
		parse:    alb.ParseSelectSQL,
		unparsed: alb.UnparsedSelectSQL,
		parquet:  alb.ParquetSelectSQL,

		byParquetNames: alb.LooksLikeParquetLog,
		byName: func(b string) bool {
			// Connection and health check logs are named like access logs, with
			// conn_log_ and health_check_log_ in front.
			return strings.Contains(b, "_elasticloadbalancing_") && strings.Contains(b, "_app.") && !isConnLog(b) && !isHealthLog(b)
		},
		byLines: anyLine(regexp.MustCompile(`^(http|https|h2|grpcs|ws|wss) \d{4}-\d\d-\d\dT\S+ app/`)),
		Samples: albSamples,
		Trace: &Trace{
			ID: "trace_id", IDName: "trace_id", XRay: true, Client: "client_ip",
			Summary: `time, elb, elb_status_code AS status, request_verb AS method, request_url AS url,
       target_processing_time AS target_s,
       CASE WHEN target_ip IS NULL THEN '-' ELSE target_ip || ':' || coalesce(CAST(target_port AS VARCHAR), '') END AS target,
       error_reason, trace_id`,
			Method: "request_verb", URL: "request_url", UserAgent: "user_agent",
		},
		Dash: &Dash{
			Status:      "elb_status_code",
			TLSProtocol: "ssl_protocol", TLSCipher: "ssl_cipher",
			Desync: "classification", DesyncReason: "classification_reason",
			Upstream: "target_status_code",
			Latency:  "target_processing_time",
			Path:     "url_extract_path(request_url)",
			Target:   `CASE WHEN target_ip IS NULL THEN '(no target)' ELSE target_ip || ':' || coalesce(CAST(target_port AS VARCHAR), '') END`,
			Backend:  `target_ip || ':' || coalesce(CAST(target_port AS VARCHAR), '')`,
			Phases: []Phase{
				{"Load balancer, request", "lb_in", "request_processing_time"},
				{"Target", "target", "target_processing_time"},
				{"Load balancer, response", "lb_out", "response_processing_time"},
			},
			Client:    "client_ip",
			UserAgent: "user_agent",
			Bytes:     "sent_bytes",
			Group:     "elb",
			Detail:    "error_reason",
			Labels: DashLabels{
				Group: "Load balancer", GroupAll: "All load balancers",
				Target: "Target", Targets: "Targets",
				TargetsHint:  "lb_5xx: the load balancer answered 5xx itself (target unreachable, timed out or none healthy)",
				Own5xx:       "from the load balancer",
				Latency:      "target time",
				LatencyChart: "Target response time",
				Detail:       "error_reason",
			},
		},
	}
	for _, c := range alb.Columns {
		f.Columns = append(f.Columns, Column{c.Name, c.Doc})
	}
	// The hash caches have always been stamped with: keep it, so upgrading
	// does not rebuild them.
	h := fnv.New64a()
	io.WriteString(h, "1"+alb.Regex+alb.RegexEscaped)
	for _, c := range alb.Columns {
		io.WriteString(h, c.Name+"\x00"+c.Expr+"\x00")
	}
	f.layout = hex.EncodeToString(h.Sum(nil))
	return f
}()

var albSamples = []Sample{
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
	unparsedSample(),
}
