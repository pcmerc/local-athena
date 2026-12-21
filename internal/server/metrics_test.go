package server

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

func scrape(t *testing.T, url, auth string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

func TestMetricsAPI(t *testing.T) {
	s, ts := setup(t)
	// Off unless a token is set.
	if code, _, _ := scrape(t, ts.URL+"/metrics", "Bearer "+s.Token); code != 404 {
		t.Fatalf("off: %d", code)
	}
	s.MetricsToken, s.Version = "metrics-token-0123456789", "v9.9.9"
	for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer wrong-token-0123456789", "Basic bWV0cmljcy10b2tlbg==",
		"Bearer " + s.Token, "metrics-token-0123456789"} {
		code, h, _ := scrape(t, ts.URL+"/metrics", auth)
		if code != 401 || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%q: %d %v", auth, code, h)
		}
	}
	// The page's token header doesn't open /metrics either.
	req, _ := http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set(TokenHeader, s.Token)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 401 {
		t.Errorf("page token: %v %v", res.StatusCode, err)
	}
	// And the metrics token opens nothing but /metrics.
	for _, p := range []string{"/api/info", "/api/status"} {
		if code, _ := do(t, ts, "GET", p, s.MetricsToken, ""); code != 403 {
			t.Errorf("%s with the metrics token: %d", p, code)
		}
	}
	if code, _ := do(t, ts, "POST", "/api/query", s.MetricsToken, `{"sql":"SELECT 1"}`); code != 403 {
		t.Errorf("query with the metrics token: %d", code)
	}

	// A query and a failed one, to count.
	do(t, ts, "POST", "/api/query", s.Token, `{"sql":"SELECT 1"}`)
	do(t, ts, "POST", "/api/query", s.Token, `{"sql":"SELECT nope"}`)
	code, h, body := scrape(t, ts.URL+"/metrics", "bearer  metrics-token-0123456789")
	if code != 200 || !strings.HasPrefix(h.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("%d %v\n%s", code, h, body)
	}
	for _, want := range []string{
		`local_athena_info{version="v9.9.9",duckdb_version="v`,
		"# TYPE local_athena_rows gauge\n",
		`local_athena_rows{table="alb_logs",format="alb"} 200`,
		`local_athena_files{table="alb_logs",format="alb"} 2`,
		`local_athena_newest_log_time_seconds{table="alb_logs",format="alb"} 1.`,
		"local_athena_queries_total 2\n",
		"local_athena_query_failures_total 1\n",
		"# TYPE local_athena_data_changes_total counter\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	if strings.Contains(body, "follow") || strings.Contains(body, "alert") {
		t.Errorf("follow or alert metrics without --follow or --alert:\n%s", body)
	}
	// Every line is a comment or name{labels} value.
	line := regexp.MustCompile(`^(# (HELP|TYPE) [a-z_]+ .+|[a-z_]+(\{([a-z_]+="([^"\\]|\\.)*",?)+\})? \S+)$`)
	for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if !line.MatchString(l) {
			t.Errorf("bad line %q", l)
		}
	}
}

func TestWriteMetricsEscapes(t *testing.T) {
	var b bytes.Buffer
	writeMetrics(&b, engine.Metrics{
		Started: time.Unix(1700000000, 0),
		Follow:  &engine.FollowMetrics{EverySeconds: 60, CheckedAt: time.Unix(1700000060, 500e6), Failures: 2},
		Alerts: []engine.AlertMetrics{
			{Rule: "5xx>2%", Table: "alb_logs", Metric: "5xx", Firing: true, Value: 3.5, HasValue: true, Fired: 4, Silenced: true},
			{Rule: "a \"b\" \\ c\nd", Table: "alb_logs", Metric: "p95", Failed: true},
		},
	}, "dev")
	out := b.String()
	for _, want := range []string{
		"local_athena_start_time_seconds 1.7e+09\n",
		"local_athena_follow_interval_seconds 60\n",
		"local_athena_follow_last_check_time_seconds 1.7000000605e+09\n",
		"local_athena_follow_failures 2\n",
		`local_athena_alert_firing{rule="5xx>2%",table="alb_logs",metric="5xx"} 1`,
		`local_athena_alert_value{rule="5xx>2%",table="alb_logs",metric="5xx"} 3.5`,
		`local_athena_alert_fired_total{rule="5xx>2%",table="alb_logs",metric="5xx"} 4`,
		`local_athena_alert_check_failed{rule="a \"b\" \\ c\nd",table="alb_logs",metric="p95"} 1`,
		`local_athena_alert_silenced{rule="5xx>2%",table="alb_logs",metric="5xx"} 1`,
		`local_athena_alert_silenced{rule="a \"b\" \\ c\nd",table="alb_logs",metric="p95"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// No value while there was too little to measure.
	if strings.Contains(out, `local_athena_alert_value{rule="a`) {
		t.Errorf("a value without one:\n%s", out)
	}
	if strings.Count(out, "\n# TYPE local_athena_alert_firing gauge\n") != 1 {
		t.Errorf("family written twice:\n%s", out)
	}
}
