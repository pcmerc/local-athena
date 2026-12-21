package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/logformat"
)

// cwEvent is one event as the cloudwatch: source writes it.
func cwEvent(t *testing.T, ts time.Time, group, stream, msg string) string {
	t.Helper()
	b, err := json.Marshal(struct {
		Timestamp     int64  `json:"timestamp"`
		IngestionTime int64  `json:"ingestionTime"`
		LogGroup      string `json:"logGroup"`
		LogStream     string `json:"logStream"`
		ID            string `json:"id"`
		Message       string `json:"message"`
	}{ts.UnixMilli(), ts.Add(1500 * time.Millisecond).UnixMilli(), group, stream, "id-" + msg[:min(len(msg), 8)], msg})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCloudWatchFormat(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	fn, app := "/aws/lambda/checkout", "/ecs/shop"
	lines := []string{
		cwEvent(t, at, fn, "2026/12/21/[$LATEST]abc", "INIT_START Runtime Version: nodejs:22.v31\tRuntime Version ARN: arn:aws:lambda:us-east-1::runtime:x"),
		cwEvent(t, at.Add(time.Millisecond), fn, "2026/12/21/[$LATEST]abc", "START RequestId: c0ffee00-0000-4000-8000-000000000001 Version: $LATEST"),
		cwEvent(t, at.Add(2*time.Millisecond), fn, "2026/12/21/[$LATEST]abc", "2026-12-21T05:00:00.002Z\tc0ffee00-0000-4000-8000-000000000001\tERROR\tpayment failed for order 1234"),
		cwEvent(t, at.Add(3*time.Millisecond), fn, "2026/12/21/[$LATEST]abc", "2026-12-21T05:00:00.003Z\tc0ffee00-0000-4000-8000-000000000001\tINFO\t{\"msg\":\"retrying\",\"user_id\":\"u-7\"}"),
		cwEvent(t, at.Add(4*time.Millisecond), fn, "2026/12/21/[$LATEST]abc", "END RequestId: c0ffee00-0000-4000-8000-000000000001"),
		cwEvent(t, at.Add(5*time.Millisecond), fn, "2026/12/21/[$LATEST]abc", "REPORT RequestId: c0ffee00-0000-4000-8000-000000000001\tDuration: 812.34 ms\tBilled Duration: 813 ms\tMemory Size: 512 MB\tMax Memory Used: 98 MB\tInit Duration: 240.50 ms\t"),
		cwEvent(t, at.Add(6*time.Millisecond), fn, "2026/12/21/[$LATEST]def", `{"time":"2026-12-21T05:00:00.006Z","type":"platform.report","record":{"requestId":"c0ffee00-0000-4000-8000-000000000002","metrics":{"durationMs":12.5,"billedDurationMs":13,"memorySizeMB":512,"maxMemoryUsedMB":99}}}`),
		cwEvent(t, at.Add(7*time.Millisecond), fn, "2026/12/21/[$LATEST]def", "[WARNING]\t2026-12-21T05:00:00.007Z\tc0ffee00-0000-4000-8000-000000000002\tslow downstream"),
		cwEvent(t, at.Add(8*time.Millisecond), app, "web/web/0123", `{"level":"error","msg":"db down","requestId":"r-9"}`),
		cwEvent(t, at.Add(9*time.Millisecond), app, "web/web/0123", "time=2026-12-21T05:00:00Z level=warn msg=\"pool low\""),
		cwEvent(t, at.Add(10*time.Millisecond), app, "web/web/0123", "plain text, no level"),
		`{"timestamp":"x","message":"bad"}`,
		`not json`,
	}
	name := logformat.ChunkName(at, "p1", 1, logformat.CloudWatch)
	writeGz(t, filepath.Join(dir, "2026/12/21", name), lines...)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Tables) != 1 || st.Tables[0].Table != "cloudwatch_logs" || st.Tables[0].Rows != 11 || st.Tables[0].UnparsedRows != 2 {
		t.Fatalf("tables: %+v", st.Tables)
	}
	checks := []struct{ q, want string }{
		{`SELECT time, ingestion_time, log_group, log_stream, function_name, platform_event, day FROM cloudwatch_logs WHERE message LIKE 'INIT_START%'`,
			"2026-12-21 05:00:00|2026-12-21 05:00:01.5|/aws/lambda/checkout|2026/12/21/[$LATEST]abc|checkout|INIT_START|2026-12-21"},
		{`SELECT level, request_id, platform_event FROM cloudwatch_logs WHERE message LIKE 'START%'`, "NULL|c0ffee00-0000-4000-8000-000000000001|START"},
		{`SELECT level, request_id, fields FROM cloudwatch_logs WHERE message LIKE '%payment failed%'`, "ERROR|c0ffee00-0000-4000-8000-000000000001|NULL"},
		{`SELECT level, request_id, fields->>'user_id' FROM cloudwatch_logs WHERE message LIKE '%retrying%'`, "INFO|c0ffee00-0000-4000-8000-000000000001|u-7"},
		{`SELECT platform_event, duration_ms, billed_duration_ms, memory_size_mb, max_memory_used_mb, init_duration_ms, request_id FROM cloudwatch_logs WHERE platform_event = 'REPORT'`,
			"REPORT|812.34|813|512|98|240.5|c0ffee00-0000-4000-8000-000000000001"},
		{`SELECT platform_event, duration_ms, memory_size_mb, max_memory_used_mb, init_duration_ms, request_id FROM cloudwatch_logs WHERE platform_event = 'platform.report'`,
			"platform.report|12.5|512|99|NULL|c0ffee00-0000-4000-8000-000000000002"},
		{`SELECT level, request_id FROM cloudwatch_logs WHERE message LIKE '%slow downstream%'`, "WARN|c0ffee00-0000-4000-8000-000000000002"},
		{`SELECT level, request_id, fields->>'msg', function_name FROM cloudwatch_logs WHERE message LIKE '%db down%'`, "ERROR|r-9|db down|NULL"},
		{`SELECT level FROM cloudwatch_logs WHERE message LIKE '%pool low%'`, "WARN"},
		{`SELECT level, request_id, fields, duration_ms FROM cloudwatch_logs WHERE message = 'plain text, no level'`, "NULL|NULL|NULL|NULL"},
		{`SELECT count(*) FROM cloudwatch_logs_unparsed`, "2"},
		{`SELECT count(*) FROM cloudwatch_logs WHERE source_file LIKE '%/2026/12/21/20261221T05_p1_000001.cw-cloudwatch.gz'`, "11"},
	}
	for _, c := range checks {
		if got := rowString(t, e, c.q); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", strings.Join(strings.Fields(c.q), " "), got, c.want)
		}
	}
	for _, s := range e.Samples() {
		if _, err := e.Query(context.Background(), s.SQL, 5, ""); err != nil {
			t.Errorf("sample %q: %v", s.Name, err)
		}
	}
}

func TestChunkNames(t *testing.T) {
	at := time.Date(2026, 12, 21, 5, 30, 0, 0, time.UTC)
	for _, f := range logformat.All {
		n := logformat.ChunkName(at, "k3x9", 12, f)
		if got := logformat.FromName("x/2026/12/21/" + n); got != f {
			t.Errorf("%s: FromName(%s) = %v", f.Name, n, got)
		}
		if !IsLogFile(n) {
			t.Errorf("%s is not taken for a log file", n)
		}
	}
	for _, n := range []string{"20261221T05_k3x9_000012.cw-nope.gz", "20261221T05_k3x9_000012.cw-vpc.gz.sealed", "x20261221T05_a_1.cw-vpc.gz"} {
		if f := logformat.FromChunkName(n); f != nil {
			t.Errorf("FromChunkName(%s) = %s", n, f.Name)
		}
	}
}
