package engine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	logRun1  = "c0ffee00-0000-4000-8000-000000000001"
	logRun2  = "c0ffee00-0000-4000-8000-000000000002"
	logRun3  = "c0ffee00-0000-4000-8000-000000000003"
	logXRay1 = "1-67890000-111111111111111111111111"
)

// traceLogFixture is an API in front of a Lambda function, and a load
// balancer in front of a container, with what both logged.
func traceLogFixture(t *testing.T, lazy bool) *Engine {
	t.Helper()
	return traceLogFixtureWith(t, Options{Lazy: lazy})
}

func traceLogFixtureWith(t *testing.T, o Options) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	api := func(at time.Time, id, ext, integ, xray, client string, status int) string {
		return fmt.Sprintf(`{"requestId":"%s","extendedRequestId":"%s","ip":"%s","requestTimeEpoch":"%d","httpMethod":"POST","resourcePath":"/orders","path":"/orders","status":"%d","integrationRequestId":"%s","xrayTraceId":"%s","domainName":"api.ex.com"}`,
			id, ext, client, at.UnixMilli(), status, integ, xray)
	}
	writeGz(t, filepath.Join(dir, "apigw/2026/12/10/10/amazon-apigateway-x-1-2026-12-10-10-00-00-1a2b3c4d-5e6f.gz"),
		api(at, "aaaaaaaa-1111-4000-8000-000000000001", "JKJaXmPLvHcESH1=", logRun1, logXRay1, "203.0.113.7", 504),
		// One the function named by the API's own ID only.
		api(at.Add(time.Minute), "aaaaaaaa-1111-4000-8000-000000000002", "JKJaXmPLvHcESH2=", "-", "-", "203.0.113.8", 200),
		// Nobody logged this one.
		api(at.Add(2*time.Minute), "aaaaaaaa-1111-4000-8000-000000000003", "JKJaXmPLvHcESH3=", "-", "-", "203.0.113.9", 429))
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		traceALB(at.Add(5*time.Minute), "lb-a", "203.0.113.7:4000", "/cart", "Root="+traceRoot),
		traceALB(at.Add(6*time.Minute), "lb-a", "203.0.113.7:4001", "/plain", "-"))

	fn, st, st2 := "/aws/lambda/orders", "2026/12/10/[$LATEST]aa", "2026/12/10/[$LATEST]bb"
	app := "/ecs/shop"
	ev := func(ms int, group, stream, msg string) string {
		return cwEvent(t, at.Add(time.Duration(ms)*time.Millisecond), group, stream, msg)
	}
	min := 60_000
	writeGz(t, filepath.Join(dir, "cw/20261210T10_p1_000001.cw-cloudwatch.gz"),
		// Another request in the same copy of the function, before...
		ev(-100, fn, st, "START RequestId: "+logRun3+" Version: $LATEST"),
		ev(-90, fn, st, "somebody else's line"),
		ev(-50, fn, st, "REPORT RequestId: "+logRun3+"\tDuration: 50.00 ms\tBilled Duration: 50 ms\tMemory Size: 256 MB\tMax Memory Used: 90 MB\t"),
		// ...the one that timed out...
		ev(10, fn, st, "START RequestId: "+logRun1+" Version: $LATEST"),
		ev(20, fn, st, "2026-12-10T10:00:00.020Z\t"+logRun1+"\tINFO\tcalling the bank"),
		ev(25, fn, st, "a line with no ID in it"),
		ev(26, fn, st2, "a line with no ID, from another copy"),
		ev(30_010, fn, st, "2026-12-10T10:00:30.010Z "+logRun1+" Task timed out after 30.00 seconds\n\n"),
		ev(30_010, fn, st, "END RequestId: "+logRun1),
		ev(30_010, fn, st, "REPORT RequestId: "+logRun1+"\tDuration: 30000.00 ms\tBilled Duration: 30000 ms\tMemory Size: 256 MB\tMax Memory Used: 101 MB\tInit Duration: 412.50 ms\t\nXRAY TraceId: "+logXRay1+"\tSegmentId: 1\tSampled: true"),
		// ...and one after it.
		ev(31_000, fn, st, "somebody else's line again"),
		// The API's ID in what the function logged, in JSON.
		ev(min, fn, st2, "START RequestId: "+logRun2+" Version: $LATEST"),
		ev(min+5, fn, st2, `2026-12-10T10:01:00.005Z	`+logRun2+`	ERROR	{"msg":"card declined","apiRequestId":"aaaaaaaa-1111-4000-8000-000000000002"}`),
		ev(min+40, fn, st2, "REPORT RequestId: "+logRun2+"\tDuration: 40.00 ms\tBilled Duration: 40 ms\tMemory Size: 256 MB\tMax Memory Used: 90 MB\t"),
		// A container: one line with the trace ID as OpenTelemetry writes it,
		// one with the header, a line with the same request ID, and one of
		// another request with an ID that says nothing.
		ev(5*min-9, app, "web/1", `{"level":"info","msg":"cart opened","requestId":"req-000017","trace_id":"`+strings.ReplaceAll(traceRoot[2:], "-", "")+`"}`),
		ev(5*min-5, app, "web/1", `{"level":"error","msg":"stock service said 500","requestId":"req-000017"}`),
		ev(5*min-4, app, "web/1", `{"level":"info","msg":"other","requestId":"req-000018"}`),
		ev(5*min-3, app, "web/1", "access: GET /cart trace=Root="+traceRoot),
		ev(5*min-2, app, "web/1", `{"level":"info","msg":"no real ID","requestId":"unknown"}`),
		// Far from the request: not about it, whatever it says.
		ev(40*min, app, "web/1", "a report that names Root="+traceRoot),
		// A function run nobody's request is known for.
		ev(50*min, "/aws/lambda/nightly", "2026/12/10/[$LATEST]cc", "START RequestId: c0ffee00-0000-4000-8000-000000000009 Version: $LATEST"),
		ev(50*min+7, "/aws/lambda/nightly", "2026/12/10/[$LATEST]cc", "RequestId: c0ffee00-0000-4000-8000-000000000009 Error: Runtime exited with error: signal: killed"),
		ev(50*min+7, "/aws/lambda/nightly", "2026/12/10/[$LATEST]cc", "REPORT RequestId: c0ffee00-0000-4000-8000-000000000009\tDuration: 7.00 ms\tBilled Duration: 7 ms\tMemory Size: 128 MB\tMax Memory Used: 128 MB\t"))
	o.Source = dir
	if !o.Lazy {
		o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

// logText is what the lines of a trace say, a line each, without the tabs.
func logText(t *testing.T, tr *Trace) string {
	t.Helper()
	if tr.Logs == nil || tr.Logs.Lines == nil {
		return ""
	}
	var out []string
	for _, m := range column(t, tr.Logs.Lines.Result, "message") {
		m = strings.Join(strings.Fields(m), " ")
		if len(m) > 60 {
			m = m[:60]
		}
		out = append(out, m)
	}
	return strings.Join(out, "\n")
}

func TestTraceLogs(t *testing.T) {
	run1 := "START RequestId: " + logRun1 + " Versio\n" +
		"2026-12-10T10:00:00.020Z " + logRun1[:35] + "\n" +
		"a line with no ID in it\n" +
		"2026-12-10T10:00:30.010Z " + logRun1[:35] + "\n" +
		"END RequestId: " + logRun1 + "\n" +
		"REPORT RequestId: " + logRun1 + " Durat"
	cart := `{"level":"info","msg":"cart opened","requestId":"req-000017"` + "\n" +
		`{"level":"error","msg":"stock service said 500","requestId":` + "\n" +
		"access: GET /cart trace=Root=" + traceRoot[:31]
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := traceLogFixture(t, lazy)
			ctx := context.Background()
			trace := func(req TraceRequest) *Trace {
				t.Helper()
				tr, err := e.Trace(ctx, req)
				if err != nil {
					t.Fatalf("%+v: %v", req, err)
				}
				return tr
			}

			// By any of its IDs, the API's request and the function's run: also
			// by the run's own, from a log line.
			reqs := []TraceRequest{
				{ID: "aaaaaaaa-1111-4000-8000-000000000001"}, {Table: "cloudwatch_logs", ID: logRun1},
				{ID: "JKJaXmPLvHcESH1="}, {ID: logRun1}, {ID: logXRay1}, {Table: "cloudwatch_logs", ID: logXRay1},
			}
			if lazy {
				reqs = reqs[:2] // the files are read again for each query
			}
			for _, req := range reqs {
				tr := trace(req)
				if tr.Table != "apigw_logs" || tr.ID != "aaaaaaaa-1111-4000-8000-000000000001" || fmt.Sprint(tr.XRayIDs) != "["+logXRay1+"]" || len(tr.Related) != 1 {
					t.Fatalf("%+v: found %s %s %v, %d related", req, tr.Table, tr.ID, tr.XRayIDs, len(tr.Related))
				}
				if got := logText(t, tr); got != run1 {
					t.Errorf("%+v: lines\n%s\nwant\n%s", req, got, run1)
				}
				if len(tr.Logs.Runs) != 1 {
					t.Fatalf("%+v: runs %+v", req, tr.Logs.Runs)
				}
				r := tr.Logs.Runs[0]
				if r.RequestID != logRun1 || r.Function != "orders" || *r.DurationMS != 30000 || *r.ColdMS != 412.5 || *r.MemoryMB != 101 || *r.MemorySize != 256 || !r.TimedOut || r.Crashed || r.Errors != 1 {
					t.Errorf("%+v: run %+v", req, r)
				}
			}
			// What Open in SQL shows finds the same lines.
			tr := trace(TraceRequest{ID: logRun1})
			if res, err := e.Query(ctx, tr.Logs.Lines.SQL, 100, ""); err != nil || len(res.Rows) != 6 {
				t.Errorf("SQL: %v\n%s", err, tr.Logs.Lines.SQL)
			}
			if fmt.Sprint(tr.Logs.IDs) != "["+logRun1+" "+logXRay1+"]" && fmt.Sprint(tr.Logs.IDs) != "["+logXRay1+" "+logRun1+"]" {
				t.Errorf("IDs: %v", tr.Logs.IDs)
			}

			// The function wrote the API's ID in its own line: both ways.
			for _, id := range []string{"aaaaaaaa-1111-4000-8000-000000000002", logRun2} {
				tr := trace(TraceRequest{ID: id})
				if tr.Table != "apigw_logs" || tr.Client != "203.0.113.8" || len(tr.Logs.Runs) != 1 || tr.Logs.Runs[0].Errors != 1 || strings.Count(logText(t, tr), "\n") != 2 {
					t.Errorf("%s: %s %s, runs %+v, lines\n%s", id, tr.Table, tr.Client, tr.Logs.Runs, logText(t, tr))
				}
			}
			// Nothing logged: said so, not an error.
			tr = trace(TraceRequest{ID: "aaaaaaaa-1111-4000-8000-000000000003"})
			if tr.Logs == nil || tr.Logs.Lines != nil || len(tr.Logs.IDs) != 0 || fmt.Sprint(tr.Logs.Looked) != "[aaaaaaaa-1111-4000-8000-000000000003 JKJaXmPLvHcESH3=]" {
				t.Errorf("not logged: %+v", tr.Logs)
			}

			// A container's lines, by the load balancer's trace ID, and back.
			for _, id := range []string{"Root=" + traceRoot, strings.ToUpper(traceRoot), strings.ReplaceAll(traceRoot[2:], "-", ""), "req-000017"} {
				tr := trace(TraceRequest{ID: id})
				if tr.Table != "alb_logs" || logText(t, tr) != cart || len(tr.Logs.Runs) != 0 {
					t.Errorf("%s: %s, lines\n%s\nwant\n%s", id, tr.Table, logText(t, tr), cart)
				}
			}
			// A request with no ID has none to look for.
			tr = trace(TraceRequest{Table: "alb_logs", Time: "2026-12-10T10:06:00Z", Client: "203.0.113.7"})
			if tr.Logs == nil || tr.Logs.Lines != nil || len(tr.Logs.Looked) != 0 {
				t.Errorf("no ID: %+v", tr.Logs)
			}

			// A run no request is known for: its lines alone.
			tr = trace(TraceRequest{ID: "c0ffee00-0000-4000-8000-000000000009"})
			if tr.Table != "cloudwatch_logs" || tr.Request != nil || tr.Nearby != nil || tr.Client != "" || tr.ID != "c0ffee00-0000-4000-8000-000000000009" ||
				tr.Time != "2026-12-10 10:50:00" || len(tr.Logs.Runs) != 1 || !tr.Logs.Runs[0].Crashed || len(tr.Logs.Lines.Result.Rows) != 3 {
				t.Errorf("logs only: %+v, logs %+v", tr, tr.Logs)
			}

			// Hostile and useless IDs find nothing and break nothing.
			for _, req := range []TraceRequest{{ID: "' OR 1=1 --"}, {Table: "cloudwatch_logs", ID: `x'); DROP TABLE cloudwatch_logs; --`}, {ID: "%"}, {ID: "Root=1-6789"},
				{Table: "alb_logs", ID: logRun1}, {Table: "cloudwatch_logs", Time: "2026-12-10T10:00:00Z", Client: "203.0.113.7"},
				{Table: "cloudwatch_logs", ID: logRun1, Time: "2026-12-10T12:00:00Z"}} {
				if _, err := e.Trace(ctx, req); !errors.Is(err, ErrNotFound) {
					t.Errorf("%+v: %v", req, err)
				}
			}
			if _, err := e.Trace(ctx, TraceRequest{Table: "cloudwatch_logs", ID: "-"}); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("no ID asked for: %v", err)
			}
		})
	}
}

// CloudWatch logs alone: a request ID still finds its lines. A run tried
// again in the same copy of the function has two attempts, and what other
// requests wrote between them isn't its.
func TestTraceLogsOnly(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	fn, st := "/aws/lambda/worker", "2026/12/10/[$LATEST]aa'b"
	var lines []string
	run := func(s int, id, says string) {
		for i, m := range []string{"START RequestId: " + id + " Version: $LATEST", says, "REPORT RequestId: " + id + "\tDuration: 2.00 ms\tBilled Duration: 2 ms\tMemory Size: 256 MB\tMax Memory Used: 90 MB\t"} {
			lines = append(lines, cwEvent(t, at.Add(time.Duration(s)*time.Second+time.Duration(i)*time.Millisecond), fn, st, m))
		}
	}
	run(0, logRun1, "first try")
	run(20, logRun2, "not this one")
	run(60, logRun1, "second try")
	writeGz(t, filepath.Join(dir, "20261210T10_p1_000001.cw-cloudwatch.gz"), lines...)
	e := open(t, Options{Source: dir})
	loaded, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ts := loaded.Tables; len(ts) != 1 || !ts[0].Traceable {
		t.Errorf("CloudWatch logs open in the trace view: %+v", ts)
	}
	tr, err := e.Trace(context.Background(), TraceRequest{ID: logRun1})
	if err != nil {
		t.Fatal(err)
	}
	got := logText(t, tr)
	if len(tr.Logs.Runs) != 2 || strings.Count(got, "\n") != 5 || strings.Contains(got, "not this one") || !strings.Contains(got, "second try") {
		t.Errorf("runs %+v, lines\n%s", tr.Logs.Runs, got)
	}
	if _, err := e.Trace(context.Background(), TraceRequest{ID: "aaaaaaaa-1111-4000-8000-000000000001"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("not there: %v", err)
	}
}
