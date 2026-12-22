package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// appErrorsFixture is an API and a load balancer whose requests fail in
// each of the ways their applications log it, or don't.
func appErrorsFixture(t *testing.T, lazy bool) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	const min = 60_000
	when := func(ms int) time.Time { return at.Add(time.Duration(ms) * time.Millisecond) }

	// Lambda functions behind an API: call n is n minutes in.
	fn, st := "/aws/lambda/orders", "2026/12/10/[$LATEST]aa"
	run := func(n int) string { return fmt.Sprintf("c0ffee00-0000-4000-8000-%012d", n) }
	call := func(n, status int, integ, path string) string {
		return fmt.Sprintf(`{"requestId":"aaaaaaaa-1111-4000-8000-%012d","extendedRequestId":"JKJaXmPLvHcES%02d=","ip":"203.0.113.7","requestTimeEpoch":"%d","httpMethod":"POST","path":"%s","status":"%d","integrationRequestId":"%s"}`,
			n, n, when(n*min).UnixMilli(), path, status, integ)
	}
	writeGz(t, filepath.Join(dir, "apigw/2026/12/10/10/amazon-apigateway-x-1-2026-12-10-10-00-00-1a2b3c4d-5e6f.gz"),
		call(1, 504, run(1), "/orders"), call(2, 504, run(2), "/orders"), // timed out
		call(3, 502, run(3), "/orders/17"), // an exception, logged without the ID
		call(4, 500, "-", "/orders"),       // named by the API's own ID
		call(5, 500, run(5), "/orders"),    // no error in what it logged
		call(6, 503, run(6), "/orders"),    // nothing logged
		call(7, 200, run(7), "/orders"),    // an error, but it was answered
		call(8, 402, run(8), "/pay"))
	var logs []string
	ev := func(ms int, group, stream, msg string) {
		logs = append(logs, cwEvent(t, when(ms), group, stream, msg))
	}
	node := func(ms, n int, level, msg string) {
		ev(ms, fn, st, fmt.Sprintf("%s\t%s\t%s\t%s", when(ms).Format("2006-01-02T15:04:05.000Z"), run(n), level, msg))
	}
	lambda := func(n, took int, body func()) {
		ev(n*min+10, fn, st, "START RequestId: "+run(n)+" Version: $LATEST")
		body()
		ev(n*min+10+took, fn, st, "END RequestId: "+run(n))
		ev(n*min+10+took, fn, st, fmt.Sprintf("REPORT RequestId: %s\tDuration: %d.00 ms\tBilled Duration: %d ms\tMemory Size: 256 MB\tMax Memory Used: 90 MB\t", run(n), took, took))
	}
	for n := 1; n <= 2; n++ {
		lambda(n, 30_000, func() {
			node(n*min+20, n, "WARN", fmt.Sprintf("slow start %d", n))
			node(n*min+5000, n, "WARN", fmt.Sprintf("no answer from inventory after %d ms", 5000+n))
			ev(n*min+30_010, fn, st, when(n*min+30_010).Format("2006-01-02T15:04:05.000Z")+" "+run(n)+" Task timed out after 30.00 seconds\n\n")
		})
	}
	// Between two runs of the same copy: not about either.
	ev(3*min-100, fn, st, "Exception: from outside a request")
	lambda(3, 40, func() {
		ev(3*min+30, fn, st, "[ERROR] KeyError: 'sku'\nTraceback (most recent call last):\n  File \"/var/task/app.py\", line 7, in handler")
		node(3*min+35, 3, "ERROR", "and one after it")
	})
	ev(4*min+5, fn, st, `{"level":"error","msg":"card service said 500","apiRequestId":"aaaaaaaa-1111-4000-8000-000000000004"}`)
	lambda(5, 40, func() { node(5*min+20, 5, "INFO", "all is well") })
	lambda(7, 40, func() { node(7*min+20, 7, "ERROR", "card declined") })
	lambda(8, 40, func() { node(8*min+20, 8, "ERROR", "card declined") })

	// A container behind a load balancer, which logs X-Ray trace IDs.
	root := func(n int) string { return fmt.Sprintf("1-67890000-%024d", n) }
	fail := func(n int, path, trace string) string {
		return strings.Replace(traceALB(when(n*min), "lb-a", "198.51.100.9:4000", path, trace), "0.000 200 200", "0.000 502 502", 1)
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		fail(11, "/cart", "Root="+root(11)), fail(12, "/cart", "Self=1-67891234-12456789abcdef0123456789;Root="+root(12)),
		fail(13, "/home", "Root="+root(13)), fail(14, "/home", "-"),
		traceALB(when(15*min), "lb-a", "198.51.100.9:4000", "/ok", "Root="+root(15)))
	app := "/ecs/shop"
	otel := func(n int) string { return strings.ReplaceAll(root(n)[2:], "-", "") }
	// By the trace as OpenTelemetry has it, alone and in a traceparent; the
	// error is on another line with the application's own request ID.
	ev(11*min+1, app, "web/1", `{"level":"info","msg":"GET /cart","requestId":"req-000011","trace_id":"`+otel(11)+`"}`)
	ev(11*min+9, app, "web/1", `{"level":"error","msg":"stock 4711 is locked","requestId":"req-000011"}`)
	ev(11*min+10, app, "web/1", `{"level":"error","msg":"request failed","requestId":"req-000011"}`)
	ev(12*min+1, app, "web/1", `{"level":"info","msg":"GET /cart","requestId":"req-000012","traceparent":"00-`+otel(12)+`-00f067aa0ba902b7-01"}`)
	ev(12*min+9, app, "web/1", `{"level":"error","msg":"stock 4712 is locked","requestId":"req-000012"}`)
	// With no request ID that says anything: the line alone.
	ev(13*min+1, app, "web/1", `{"level":"error","msg":"template missing","requestId":"unknown","trace":"Root=`+root(13)+`"}`)
	ev(13*min+2, app, "web/1", `{"level":"error","msg":"not about it","requestId":"unknown"}`)
	// Named by a line hours later: not when it was handled.
	ev(80*min, app, "web/1", `{"level":"error","msg":"nightly report","about":"`+root(11)+`"}`)
	writeGz(t, filepath.Join(dir, "cw/20261210T10_p1_000001.cw-cloudwatch.gz"), logs...)

	o := Options{Source: dir, Lazy: lazy}
	if !lazy {
		o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAppErrors(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := appErrorsFixture(t, lazy)
			errs := func(table string, f DashboardFilter, cols ...string) string {
				t.Helper()
				d, err := e.Dashboard(context.Background(), DashboardRequest{Table: table, Last: -1, Filter: f})
				if err != nil {
					t.Fatalf("%s %+v: %v", table, f, err)
				}
				p := d.Panels["app_errors"]
				if p == nil {
					t.Fatalf("%s has no app_errors panel", table)
				}
				return strings.ReplaceAll(rowsText(t, p.Result, cols...), " | ", "|")
			}
			want := func(what, got string, lines ...string) {
				t.Helper()
				if w := strings.Join(lines, "\n"); strings.TrimSpace(got) != w {
					t.Errorf("%s:\n%s\nwant\n%s", what, got, w)
				}
			}
			show := []string{"pattern", "requests", "share %", "warning_before", "logged_by", "status", "path", "last_seen", "found"}
			want("the API's", errs("apigw_logs", DashboardFilter{}, show...),
				"Task timed out after # seconds|2|33.3|no answer from inventory after # ms|orders|504|/orders|Dec 10 10:02|error",
				"[ERROR] KeyError: 'sku' Traceback (most recent call last): File \"/var/task/app.py\", line #, in handler|1|16.7|-|orders|502|/orders/{n}|Dec 10 10:03|error",
				"card service said #|1|16.7|-|orders|500|/orders|Dec 10 10:04|error",
				"(no error in the lines about them)|1|16.7|-|-|500|/orders|Dec 10 10:05|no error",
				"(no log line names them)|1|16.7|-|-|503|/orders|Dec 10 10:06|no line")
			want("the load balancer's", errs("alb_logs", DashboardFilter{}, show...),
				"stock # is locked|2|50|-|/ecs/shop|502|/cart|Dec 10 10:12|error",
				"template missing|1|25|-|/ecs/shop|502|/home|Dec 10 10:13|error",
				"(no log line names them)|1|25|-|-|502|/home|Dec 10 10:14|no line")
			if lazy {
				return // the files are read again for each query
			}
			// The newest of each opens in the trace view.
			want("which to trace", errs("apigw_logs", DashboardFilter{Status: "504"}, "time", "client_ip", "request_id"),
				"2026-12-10 10:02:00|203.0.113.7|aaaaaaaa-1111-4000-8000-000000000002")
			// The filters narrow the requests, and 4xx picks those.
			want("a path's", errs("apigw_logs", DashboardFilter{Path: "/orders/{n}"}, "requests", "found"), "1|error")
			want("4xx", errs("apigw_logs", DashboardFilter{Status: "4xx"}, "pattern", "requests", "status"), "card declined|1|402")
			want("one that is none", errs("apigw_logs", DashboardFilter{Status: "200"}, "pattern"))
			want("a quote", errs("apigw_logs", DashboardFilter{Path: "x' OR 'a'='a"}, "pattern"))
		})
	}
}

// The panel is for requests with an ID, and logs to look it up in.
func TestAppErrorsAbsent(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "alb/1_elasticloadbalancing_us-east-1_app.a.b_20261201T1000Z_10.0.0.1_d.log.gz"), lineFull)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, err := e.Dashboard(context.Background(), DashboardRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Panels["app_errors"] != nil {
		t.Error("an app_errors panel without application logs")
	}
}
