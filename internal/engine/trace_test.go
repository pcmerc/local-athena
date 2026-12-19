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
	traceRoot = "1-67890000-aaaaaaaaaaaaaaaaaaaaaaaa"
	traceSelf = "1-67890000-bbbbbbbbbbbbbbbbbbbbbbbb"
)

// traceALB is an ALB line with every field, for the trace tests.
func traceALB(at time.Time, lb, client, path, trace string) string {
	return fmt.Sprintf(`https %s app/%s/50dc %s 10.0.0.1:80 0.001 0.020 0.000 200 200 10 100 "GET https://www.example.com:443%s HTTP/1.1" "curl/8" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:tg "%s" "www.example.com" "-" 1 %s "forward" "-" "-" "10.0.0.1:80" "200" "-" "-" TID_1 "-" "-" "-"`,
		at.Format("2006-01-02T15:04:05.000000Z"), lb, client, path, trace, at.Format("2006-01-02T15:04:05.000000Z"))
}

func traceWAF(at time.Time, client, requestID, action string) string {
	return fmt.Sprintf(`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:us-east-1:1:regional/webacl/acl/1","terminatingRuleId":"Default_Action","terminatingRuleType":"REGULAR","action":"%s","httpSourceName":"ALB","httpSourceId":"1-app/lb-a/50dc","httpRequest":{"clientIp":"%s","country":"US","headers":[],"uri":"/checkout","args":"","httpVersion":"HTTP/1.1","httpMethod":"GET","requestId":"%s"}}`,
		at.UnixMilli(), action, client, requestID)
}

func traceFixture(t *testing.T, lazy bool) *Engine {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	alb := []string{
		// The request, at the edge load balancer...
		traceALB(at, "lb-a", "203.0.113.7:4000", "/checkout", "Root="+traceRoot),
		// ...and at the internal one behind it, which adds its own Self ID.
		traceALB(at.Add(200*time.Millisecond), "lb-b", "10.0.0.9:5000", "/payments", "Self="+traceSelf+";Root="+traceRoot+";Parent=1111222233334444;Sampled=1"),
		// The same client, before and after; one of them outside the window.
		traceALB(at.Add(-3*time.Minute), "lb-a", "203.0.113.7:4001", "/cart", "Root=1-67890000-cccccccccccccccccccccccc"),
		traceALB(at.Add(4*time.Minute), "lb-a", "203.0.113.7:4002", "/done", "Root=1-67890000-dddddddddddddddddddddddd"),
		traceALB(at.Add(20*time.Minute), "lb-a", "203.0.113.7:4003", "/later", "Root=1-67890000-eeeeeeeeeeeeeeeeeeeeeeee"),
		// Someone else at the same moment.
		traceALB(at, "lb-a", "198.51.100.1:4000", "/other", "Root=1-67890000-ffffffffffffffffffffffff"),
		// No trace ID.
		traceALB(at.Add(time.Minute), "lb-a", "198.51.100.2:4000", "/none", "-"),
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), alb...)
	waf := []string{
		// WAF logs the root in capitals here: matching ignores case.
		traceWAF(at.Add(-time.Millisecond), "203.0.113.7", strings.ToUpper(traceRoot), "ALLOW"),
		traceWAF(at, "198.51.100.1", "1-67890000-ffffffffffffffffffffffff", "ALLOW"),
		traceWAF(at, "192.0.2.66", "1-67890000-999999999999999999999999", "BLOCK"),
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/10/00/1_waflogs_us-east-1_acl_20261210T1000Z_j.log.gz"), waf...)
	writePlain(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_my-loadbalancer_20261210T1000Z_10.0.0.1_b.log"), elbLines...)
	writeGz(t, filepath.Join(dir, "cf/E2EXAMPLE123.2026-12-01-21.a1b2c3d4.gz"), cloudFrontLines...)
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

// column returns every row's value of a column, as text.
func column(t *testing.T, r *Result, name string) []string {
	t.Helper()
	var out []string
	for i := range r.Rows {
		out = append(out, col(t, r, i, name))
	}
	return out
}

func TestTrace(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := traceFixture(t, lazy)
			ctx := context.Background()

			// Each way of naming the request finds the edge hop.
			for _, id := range []string{"Root=" + traceRoot, traceRoot, strings.ToUpper(traceRoot), "  Root=" + traceRoot + ";Sampled=1 "} {
				tr, err := e.Trace(ctx, TraceRequest{ID: id})
				if err != nil {
					t.Fatalf("%q: %v", id, err)
				}
				if tr.Table != "alb_logs" || tr.Client != "203.0.113.7" || tr.Time != "2026-12-10 10:00:00" || tr.ID != "Root="+traceRoot {
					t.Errorf("%q: found %s %s %s %s", id, tr.Table, tr.Client, tr.Time, tr.ID)
				}
			}

			// The internal hop, by its own trace header: the same request.
			tr, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", ID: "Self=" + traceSelf + ";Root=" + traceRoot + ";Parent=1111222233334444;Sampled=1"})
			if err != nil {
				t.Fatal(err)
			}
			if tr.Client != "10.0.0.9" || fmt.Sprint(tr.XRayIDs) != fmt.Sprint([]string{traceRoot, traceSelf}) {
				t.Errorf("internal hop: %s %v", tr.Client, tr.XRayIDs)
			}

			tr, err = e.Trace(ctx, TraceRequest{Table: "alb_logs", ID: "Root=" + traceRoot})
			if err != nil {
				t.Fatal(err)
			}
			if got := col(t, tr.Request.Result, 0, "request_url"); got != "https://www.example.com:443/checkout" {
				t.Errorf("request row: %s", got)
			}
			related := map[string]string{}
			for _, p := range tr.Related {
				related[p.Table] = fmt.Sprint(len(p.Result.Rows))
			}
			if fmt.Sprint(related) != "map[alb_logs:2 waf_logs:1]" {
				t.Errorf("related: %v", related)
			}
			for _, p := range tr.Related {
				if p.Table == "alb_logs" {
					if got := fmt.Sprint(column(t, p.Result, "elb")); got != "[app/lb-a/50dc app/lb-b/50dc]" {
						t.Errorf("hops: %s", got)
					}
				}
				if p.Table == "waf_logs" && col(t, p.Result, 0, "action") != "ALLOW" {
					t.Errorf("waf: %v", p.Result.Rows)
				}
			}
			if got := fmt.Sprint(column(t, tr.Nearby.Result, "url")); got != "[https://www.example.com:443/cart https://www.example.com:443/checkout https://www.example.com:443/done]" {
				t.Errorf("nearby: %s", got)
			}

			// A WAF request ID finds the load balancer's request.
			if tr, err := e.Trace(ctx, TraceRequest{ID: strings.ToUpper(traceRoot)}); err != nil || tr.Table != "alb_logs" {
				t.Errorf("by WAF id: %v %v", tr, err)
			}
			// Only in WAF: a blocked request never reached the load balancer.
			tr, err = e.Trace(ctx, TraceRequest{ID: "1-67890000-999999999999999999999999"})
			if err != nil || tr.Table != "waf_logs" || tr.Client != "192.0.2.66" || len(tr.Related) != 1 {
				t.Errorf("WAF only: %+v %v", tr, err)
			}
			// CloudFront request IDs are matched as they are.
			tr, err = e.Trace(ctx, TraceRequest{ID: "SOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ=="})
			if err != nil || tr.Table != "cloudfront_logs" || tr.IDName != "request_id" || len(tr.Related) != 1 {
				t.Errorf("CloudFront: %+v %v", tr, err)
			}

			// Logs without IDs: by time and client.
			tr, err = e.Trace(ctx, TraceRequest{Table: "elb_logs", Time: "2015-05-13 23:39:43.945958", Client: "192.168.131.39"})
			if err != nil || tr.Table != "elb_logs" || tr.ID != "" || tr.IDName != "" || len(tr.Related) != 0 || len(tr.Nearby.Result.Rows) != 3 {
				t.Errorf("ELB: %+v %v", tr, err)
			}
			// A request without a trace ID, by time and client: no related rows.
			tr, err = e.Trace(ctx, TraceRequest{Table: "alb_logs", ID: "-", Time: "2026-12-10T10:01:00Z", Client: "198.51.100.2"})
			if err != nil || tr.ID != "-" || len(tr.Related) != 0 || len(tr.Nearby.Result.Rows) != 1 {
				t.Errorf("no trace ID: %+v %v", tr, err)
			}

			// Hostile and missing input: never found, never an SQL error.
			for _, id := range []string{"' OR 1=1 --", `x'); DROP TABLE alb_logs; --`, "%", "Root=1-6789"} {
				if _, err := e.Trace(ctx, TraceRequest{ID: id}); !errors.Is(err, ErrNotFound) {
					t.Errorf("%q: %v", id, err)
				}
			}
			if _, err := e.Trace(ctx, TraceRequest{Table: "alb_logs", Time: "2026-12-10T10:00:00Z", Client: "' OR ''='"}); !errors.Is(err, ErrNotFound) {
				t.Errorf("hostile client: %v", err)
			}
			if one(t, e, "SELECT count(*) FROM alb_logs")[0] != int64(7) {
				t.Error("alb_logs changed")
			}
			for _, bad := range []TraceRequest{{}, {ID: "-"}, {Time: "2026-12-10T10:00:00Z"}, {ID: strings.Repeat("a", 2000)}, {ID: "x", Time: "soon"}} {
				if _, err := e.Trace(ctx, bad); err == nil || errors.Is(err, ErrNotFound) {
					t.Errorf("%+v: want an input error, got %v", bad, err)
				}
			}
			if _, err := e.Trace(ctx, TraceRequest{Table: "vpc_flow_logs", ID: traceRoot}); err == nil || !strings.Contains(err.Error(), "alb_logs") {
				t.Errorf("table without requests: %v", err)
			}

			// The dashboard lists requests to open here.
			d, err := e.Dashboard(ctx, DashboardRequest{Table: "alb_logs", Last: -1, Filter: DashboardFilter{ClientIP: "203.0.113.7"}})
			if err != nil {
				t.Fatal(err)
			}
			rq := d.Panels["requests"].Result
			if !d.Traceable || d.TraceIDColumn != "trace_id" || len(rq.Rows) != 4 || col(t, rq, 0, "path") != "/later" || col(t, rq, 3, "trace_id") != "Root=1-67890000-cccccccccccccccccccccccc" {
				t.Errorf("requests panel: %v %q %v", d.Traceable, d.TraceIDColumn, rq.Rows)
			}
			// What a click sends back finds the same row.
			tr, err = e.Trace(ctx, TraceRequest{Table: d.Table, ID: col(t, rq, 2, "trace_id"), Time: col(t, rq, 2, "time"), Client: col(t, rq, 2, "client_ip")})
			if err != nil || tr.Time != col(t, rq, 2, "time") {
				t.Errorf("round trip: %+v %v", tr, err)
			}
			d, err = e.Dashboard(ctx, DashboardRequest{Table: "elb_logs", Last: -1})
			if err != nil || !d.Traceable || d.TraceIDColumn != "" || len(d.Panels["requests"].Result.Rows) != 4 {
				t.Errorf("ELB requests panel: %v", err)
			}
		})
	}
}
