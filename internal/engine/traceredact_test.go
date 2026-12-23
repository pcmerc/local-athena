package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

// traceJSON is a trace as the API sends it.
func traceJSON(t *testing.T, tr *Trace) string {
	t.Helper()
	b, err := json.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A trace to share has nothing in it of who or where: in the request, in
// the other logs, in what the application logged, in the client's other
// requests, or in the curl command.
func TestRedactedTrace(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"),
		traceALB(at, "lb-a", "203.0.113.7:4000", "/users/1234/cart?token=s3cr3tvalue", "Root="+traceRoot),
		traceALB(at.Add(time.Minute), "lb-a", "203.0.113.7:4001", "/reset/ann@example.com", "-"))
	writeGz(t, filepath.Join(dir, "cw/20261210T10_p1_000001.cw-cloudwatch.gz"),
		cwEvent(t, at, "/ecs/shop", "web/1", `{"level":"warn","msg":"Root=`+traceRoot+` from 203.0.113.7 by way of 198.51.100.4 for ann@example.com password=hunter2secret account 123456789012","requestId":"req-000017"}`))
	rd := redact.New(bytes.Repeat([]byte{3}, 32))
	e := open(t, Options{Source: dir, Redactor: rd})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	req := TraceRequest{ID: "Root=" + traceRoot}
	plain, err := e.Trace(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	secret := []string{"203.0.113.7", "198.51.100.4", "ann@example.com", "hunter2secret", "123456789012", "s3cr3tvalue", "/users/1234", "SELECT", "10.0.0.1"}
	text := traceJSON(t, plain)
	for _, s := range secret {
		if !strings.Contains(text, s) {
			t.Fatalf("the trace never had %q: %s", s, text)
		}
	}
	red, err := e.RedactedTrace(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	text = traceJSON(t, red)
	for _, s := range secret {
		if strings.Contains(text, s) {
			t.Errorf("%q is in the redacted trace: %s", s, text)
		}
	}
	// The same address is the same label everywhere, the log line included.
	label := rd.Value(redact.Client, "203.0.113.7")
	if red.Client != label || !strings.HasPrefix(label, "client-") {
		t.Errorf("client %q, want %q", red.Client, label)
	}
	if got := column(t, red.Nearby.Result, "url"); len(got) != 2 || strings.Contains(strings.Join(got, " "), "1234") {
		t.Errorf("nearby: %q", got)
	}
	msg := column(t, red.Logs.Lines.Result, "message")[0]
	if !strings.Contains(msg, "from "+label+" by way of ip-") || !strings.Contains(msg, "req-000017") {
		t.Errorf("message: %s", msg)
	}
	// What says nothing of anyone is as it was: the ID, by which the rows
	// are matched, times and numbers.
	if red.ID != plain.ID || fmt.Sprint(red.XRayIDs) != fmt.Sprint(plain.XRayIDs) || red.Time != plain.Time || fmt.Sprint(red.Logs.IDs) != fmt.Sprint(plain.Logs.IDs) {
		t.Errorf("IDs or time changed: %+v", red)
	}
	for _, c := range []string{"time", "elb_status_code", "target_processing_time", "trace_id", "client_port"} {
		if a, b := col(t, plain.Request.Result, 0, c), col(t, red.Request.Result, 0, c); a != b {
			t.Errorf("%s: %q became %q", c, a, b)
		}
	}
	if red.Curl == nil || strings.Contains(red.Curl.Command, "token") || !strings.Contains(red.Curl.Command, "/users/{n}/cart") || !strings.Contains(red.Curl.Notes[0], "Redacted") {
		t.Errorf("curl: %+v", red.Curl)
	}
	// The label in a redacted link finds the request again, here.
	if tr, err := e.RedactedTrace(ctx, TraceRequest{Table: "alb_logs", Time: plain.Time, Client: label}); err != nil || tr.ID != plain.ID {
		t.Errorf("by label: %v", err)
	}
	if _, err := e.RedactedTrace(ctx, TraceRequest{ID: "Root=1-00000000-000000000000000000000000"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such request: %v", err)
	}

	if _, err := traceLogFixture(t, false).RedactedTrace(ctx, req); !errors.Is(err, ErrNoRedact) {
		t.Errorf("without a key: %v", err)
	}
}

// Whatever log a request is in, its redacted trace has no address and no
// user agent, by its columns' names.
func TestRedactedTraceFormats(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Format: "all", Days: 1, Rows: 300, Seed: 5}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{3}, 32))})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	address := regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)
	agent := regexp.MustCompile(`Mozilla|curl/|python-requests|ELB-HealthChecker|okhttp`)
	n := 0
	for _, tb := range e.requestTables() {
		client, id := tb.format.Trace.Client, "NULL"
		if tb.format.Trace.ID != "" {
			id = "CAST(" + tb.format.Trace.ID + " AS VARCHAR)"
		}
		r, err := e.Query(ctx, "SELECT time, CAST("+client+" AS VARCHAR) AS c, "+id+" AS id FROM "+tb.name+" WHERE time IS NOT NULL AND "+client+" IS NOT NULL ORDER BY time LIMIT 3", 3, "")
		if err != nil {
			t.Fatal(err)
		}
		for i := range r.Rows {
			req := TraceRequest{Table: tb.name, Time: col(t, r, i, "time"), Client: col(t, r, i, "c")}
			tr, err := e.RedactedTrace(ctx, req)
			if err != nil {
				t.Fatalf("%+v: %v", req, err)
			}
			n++
			text := traceJSON(t, tr)
			if m := address.FindString(text); m != "" {
				t.Errorf("%s: the address %s is in it", tb.name, m)
			}
			if m := agent.FindString(text); m != "" {
				t.Errorf("%s: the user agent %s is in it", tb.name, m)
			}
		}
	}
	if n < 20 {
		t.Errorf("only %d traces", n)
	}

	// Nor has a redacted download of any table, every column of it.
	for _, tb := range e.tablesNow() {
		var plain, red bytes.Buffer
		q := "SELECT * FROM " + tb.name + " LIMIT 200"
		if err := e.ExportCSV(ctx, q, "", &plain); err != nil {
			t.Fatal(err)
		}
		if err := e.ExportRedactedCSV(ctx, q, "", &red); err != nil {
			t.Fatal(err)
		}
		if a, b := strings.Count(plain.String(), "\n"), strings.Count(red.String(), "\n"); b < 2 || a < b {
			t.Errorf("%s: %d lines, redacted %d", tb.name, a, b)
		}
		for what, re := range map[string]*regexp.Regexp{"address": address, "user agent": agent} {
			if m := re.FindString(red.String()); m != "" {
				t.Errorf("%s: a redacted CSV has the %s %s", tb.name, what, m)
			}
		}
	}
}

func TestPlainType(t *testing.T) {
	for _, s := range []string{"BIGINT", "UBIGINT", "INTEGER", "UINTEGER", "HUGEINT", "TINYINT", "DOUBLE", "FLOAT", "DECIMAL(18,3)", "BOOLEAN", "DATE", "TIME", "TIMESTAMP", "TIMESTAMP_NS", "TIMESTAMP WITH TIME ZONE", "INTERVAL"} {
		if !plainType.MatchString(s) {
			t.Errorf("%s isn't plain", s)
		}
	}
	for _, s := range []string{"VARCHAR", "TIMESTAMP[]", "DECIMAL(18,3)[]", "JSON", "UUID", "BLOB", "MAP(VARCHAR, VARCHAR)", "STRUCT(a INTEGER)", "ENUM('DATE')", ""} {
		if plainType.MatchString(s) {
			t.Errorf("%s is plain", s)
		}
	}
}

// A web request in a firewall's event: its user agent and query string are
// in the event and the line's JSON too, and both are left out whole.
func TestRedactedFirewallEvent(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "AWSLogs/123456789012/network-firewall/alert/us-east-1/edge-fw/2026/12/01/10/123456789012_network-firewall_alert_us-east-1_edge-fw_202612011000_ab12cd34.log.gz"),
		`{"firewall_name":"edge-fw","availability_zone":"us-east-1b","event_timestamp":"1796119200","event":{"timestamp":"2026-12-01T10:00:00.006481+0000","flow_id":1582438383425873,"event_type":"alert","src_ip":"203.0.113.4","src_port":55555,"dest_ip":"10.0.2.16","dest_port":80,"proto":"TCP","app_proto":"http","http":{"hostname":"shop.example.com","url":"/cart?token=s3cr3tvalue","http_user_agent":"Mozilla/5.0 (X11, like Gecko)","http_method":"GET","status":200},"alert":{"action":"blocked","signature_id":5,"rev":0,"signature":"block bad","category":"","severity":1}}}`)
	e := open(t, Options{Source: dir, Redactor: redact.New(bytes.Repeat([]byte{3}, 32))})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	var plain, red bytes.Buffer
	const q = "SELECT * FROM network_firewall_logs"
	if err := errors.Join(e.ExportCSV(ctx, q, "", &plain), e.ExportRedactedCSV(ctx, q, "", &red)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"203.0.113.4", "10.0.2.16", "s3cr3tvalue", "Mozilla"} {
		if !strings.Contains(plain.String(), s) {
			t.Errorf("the row never had %q: %s", s, plain.String())
		}
		if strings.Contains(red.String(), s) {
			t.Errorf("%q is in the redacted row: %s", s, red.String())
		}
	}
	if !strings.Contains(red.String(), "shop.example.com") || !strings.Contains(red.String(), "block bad") || !strings.Contains(red.String(), "/cart") {
		t.Errorf("what else it says is gone: %s", red.String())
	}
	// A column of events' names is not one.
	for typ, want := range map[string]redact.Role{"VARCHAR": redact.Text, "STRUCT(a VARCHAR)": redact.Remove} {
		if got := ColumnRole("event", typ); got != want {
			t.Errorf("event %s: %v", typ, got)
		}
	}
}
