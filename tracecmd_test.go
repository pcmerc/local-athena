package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/report"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestTraceRequest(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		c     cli
		want  report.TraceRequest
		saved bool
	}{
		"an ID":             {cli{traceID: " Root=1-x "}, report.TraceRequest{ID: "Root=1-x"}, false},
		"a time and client": {cli{traceTime: "2026-12-10T14:03:12.482113Z", traceClient: "203.0.113.7", tablesOnly: "ELB_logs"}, report.TraceRequest{Table: "elb_logs", Time: "2026-12-10T14:03:12.482113", Client: "203.0.113.7"}, false},
		"a whole minute":    {cli{traceTime: "2026-12-10T14:03Z", traceClient: "203.0.113.7"}, report.TraceRequest{Time: "2026-12-10T14:03:00", Client: "203.0.113.7"}, false},
		"as Markdown":       {cli{traceID: "x", reportAs: "MD", redact: true}, report.TraceRequest{ID: "x", Markdown: true, Redact: true}, true},
		"to a .md file":     {cli{traceID: "x", replayOut: "t.md"}, report.TraceRequest{ID: "x", Markdown: true}, true},
		"to a folder":       {cli{traceID: "x", replayOut: dir}, report.TraceRequest{ID: "x"}, true},
		"to stdout":         {cli{traceID: "x", replayOut: "-"}, report.TraceRequest{ID: "x"}, true},
	} {
		c.c.trace, c.c.format = true, "table"
		got, saved, err := traceRequest(c.c)
		if err != nil || got != c.want || saved != c.saved {
			t.Errorf("%s: %+v, %v, %v", name, got, saved, err)
		}
		if err := checkTrace(c.c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]cli{
		"nothing":        {},
		"no ID":          {traceID: "-"},
		"a time alone":   {traceTime: "2026-12-10T14:03Z"},
		"a client alone": {traceClient: "203.0.113.7"},
		"not a time":     {traceTime: "noon", traceClient: "203.0.113.7"},
		"two tables":     {traceID: "x", tablesOnly: "alb_logs,waf_logs"},
		"as":             {traceID: "x", reportAs: "pdf"},
		"csv":            {traceID: "x", format: "csv"},
		"JSON, saved":    {traceID: "x", format: "json", replayOut: "x.html"},
		"follow":         {traceID: "x", follow: true},
		"-e":             {traceID: "x", execute: "SELECT 1"},
		"alerts":         {traceID: "x", alerts: alertFlags{engine.AlertRule{}}},
		"notify":         {traceID: "x", notify: listFlag{"https://hooks.example.com/x"}},
	} {
		c.trace = true
		if c.format == "" {
			c.format = "table"
		}
		if checkTrace(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if checkTeam(cli{trace: true, teamAddr: ":8643"}) == nil || checkAsk(cli{trace: true, ask: true}) == nil {
		t.Error("--team or --ask taken with trace")
	}
	if checkRedactAndCost(cli{trace: true, redact: true, athenaPrice: 5}) != nil {
		t.Error("--redact not taken with trace")
	}
}

// TestTraceCommand runs local-athena trace over sample logs.
func TestTraceCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 500, FilesPerDay: 1, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	run := func(mode string, args ...string) (string, error) {
		// The load balancers' logs and the application's, not all of them.
		logs := []string{filepath.Join(dir, "AWSLogs", "123456789012", "elasticloadbalancing"), filepath.Join(dir, "cloudwatch"), "--cache-dir", cache}
		return stdout(t, func() error { return runMain(append(logs, args...), mode) })
	}
	// A request the application logged.
	row, err := run("", "--format", "tsv", "-e", `SELECT a.trace_id, strftime(a.time, '%Y-%m-%dT%H:%M:%S.%fZ'), a.client_ip FROM alb_logs a
		WHERE EXISTS (SELECT 1 FROM cloudwatch_logs c WHERE contains(c.message, regexp_extract(a.trace_id, '1-[0-9a-f]{8}-[0-9a-f]{24}'))) AND a.trace_id LIKE 'Root=1-%' ORDER BY a.time LIMIT 1`)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(row), "\n")
	f := strings.Split(lines[len(lines)-1], "\t")
	if len(lines) != 2 || len(f) != 3 {
		t.Fatalf("the request: %q", row)
	}
	id, at, client := f[0], f[1], f[2]
	parts := []string{"The request", "The same request in every log", "What the application logged: cloudwatch_logs", "This client around it"}
	for _, args := range [][]string{{"--id", id}, {"--id", strings.TrimPrefix(id, "Root=")}, {"--time", at, "--client", client, "--tables", "alb_logs"}} {
		text, err := run("trace", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, want := range append(parts, id, client, "curl -sS") {
			if !strings.Contains(text, want) {
				t.Errorf("%v: no %q in %s", args, want, text)
			}
		}
	}
	text, err := run("trace", "--id", id, "--redact")
	if err != nil || strings.Contains(text, client) || strings.Contains(text, "Mozilla/") || !strings.Contains(text, "client client-") {
		t.Errorf("redacted: %v: %s", err, text)
	}
	text, err = run("trace", "--id", id, "--format", "json")
	var tr engine.Trace
	if err != nil || json.Unmarshal([]byte(text), &tr) != nil || tr.ID != id || tr.Client != client || tr.Logs == nil || len(tr.Logs.Lines.Result.Rows) == 0 {
		t.Errorf("JSON: %v: %.300s", err, text)
	}

	out := filepath.Join(t.TempDir(), "traces")
	name, err := run("trace", "--id", id, "--out", out+"/")
	file := strings.TrimSpace(name)
	if err != nil || filepath.Dir(file) != out || !regexp.MustCompile(`^trace-alb_logs-[0-9-]+-Root-1-[0-9a-f-]+\.html$`).MatchString(filepath.Base(file)) {
		t.Fatalf("the file: %v: %q", err, name)
	}
	if b, err := os.ReadFile(file); err != nil || !strings.HasPrefix(strings.ToLower(string(b)), "<!doctype html>") || !strings.Contains(string(b), client) {
		t.Errorf("not the report: %v %.80q", err, b)
	}
	if fi, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("its mode: %v", err)
	}
	text, err = run("trace", "--id", id, "--out", "-", "--as", "md", "--redact")
	if err != nil || !strings.HasPrefix(text, "# Trace: alb") || strings.Contains(text, client) || strings.Contains(text, t.Name()) {
		t.Errorf("redacted Markdown on stdout: %v %.200q", err, text)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--id", "nope"}, "no request with that ID in these logs, and no log line"},
		{[]string{"--id", "nope", "--as", "md"}, "no request with that ID in these logs, and no log line"},
		{[]string{"--id", "nope", "--client", "203.0.113.250"}, "by that client: leave"},
		{[]string{"--time", "2026-01-01T00:00Z", "--client", client}, "at exactly that time"},
		{[]string{"--id", id, "--tables", "nosuch"}, "use one of alb_logs"},
	} {
		if text, err := run("trace", c.args...); err == nil || !strings.Contains(err.Error(), c.want) || text != "" {
			t.Errorf("%v: %v, %q", c.args, err, text)
		}
	}
}

// What the logs hold can't act on the terminal, or pass for the command's
// own lines.
func TestPrintTrace(t *testing.T) {
	ms := func(f float64) *float64 { return &f }
	res := func(cols, types []string, rows ...[]any) *engine.Result {
		return &engine.Result{Columns: cols, Types: types, Rows: rows}
	}
	short := []string{"time", "status", "path"}
	kinds := []string{"TIMESTAMP", "INTEGER", "VARCHAR"}
	tr := &engine.Trace{Table: "alb_logs", Title: "Application Load Balancer", ID: "Root=1-x", IDName: "trace_id", Client: "203.0.113.7", Time: "2026-12-10 10:00:00",
		FakeBot: "Google", ClientBad: "a list", ClientCloud: "AWS us-east-1", ClientTor: true, WindowSeconds: 300,
		Request: &engine.TracePart{Table: "alb_logs", Result: res([]string{"time", "path", "extra"}, []string{"TIMESTAMP", "VARCHAR", "VARCHAR[]"},
			[]any{"2026-12-10 10:00:00", "/\x1b]52;c;x\a\n\nThe request", nil})},
		Related: []*engine.TracePart{{Table: "alb_logs", Title: "Application Load Balancer", Result: res(short, kinds, []any{"2026-12-10 10:00:00", 500.0, "/a"})}},
		Nearby:  &engine.TracePart{Table: "alb_logs", Result: res(short, kinds, []any{"2026-12-10 09:59:00", 200.0, "/b"}, []any{"2026-12-10 10:00:00", 500.0, nil}, []any{"2026-12-10 10:01:00", 200.0, "/c"})},
		Curl:    &engine.Curl{Command: "curl 'https://a/'", Notes: []string{"A note."}},
		Logs: &engine.TraceLogs{Table: "cloudwatch_logs", Looked: []string{"1-x"}, IDs: []string{"1-x"}, WindowSeconds: 960,
			Runs: []engine.LogRun{{RequestID: "r1", Function: "shop", DurationMS: ms(12.5), ColdMS: ms(300), MemoryMB: ms(64), MemorySize: ms(128), Errors: 2}, {RequestID: "r2", Function: "pay", TimedOut: true}},
			Lines: &engine.TracePart{Result: res([]string{"time", "log", "level", "message"}, []string{"TIMESTAMP", "VARCHAR", "VARCHAR", "VARCHAR"},
				[]any{"2026-12-10 10:00:00.1", "shop", "ERROR", "2026-12-10T10:00:00.100Z\t00000000-0000-4000-8000-000000000001\tERROR\tboom\x1b[2J\n  at x.js:1\n"},
				[]any{"2026-12-10 10:00:00.2", "shop", nil, "END"})}},
	}
	var b strings.Builder
	if err := printTrace(&b, tr, 0, 2); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if strings.ContainsAny(got, "\x1b\a") || strings.Count(got, "\nThe request\n") != 1 {
		t.Errorf("a value acts on the terminal: %q", got)
	}
	for _, want := range []string{
		"Application Load Balancer, 2026-12-10 10:00:00 UTC\n  alb_logs, trace_id Root=1-x\n  client 203.0.113.7 (AWS us-east-1; a Tor exit)\n",
		"\n  ! It says it is Google,", "\n  ! The client's address is on a known-bad list: a list.\n",
		"\n  no value: extra\n\n  curl 'https://a/'\n  # A note.\n",
		"\nThe same request in every log\nApplication Load Balancer, alb_logs: 1 entry\n┌", "\n  No other log has an entry with this ID.\n",
		"\nWhat the application logged: cloudwatch_logs, 2 lines\n  shop: ran 12.5ms, logged 2 errors, cold start 300ms, 64 of 128 MB used (request r1)\n  pay: timed out (request r2)\n",
		"\n  2026-12-10 10:00:00.1  ERROR  shop  boom", "\n        at x.js:1\n  2026-12-10 10:00:00.2  -      shop  END\n",
		"\nThis client around it: 203.0.113.7, 5 minutes either side, 3 requests\n┌", "│ NULL ", "\n  (the first 2)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "/c") {
		t.Error("more rows than --limit")
	}

	// Log lines alone; and logs with no IDs and nothing logged.
	b.Reset()
	if err := printTrace(&b, &engine.Trace{Table: "cloudwatch_logs", Title: "CloudWatch Logs", ID: "r1", IDName: "request_id", Time: "2026-12-10 10:00:00", Logs: tr.Logs}, 0, 0); err != nil {
		t.Fatal(err)
	}
	if got := b.String(); !strings.Contains(got, "These log lines name r1, but no request") || strings.Contains(got, "around it") || strings.Contains(got, "The request") {
		t.Errorf("log lines alone: %s", got)
	}
	b.Reset()
	tr.ID, tr.IDName, tr.Logs, tr.Related = "", "", &engine.TraceLogs{Table: "cloudwatch_logs"}, nil
	if err := printTrace(&b, tr, 60, 0); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"logs have no request ID", "This request has no ID to look for"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no IDs: no %q in %s", want, b.String())
		}
	}
	for l := range strings.SplitSeq(b.String(), "\n") {
		if strings.HasPrefix(l, "│") && len([]rune(l)) > 60 {
			t.Errorf("a table wider than the terminal: %s", l)
		}
	}
}
