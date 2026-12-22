package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestReportRequest(t *testing.T) {
	r, err := reportRequest(cli{})
	if err != nil || r.Last != 0 || r.From != "" || r.Markdown || r.Redact || len(r.Filter) != 0 || r.Compare != "" {
		t.Fatalf("defaults: %+v %v", r, err)
	}
	c := cli{replayLast: "7d", replayFilter: listFlag{"Path=/a=b", "source=prod"}, reportCompare: "Week", redact: true, reportAs: "MD",
		reportExplain: "2026-12-10T14:20Z/2026-12-10 14:35:00"}
	if r, err = reportRequest(c); err != nil || r.Last != 7*86400 || r.Filter["path"] != "/a=b" || r.Filter["source"] != "prod" ||
		r.Compare != "week" || !r.Redact || !r.Markdown || r.ExplainFrom != "2026-12-10T14:20:00Z" || r.ExplainTo != "2026-12-10T14:35:00Z" {
		t.Fatalf("flags: %+v %v", r, err)
	}
	// Times are the page's: in UTC, whatever zone they were given in.
	c = cli{replayFrom: "2026-12-10T14:00:00+02:00", replayTo: "2026-12-10T15:00Z", reportCompare: "2026-12-01T00:00Z", replayOut: "ticket.md"}
	if r, err = reportRequest(c); err != nil || r.From != "2026-12-10T12:00:00Z" || r.To != "2026-12-10T15:00:00Z" || r.Compare != "2026-12-01T00:00:00Z" || !r.Markdown {
		t.Fatalf("from/to: %+v %v", r, err)
	}
	if r, err = reportRequest(cli{replayLast: "all", replayOut: "x.md", reportAs: "html"}); err != nil || r.Last != -1 || r.Markdown {
		t.Fatalf("all: %+v %v", r, err)
	}
}

func TestCheckReport(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]cli{
		"none":        {},
		"file":        {replayOut: "x.html"},
		"stdout":      {replayOut: "-", tablesOnly: "alb_logs"},
		"folder":      {replayOut: dir, tablesOnly: "all"},
		"new folder":  {replayOut: filepath.Join(dir, "new") + "/", tablesOnly: "alb_logs,waf_logs"},
		"same folder": {tablesOnly: "alb_logs,waf_logs"},
		"redacted":    {redact: true},
	} {
		c.report, c.athenaPrice = true, 5
		if err := checkReport(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := checkRedactAndCost(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]cli{
		"follow":          {follow: true},
		"alert":           {alerts: alertFlags{engine.AlertRule{}}},
		"digest":          {digest: "09:00"},
		"both ranges":     {replayLast: "1h", replayFrom: "2026-12-10T14:00Z", replayTo: "2026-12-10T15:00Z"},
		"from only":       {replayFrom: "2026-12-10T14:00Z"},
		"no time":         {replayFrom: "noon", replayTo: "2026-12-10T15:00Z"},
		"no last":         {replayLast: "soon"},
		"short last":      {replayLast: "1s"},
		"filter":          {replayFilter: listFlag{"colour=red"}},
		"compare":         {reportCompare: "month"},
		"explain a time":  {reportExplain: "2026-12-10T14:20Z"},
		"explain back":    {reportExplain: "2026-12-10T14:20Z/2026-12-10T14:00Z"},
		"as":              {reportAs: "pdf"},
		"two in one file": {replayOut: "x.html", tablesOnly: "alb_logs,waf_logs"},
		"two on stdout":   {replayOut: "-", tablesOnly: "all"},
	} {
		c.report = true
		if err := checkReport(c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if checkTeam(cli{report: true, teamAddr: ":8643"}) == nil || checkAsk(cli{report: true, ask: true}) == nil {
		t.Error("--team or --ask taken with report")
	}
}

// stdout is what f prints on it.
func stdout(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = was }()
	got := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); got <- b }()
	err = f()
	w.Close()
	return string(<-got), err
}

// TestReportCommand runs local-athena report over sample logs.
func TestReportCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 500, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	report := func(args ...string) (string, error) {
		return stdout(t, func() error { return runMain(append([]string{dir, "--cache-dir", cache}, args...), "report") })
	}
	out := filepath.Join(t.TempDir(), "reports")
	names, err := report("--last", "2h", "--out", out+"/", "--tables", "ALB_LOGS")
	if err != nil {
		t.Fatal(err)
	}
	file := strings.TrimSpace(names)
	if filepath.Dir(file) != out || !strings.HasPrefix(filepath.Base(file), "incident-alb_logs-") || !strings.HasSuffix(file, ".html") {
		t.Errorf("the file: %q", names)
	}
	// The source is shown with forward slashes, on Windows too.
	b, err := os.ReadFile(file)
	if err != nil || !bytes.HasPrefix(bytes.ToLower(b), []byte("<!doctype html>")) || !bytes.Contains(b, []byte(filepath.ToSlash(dir))) {
		t.Errorf("not the report: %v %.80q", err, b)
	}
	if fi, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("its mode: %v %v", fi.Mode(), err)
	}
	text, err := report("--last", "2h", "--out", "-", "--as", "md", "--redact")
	if err != nil || !strings.HasPrefix(text, "# Incident report: ") || strings.Contains(text, t.Name()) { // a part of dir, however it is written
		t.Errorf("redacted Markdown on stdout: %v %.200q", err, text)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--tables", "nosuch"}, "no dashboard for nosuch (those here: alb_logs"},
		{[]string{"--filter", "latency=abc", "--tables", "alb_logs"}, "alb_logs: response-time filter"},
		{[]string{"--out", filepath.Join(file, "x.html")}, "x.html"},
	} {
		if _, err := report(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}
