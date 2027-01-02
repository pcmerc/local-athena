package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestCheckOpened(t *testing.T) {
	typed := func(s string) *os.File {
		t.Helper()
		f := filepath.Join(t.TempDir(), "in")
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close() })
		return in
	}
	for name, c := range map[string]struct {
		c    cli
		in   string
		path string
	}{
		"a path":       {c: cli{recordPath: " /patients/17 "}, path: "/patients/17"},
		"asked for":    {in: "/patients/17\r\nmore\n", path: "/patients/17"},
		"from a file":  {c: cli{recordPath: "-"}, in: "/patients/Zelda Quimby", path: "/patients/Zelda Quimby"},
		"a user":       {c: cli{recordUser: "ana.lopez", replayLast: "7d"}},
		"all under it": {c: cli{recordPath: "/patients/17/*", replayLast: "7d", tablesOnly: "ALB_logs"}, path: "/patients/17/*"},
		"a range":      {c: cli{recordPath: "/a", replayFrom: "2026-12-10T14:00Z"}, path: "/a"},
		"as csv":       {c: cli{recordPath: "/a", format: "csv", replayLast: "all"}, path: "/a"},
	} {
		c.c.opened = true
		if c.c.format == "" {
			c.c.format = "table"
		}
		if err := checkOpened(&c.c, typed(c.in)); err != nil || c.c.recordPath != c.path {
			t.Errorf("%s: %q, %v", name, c.c.recordPath, err)
		}
	}
	for name, c := range map[string]cli{
		"nothing":       {},
		"a pattern":     {recordPath: "/quimby/{hidden}"},
		"both":          {recordPath: "/quimby", recordUser: "ana.lopez"},
		"no user":       {recordUser: " "},
		"everything":    {recordPath: "/*"},
		"not a time":    {recordPath: "/quimby", replayFrom: "noon"},
		"not a length":  {recordPath: "/quimby", replayLast: "long"},
		"two ranges":    {recordPath: "/quimby", replayLast: "1d", replayTo: "2026-12-10T14:00Z"},
		"two tables":    {recordPath: "/quimby", tablesOnly: "alb_logs,s3_access_logs"},
		"tsv":           {recordPath: "/quimby", format: "tsv"},
		"follow":        {recordPath: "/quimby", follow: true},
		"-e":            {recordPath: "/quimby", execute: "SELECT 1"},
		"alerts":        {recordPath: "/quimby", alerts: alertFlags{engine.AlertRule{}}},
		"notifications": {recordPath: "/quimby", notify: listFlag{"https://hooks.example.com/x"}},
	} {
		c.opened = true
		if c.format == "" {
			c.format = "table"
		}
		if err := checkOpened(&c, typed("")); err == nil || strings.Contains(err.Error(), "quimby") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if checkTeam(cli{opened: true, teamAddr: ":8643"}) == nil || checkAsk(cli{opened: true, ask: true}) == nil {
		t.Error("--team or --ask taken with opened")
	}
	if checkRedactAndCost(cli{opened: true, redact: true, athenaPrice: 5}) != nil {
		t.Error("--redact not taken with opened")
	}
}

// TestOpenedCommand runs local-athena opened over a few lines of logs.
func TestOpenedCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	gz := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(s))
		_ = z.Close()
		return b.Bytes()
	}
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	var alb, app []string
	for i, path := range []string{"/patients/Zelda_Quimby", "/patients/18", "/patients/Zelda_Quimby/labs"} {
		alb = append(alb, fmt.Sprintf(`https 2026-12-10T10:0%d:00.000000Z app/web/1 203.0.113.5:1000 10.0.0.1:80 0.001 0.020 0.000 200 200 10 500 "GET https://ex.com:443%s HTTP/1.1" "%s" - - arn:tg`, 2+i, path, chrome))
	}
	app = append(app, fmt.Sprintf(`{"timestamp":1796896800000,"ingestionTime":1796896800100,"logGroup":"/app/web","logStream":"a","id":"1","message":"User:sam\tIP Address: 203.0.113.5\t%s"}`, chrome))
	for name, lines := range map[string][]string{"alb/a.log.gz": alb, "cloudwatch/2026/12/10/20261210T10_p1_000001.cw-cloudwatch.gz": app} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, gz(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hide := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(hide, []byte("/patients/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		text, err := stdout(t, func() error {
			return runMain(append([]string{dir, "--cache-dir", filepath.Join(cache, strconv.FormatBool(slices.Contains(args, hide)))}, args...), "opened")
		})
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return text
	}
	for _, more := range [][]string{nil, {"--hide-paths", hide}} {
		text := run(append([]string{"--path", "/patients/Zelda_Quimby"}, more...)...)
		for _, want := range []string{"1 user, at 1 address, asked for it in 1 request.", "sam", "203.0.113.5", "Chrome on Windows", "likely", "not who did"} {
			if !strings.Contains(text, want) {
				t.Errorf("%v: no %q in\n%s", more, want, text)
			}
		}
		if strings.Contains(text, "Zelda") || strings.Contains(text, "{hidden}") != (more != nil) {
			t.Errorf("%v:\n%s", more, text)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(run("--path", "/patients/Zelda_Quimby/*", "--format", "csv"))).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][2] != "sam" || len(rows[0]) != len(rows[1]) {
		t.Errorf("csv: %q, %v", rows, err)
	}
	var v engine.RecordView
	if err := json.Unmarshal([]byte(run("--path", "/patients/18", "--format", "json", "--redact")), &v); err != nil || v.Requests != 1 || v.Opens[0].User == "sam" || v.Opens[0].Client == "203.0.113.5" {
		t.Errorf("json, redacted: %+v, %v", v, err)
	}

	// The other way around: what a user opened. The paths are what it is about.
	text := run("--user", "SAM")
	for _, want := range []string{"User sam: 1 record in 1 request.", "/patients/18", "203.0.113.5", "likely", "what they may have opened"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if text := run("--user", "sam", "--hide-paths", hide); !strings.Contains(text, "3 records in 3 requests.") || strings.Count(text, "/patients/{hidden}") != 3 || strings.Contains(text, "Zelda") {
		t.Errorf("hidden:\n%s", text)
	}
	// An alert has a label in place of the name.
	label := regexp.MustCompile(`user-[0-9a-f]{8}`).FindString(run("--user", "sam", "--redact"))
	if text := run("--user", label); label == "" || !strings.Contains(text, "User sam: 1 record in 1 request.") || !strings.Contains(text, "/patients/18") {
		t.Errorf("by the label %q:\n%s", label, text)
	}
	if text := run("--user", "sam", "--redact", "--format", "csv"); strings.Contains(text, "sam") || strings.Contains(text, "203.0.113.5") || strings.Contains(text, "/18") || !strings.Contains(text, "/patients/{n}") {
		t.Errorf("csv, redacted:\n%s", text)
	}
}
