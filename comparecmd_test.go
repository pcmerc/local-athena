package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestCompareRequest(t *testing.T) {
	r, err := compareRequest(cli{compareAt: "2026-12-10T14:05:00+02:00", compareWindow: "2h", replayFilter: listFlag{"path=/a", "rule=x"}, redact: true})
	if err != nil || r.At != "2026-12-10T12:05:00Z" || r.Window != 120 || r.Filter.Path != "/a" || r.Filter.Rule != "x" || !r.Redact {
		t.Errorf("%+v %v", r, err)
	}
	if err := checkCompare(cli{compare: true, format: "json", compareAt: "2026-12-10T14:05Z"}); err != nil {
		t.Error(err)
	}
	for name, c := range map[string]cli{
		"no time":     {},
		"not a time":  {compareAt: "noon"},
		"window":      {compareAt: "2026-12-10T14:05Z", compareWindow: "soon"},
		"too short":   {compareAt: "2026-12-10T14:05Z", compareWindow: "1m"},
		"too long":    {compareAt: "2026-12-10T14:05Z", compareWindow: "2d"},
		"no filter":   {compareAt: "2026-12-10T14:05Z", replayFilter: listFlag{"colour=red"}},
		"csv":         {compareAt: "2026-12-10T14:05Z", format: "csv"},
		"follow":      {compareAt: "2026-12-10T14:05Z", follow: true},
		"an alert":    {compareAt: "2026-12-10T14:05Z", alerts: alertFlags{engine.AlertRule{}}},
		"destination": {compareAt: "2026-12-10T14:05Z", notify: listFlag{"https://hooks.example.com/x"}},
	} {
		c.compare = true
		if c.format == "" {
			c.format = "table"
		}
		if checkCompare(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if checkRedactAndCost(cli{compare: true, redact: true, athenaPrice: 5}) != nil || checkTeam(cli{compare: true, teamAddr: ":8643"}) == nil {
		t.Error("--redact not taken with compare, or --team taken")
	}

	// The report's flags for the same.
	if r, err := reportRequest(cli{compareAt: "2026-12-10T14:05Z", compareWindow: "45m"}); err != nil || r.Around != "2026-12-10T14:05:00Z" || r.Window != 45 {
		t.Errorf("report: %+v %v", r, err)
	}
	for _, c := range []cli{{compareAt: "noon"}, {compareWindow: "45m"}, {compareAt: "2026-12-10T14:05Z", compareWindow: "x"}} {
		if _, err := reportRequest(c); err == nil {
			t.Errorf("report: %q %q taken", c.compareAt, c.compareWindow)
		}
	}
}

// TestCompareCommand runs local-athena compare over an hour of requests
// that starts to fail half way, beside logs that end before that.
func TestCompareCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var web strings.Builder
	for i := range 240 {
		status := 200
		if i >= 120 && i%3 == 0 {
			status = 502
		}
		fmt.Fprintf(&web, "203.0.113.%d - - [%s] \"GET /pay HTTP/1.1\" %d 12 \"-\" \"app/1\"\n", i%4+1, at.Add(time.Duration(i)*15*time.Second).Format("02/Jan/2006:15:04:05 -0700"), status)
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(web.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	vpc := "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n"
	for i := range 60 {
		s := at.Add(time.Duration(i-90) * time.Minute).Unix()
		vpc += fmt.Sprintf("2 123456789012 eni-1 203.0.113.9 10.0.0.1 1234 443 6 1 40 %d %d ACCEPT OK\n", s, s+10)
	}
	if err := os.WriteFile(filepath.Join(dir, "123456789012_vpcflowlogs_us-east-1_fl-1_20261210T0800Z_a.log"), []byte(vpc), 0o600); err != nil {
		t.Fatal(err)
	}
	compare := func(args ...string) (string, error) {
		return stdout(t, func() error {
			return runOrTwo(append([]string{dir, "--cache-dir", cache, "--at", "2026-12-10T10:30Z"}, args...), "compare")
		})
	}
	code := func(err error) int {
		var ce codeError
		if errors.As(err, &ce) {
			return ce.code
		}
		if err != nil {
			return -1
		}
		return 0
	}
	out, err := compare()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"web_logs, 30 minutes either side of 2026-12-10 10:30:00 UTC\nWorse after: more 5xx errors\n", "0.0% of requests before (0 of 120), 33.3% after (40 of 120).",
		"Before          After\n", "10:00 to 10:30  10:30 to ", "0.00% (0)       33.33% (40)", "Paths, the most extra 5xx first", "/pay"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// Worse is status 1 when asked for; logs it can't compare don't hide it.
	if out, err = compare("--tables", "all", "--exit-code"); code(err) != 1 || !strings.Contains(out, "Worse after") || strings.Contains(out, "vpc_flow_logs") {
		t.Errorf("all, with --exit-code: %v\n%s", err, out)
	}
	if _, err = compare("--tables", "web_logs", "--exit-code", "--filter", "client_ip=192.0.2.1"); code(err) != 0 {
		t.Errorf("too few to tell, with --exit-code: %v", err)
	}
	for _, args := range [][]string{{"--tables", "vpc_flow_logs"}, {"--tables", "nosuch"}, {"--window", "1m"}, {"--at", "2020-01-01T00:00Z"}} {
		if _, err := compare(args...); code(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	var got struct {
		Comparisons []engine.DeployComparison `json:"comparisons"`
	}
	if out, err = compare("--format", "json", "--redact", "--window", "10m"); err != nil || json.Unmarshal([]byte(out), &got) != nil || len(got.Comparisons) != 1 {
		t.Fatalf("JSON: %v %.300s", err, out)
	}
	if c := got.Comparisons[0]; c.Table != "web_logs" || c.Window != 10 || c.Verdict != "unknown" || c.Paths == nil || c.Paths.SQL != "" || strings.Contains(out, "203.0.113.") {
		t.Errorf("redacted JSON: %+v", c)
	}
	// And in a report.
	out, err = stdout(t, func() error {
		return runMain([]string{dir, "--cache-dir", cache, "--tables", "web_logs", "--before-after", "2026-12-10T10:30Z", "--as", "md", "--out", "-"}, "report")
	})
	if err != nil || !strings.Contains(out, "## Before and after 2026-12-10 10:30 UTC\n\n30 min either side.") || !strings.Contains(out, "**Worse after: more 5xx errors**\n\n- 5xx errors: ") ||
		!regexp.MustCompile(`(?m)^\| 5xx \| 0% \(0\) \| 33.3% \(40\) \|$`).MatchString(out) || !strings.Contains(out, "## Before and after: paths\n") {
		t.Errorf("the report: %v\n%.3000s", err, out)
	}
}
