package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

func TestDigestDay(t *testing.T) {
	now := time.Date(2026, 12, 19, 8, 30, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2026-12-15":               "2026-12-15T00:00:00Z 2026-12-16T00:00:00Z",
		" 2026-12-15  UTC ":        "2026-12-15T00:00:00Z 2026-12-16T00:00:00Z",
		"2026-12-15 Europe/Berlin": "2026-12-15T00:00:00+01:00 2026-12-16T00:00:00+01:00",
		"yesterday":                "2026-12-18T00:00:00Z 2026-12-19T00:00:00Z",
		"Yesterday Asia/Tokyo":     "2026-12-18T00:00:00+09:00 2026-12-19T00:00:00+09:00",
		"2026-12-19 Asia/Kolkata":  "",                                                    // half over there
		"2026-03-29 Europe/Berlin": "2026-03-29T00:00:00+01:00 2026-03-30T00:00:00+02:00", // 23 hours
		"2026-10-25 Europe/Berlin": "2026-10-25T00:00:00+02:00 2026-10-26T00:00:00+01:00", // 25 hours
		"2026-12-31":               "",
		"today":                    "",
		"2026-02-30":               "",
		"15.12.2026":               "",
		"0001-01-01":               "",
		"9999-12-31":               "",
		"noon":                     "",
		"2026-12-15 Mars/Base":     "",
		"2026-12-15 /etc/passwd":   "",
		"2026-12-15 ../../x":       "",
		"2026-12-15 UTC extra":     "",
	} {
		from, to, err := parseDigestDay(in, now)
		if want == "" {
			if err == nil || !from.IsZero() || !to.IsZero() {
				t.Errorf("%q: taken, as %s to %s", in, from, to)
			}
			continue
		}
		if got := from.Format(time.RFC3339) + " " + to.Format(time.RFC3339); err != nil || got != want {
			t.Errorf("%q: %s %v, want %s", in, got, err, want)
		}
	}
	if from, to, err := parseDigestDay(" ", now); err != nil || !from.IsZero() || !to.IsZero() {
		t.Errorf("none: %s %s %v", from, to, err)
	}
}

func TestCheckDigest(t *testing.T) {
	if err := checkDigest(cli{digestNow: true, format: "json", digestDay: "2026-12-10"}); err != nil {
		t.Error(err)
	}
	for name, c := range map[string]cli{
		"csv":         {format: "csv"},
		"follow":      {follow: true},
		"-e":          {execute: "SELECT 1"},
		"repl":        {repl: true},
		"--digest":    {digest: "09:00"},
		"an alert":    {alerts: alertFlags{engine.AlertRule{}}},
		"destination": {notify: listFlag{"https://hooks.example.com/x"}},
		"a bad day":   {digestDay: "noon"},
	} {
		c.digestNow = true
		if c.format == "" {
			c.format = "table"
		}
		if checkDigest(c) == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := checkRedactAndCost(cli{digestNow: true, redact: true, athenaPrice: 5}); err != nil {
		t.Errorf("--redact: %v", err)
	}
	if checkTeam(cli{digestNow: true, teamAddr: ":8643"}) == nil || checkAsk(cli{digestNow: true, ask: true}) == nil {
		t.Error("--team or --ask taken")
	}
	if _, err := notifyTargets(cli{digestNow: true, notify: listFlag{"https://hooks.example.com/x"}}, os.Getenv); err != errDigestSends {
		t.Errorf("--notify: %v", err)
	}
	have := []string{"alb_logs", "waf_logs"}
	for in, want := range map[string]string{"": "alb_logs,waf_logs", "all": "alb_logs,waf_logs", "WAF_logs": "waf_logs", "waf_logs, alb_logs": "waf_logs,alb_logs"} {
		if got, err := digestTablesFor(have, cli{tablesOnly: in}); err != nil || strings.Join(got, ",") != want {
			t.Errorf("--tables %q: %v %v", in, got, err)
		}
	}
	if _, err := digestTablesFor(have, cli{tablesOnly: "x\x1b[2J"}); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("--tables: %v", err)
	}
	if _, err := digestTablesFor(nil, cli{}); err == nil {
		t.Error("no tables: no error")
	}
}

// TestDigestCommand runs local-athena digest over two days of requests,
// beside flow logs that end on the first of them.
func TestDigestCommand(t *testing.T) {
	dir, cache := t.TempDir(), t.TempDir()
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	var web strings.Builder
	line := func(at time.Time, path string, status int) {
		fmt.Fprintf(&web, "203.0.113.7 - - [%s] \"GET %s HTTP/1.1\" %d 12 \"-\" \"app/1\"\n", at.Format("02/Jan/2006:15:04:05 -0700"), path, status)
	}
	for i := range 48 {
		status := 200
		if i >= 24 && i%4 == 0 {
			status = 502
		}
		line(day.Add(time.Duration(i)*time.Hour+30*time.Minute), "/pay", status)
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(web.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	vpc := "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n"
	for i := range 12 {
		s := day.Add(time.Duration(i) * time.Hour).Unix()
		vpc += fmt.Sprintf("2 123456789012 eni-1 203.0.113.9 10.0.0.1 1234 443 6 1 40 %d %d ACCEPT OK\n", s, s+10)
	}
	if err := os.WriteFile(filepath.Join(dir, "123456789012_vpcflowlogs_us-east-1_fl-1_20261210T0800Z_a.log"), []byte(vpc), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := func(args ...string) (string, error) {
		return stdout(t, func() error {
			return runMain(append([]string{dir, "--cache-dir", cache}, args...), "digest")
		})
	}
	// The last 24 hours of the logs, its newest line and all.
	out, err := digest()
	if err != nil {
		t.Fatal(err)
	}
	want := `Digest, Thu 10 Dec 23:30 to Fri 11 Dec 23:30 UTC
web_logs: 24 requests (as many as the day before) · 5xx 25.0% (was 0.0%)
  Most 5xx: ` + "`/pay`" + ` 6
vpc_flow_logs: no logs in this period (the newest is from Thu 10 Dec 11:00 UTC)
`
	if out != want {
		t.Errorf("the last 24 hours:\n%s\nwant\n%s", out, want)
	}
	// A day, with how an objective stood when it was over, whatever came after.
	out, err = digest("--day", "2026-12-10", "--slo", "availability=99%")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "Digest, Thu 10 Dec 00:00 to Fri 11 Dec 00:00 UTC\nweb_logs: 24 requests") || !strings.Contains(out, "\nvpc_flow_logs: 12 flows") ||
		!strings.Contains(out, "\nObjective availability 99% on web_logs: 100% ") || strings.Contains(out, "lert") {
		t.Errorf("a day:\n%s", out)
	}
	if out, err = digest("--day", "2026-12-11", "--slo", "availability=99%", "--tables", "web_logs"); err != nil || !strings.Contains(out, "error budget spent") || strings.Contains(out, "vpc") {
		t.Errorf("the next day, of one table: %v\n%s", err, out)
	}
	var d struct {
		From   time.Time            `json:"from"`
		Tables []engine.DigestTable `json:"tables"`
		Alerts *[]any               `json:"alerts"`
	}
	if out, err = digest("--format", "json", "--day", "2026-12-11 Europe/Berlin"); err != nil || json.Unmarshal([]byte(out), &d) != nil || len(d.Tables) != 1 ||
		d.Tables[0].Requests != 24 || d.Alerts != nil || !d.From.Equal(day.Add(23*time.Hour)) {
		t.Errorf("JSON: %v\n%s", err, out)
	}
	// Redacted, to pass on (what that leaves out: TestRedactedDigest).
	args := []string{"--redact", "--day", "2026-12-11", "--slo", "/pay availability=99%"}
	if out, err = digest(args...); err != nil || !strings.HasPrefix(out, "Redacted digest, Fri 11 Dec 00:00") || !strings.Contains(out, "Objective /pay availability") || strings.Contains(out, "203.0.113") {
		t.Errorf("--redact: %v\n%s", err, out)
	}
	if out, err = digest(append(args, "--format", "json")...); err != nil || !strings.Contains(out, `"redacted": true`) || strings.Contains(out, "203.0.113") {
		t.Errorf("--redact, JSON: %v\n%s", err, out)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if err := runDigest(stopped, &web, e, cli{format: "table", digestDay: "2026-12-10"}); err == nil {
		t.Error("stopped: no error")
	}
	for _, args := range [][]string{{"--tables", "nosuch"}, {"--day", "soon"}, {"--alert", "5xx>1%"}, {"--notify", "https://hooks.example.com/x"}} {
		if out, err := digest(args...); err == nil || out != "" {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
}
