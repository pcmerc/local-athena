package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

// blockLogs has 40 days of ALB logs: a visitor each day, one who attacked on
// the first, and on the last day two who attack, one of them of this network.
func blockLogs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "a.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	end := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	line := func(at time.Time, ip, path string, status int) {
		fmt.Fprintf(gz, "https %s app/lb-a/1 %s:41000 10.0.0.1:80 0.001 0.010 0.000 %[4]d %[4]d 10 100 \"GET https://shop.example.com:443%[3]s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
			at.Format("2006-01-02T15:04:05.000000Z"), ip, path, status)
	}
	attack := func(at time.Time, ip string) {
		for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/files/Zelda_Quimby.bak"} {
			line(at.Add(time.Duration(i)*time.Second), ip, p, 404)
		}
	}
	for n := 40; n >= 0; n-- {
		line(end.AddDate(0, 0, -n), "192.0.2.200", "/login", 200)
	}
	attack(end.AddDate(0, 0, -39), "198.51.100.7")
	attack(end, "203.0.113.60")
	attack(end, "10.1.2.3")
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return dir
}

func TestBlockCommand(t *testing.T) {
	logs, cache := blockLogs(t), t.TempDir()
	run := func(args ...string) (out, said string, err error) {
		t.Helper()
		said = stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), "block") })
		})
		// The evidence has the paths, as the logs do: only there.
		if !slices.Contains(args, "json") && strings.Contains(out+said, "Quimby") {
			t.Errorf("%v: a file's name is printed\n%s\n%s", args, out, said)
		}
		return out, said, err
	}
	has := func(what, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in\n%s", what, w, got)
			}
		}
	}

	// The suspicious clients: the addresses alone on stdout.
	out, said, err := run()
	if err != nil || out != "203.0.113.60/32\n" {
		t.Errorf("printed: %v\n%s", err, out)
	}
	has("printed", said, "1 of the 2 suspicious clients in alb_logs, 2026-12-14 10:00 to 2026-12-15 10:00 UTC can be blocked.\nLeft out: 1.\n  10.1.2.3: a private address",
		"leads, not verdicts", "--out FOLDER writes the files: local-athena-suspects.csv, local-athena-blocklist-ipv4.json, local-athena-blocklist.sh.")

	// The files, which only this user can read.
	blocks := filepath.Join(t.TempDir(), "new", "blocks")
	if out, said, err = run("--out", blocks, "--last", "all"); err != nil || out != filepath.Join(blocks, "local-athena-suspects.csv")+"\n"+filepath.Join(blocks, "local-athena-blocklist-ipv4.json")+"\n"+filepath.Join(blocks, "local-athena-blocklist.sh")+"\n" {
		t.Errorf("written: %v\n%s", err, out)
	}
	has("written", said, "Nothing is changed in AWS yet.", "    aws wafv2 create-ip-set --cli-input-json file://local-athena-blocklist-ipv4.json\n", "    sh local-athena-blocklist.sh IP_SET_NAME IP_SET_ID REGIONAL\n", "- The IP set JSON is for load balancers")
	b, err := os.ReadFile(filepath.Join(blocks, "local-athena-blocklist-ipv4.json"))
	if err != nil {
		t.Fatal(err)
	}
	has("the IP set", string(b), `"203.0.113.60/32"`, `"198.51.100.7/32"`)
	for p, want := range map[string]os.FileMode{blocks: 0o700, filepath.Join(blocks, "local-athena-suspects.csv"): 0o600} {
		if fi, err := os.Stat(p); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	// With nobody, no file is written, and what is there stays.
	if out, said, err = run("--out", blocks, "--filter", "path=/login"); err != nil || out != "" || !strings.HasPrefix(said[strings.LastIndex(said, "There"):], "There are no suspicious clients in alb_logs, ") {
		t.Errorf("nobody: %v\n%s\n%s", err, out, said)
	}
	// Files from before are told of when they aren't written again.
	old := filepath.Join(blocks, "local-athena-blocklist-ipv6.json")
	if err := os.WriteFile(old, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, said, err = run("--out", blocks); err != nil || !strings.Contains(said, "note: from an earlier run, and not for these addresses: local-athena-blocklist-ipv6.json\n") {
		t.Errorf("an old file: %v\n%s", err, said)
	}

	var list engine.Blocklist
	if out, _, err = run("--format", "json"); err != nil || json.Unmarshal([]byte(out), &list) != nil || len(list.IPv4) != 1 || len(list.Files) != 3 || len(list.Skipped) != 1 {
		t.Errorf("json: %v\n%s", err, out)
	}

	// A limit for a page.
	if out, said, err = run("--rate-limit", "/login", "--last", "all", "--requests", "25", "--window", "2m"); err != nil || !json.Valid([]byte(out)) {
		t.Errorf("a limit: %v\n%s", err, out)
	}
	has("a limit", out, `"Limit": 25`, `"EvaluationWindowSec": 120`, `"SearchString": "/login"`, `"Count": {}`)
	has("a limit", said, "25 requests in 2 minutes from one address, as asked, for /login (41 requests in alb_logs, ", "  normal: all others    1 address, 41 requests, the busiest 1 in that time; it would have caught 0 of them, 0 requests\n",
		"- Too few normal visitors", "\n1. In the AWS console, open the web ACL of the load balancer app/lb-a/1, add")
	if _, said, err = run("--rate-limit", "/.env", "--last", "all"); err != nil || !strings.Contains(said, "100 requests in 5 minutes from one address, only a start, as nobody normal asked for this page, for /.env (") {
		t.Errorf("a limit with nothing to go by: %v\n%s", err, said)
	}
	if out, said, err = run("--rate-limit", "/login", "--out", blocks); err != nil || out != filepath.Join(blocks, "local-athena-rate-rule.json")+"\n" {
		t.Errorf("a limit, written: %v\n%s\n%s", err, out, said)
	}

	// Whom to take off again.
	set := filepath.Join(t.TempDir(), "set.json")
	if err := os.WriteFile(set, []byte(`{"IPSet": {"Addresses": ["203.0.113.60/32", "198.51.100.7/32", "198.51.100.99/32"]}, "LockToken": "x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, said, err = run("--unblock", set); err != nil || out != "198.51.100.99/32\n198.51.100.7/32\n" {
		t.Errorf("quiet: %v\n%s", err, out)
	}
	has("quiet", said, "2 of the 3 addresses on the list weren't seen in the 30 days up to 2026-12-15 10:00 UTC, and can come off.\n", "can come back", "--out FOLDER writes the files: local-athena-unblock.csv, local-athena-unblock.sh.")
	if out, said, err = run("--unblock", set, "--out", blocks, "--days", "20"); err != nil || out != filepath.Join(blocks, "local-athena-unblock.csv")+"\n"+filepath.Join(blocks, "local-athena-unblock.sh")+"\n" || !strings.Contains(said, "    sh local-athena-unblock.sh IP_SET_NAME IP_SET_ID REGIONAL\n") {
		t.Errorf("quiet, written: %v\n%s\n%s", err, out, said)
	}

	// Those reported that attacked again; not told while the notes are
	// encrypted.
	events := filepath.Join(cache, "events", sourcesKey([]string{logs})+".json")
	if err := os.MkdirAll(filepath.Dir(events), 0o700); err != nil {
		t.Fatal(err)
	}
	notes := `{"events":[{"id":"a1","time":"2026-12-08T09:00:00Z","label":"Abuse report","reported":"203.0.113.60 198.51.100.7","reported_to":"abuse@example.net"}]}`
	if err := os.WriteFile(events, []byte(notes), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, said, err = run("--reported"); err != nil || out != "203.0.113.60/32\n" || !strings.Contains(said, "There is one reported address that attacked again since: it can be blocked by address.\n") {
		t.Errorf("reported: %v\n%s\n%s", err, out, said)
	}
	if b, err := os.ReadFile(events); err != nil || string(b) != notes {
		t.Errorf("the notes were changed: %v\n%s", err, b)
	}
	for ext, args := range map[string][]string{".sealed": {"--reported"}, ".closed.sealed": nil} {
		p := strings.TrimSuffix(events, ".json") + ext
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, _, err = run(args...); err == nil || out != "" || !strings.Contains(err.Error(), "--encrypt-cache") {
			t.Errorf("%s: %v\n%s", ext, err, out)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}

	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("203.0.113.60\n", maxBlockListFile/13+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--scanners"}, "there are none here"},
		{[]string{"--bots"}, "there are none here"},
		{[]string{"--bots", "--scanners"}, "--scanners and --bots make different things"},
		{[]string{"--tables", "waf_logs"}, "--tables waf_logs"},
		{[]string{"--tables", "alb_logs,waf_logs"}, "give one"},
		{[]string{"--rate-limit", "login"}, "such as /login, or auto"},
		{[]string{"--rate-limit", "/login", "--window", "3m"}, "--window"},
		{[]string{"--rate-limit", "/login", "--requests", "5"}, "limit of 10"},
		{[]string{"--rate-limit", "/login", "--by", "country"}, "--by"},
		{[]string{"--rate-limit", "/login", "--by", "fingerprint"}, "pick the WAF table"},
		{[]string{"--requests", "50"}, "--rate-limit"},
		{[]string{"--days", "10"}, "--unblock"},
		{[]string{"--unblock", set, "--days", "0"}, "--days"},
		{[]string{"--unblock", set, "--days", "60"}, "go back 40 days"},
		{[]string{"--unblock", set, "--last", "7d"}, "all of the logs"},
		{[]string{"--unblock", filepath.Join(logs, "nope")}, "--unblock"},
		{[]string{"--unblock", big}, "over 1 MB"},
		{[]string{"--reported", "--filter", "path=/"}, "all of the logs"},
		{[]string{"--from", "2026-12-10T10:00Z"}, "go together"},
		{[]string{"--filter", "nope=1"}, "is not a filter"},
		{[]string{"--out", set}, "is a file"},
		{[]string{"--out", "-"}, "--out"},
		{[]string{"--out", blocks, "--format", "json"}, "--out"},
		{[]string{"--format", "csv"}, "--format"},
		{[]string{"--redact"}, "--redact"},
		{[]string{"--follow"}, "--follow"},
	} {
		if out, _, err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) || out != "" {
			t.Errorf("%v: %v, want %q\n%s", c.args, err, c.want, out)
		}
	}
}

// The logs that aren't of web servers: port scanners, and bots by their TLS
// fingerprint.
func TestBlockNetwork(t *testing.T) {
	logs, cache := t.TempDir(), t.TempDir()
	for _, f := range []string{"vpc", "waf"} {
		if _, err := sample.Write(filepath.Join(logs, f), sample.Options{Format: f, Days: 2, Rows: 6000, Seed: 7, FilesPerDay: 4, Scanners: true}); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (out, said string, err error) {
		t.Helper()
		said = stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), "block") })
		})
		return out, said, err
	}
	if _, _, err := run(); err == nil || !strings.HasSuffix(err.Error(), "there are none here; for the port scanners in vpc_flow_logs: --scanners") {
		t.Errorf("no web logs: %v", err)
	}
	dir := t.TempDir()
	out, said, err := run("--scanners", "--out", dir)
	if err != nil || strings.Count(out, "\n") != 4 || !strings.Contains(said, "    sh local-athena-acl.sh NETWORK_ACL_ID\n") || !strings.Contains(said, "find out why it scans") || strings.Contains(said, "wafv2") {
		t.Errorf("scanners: %v\n%s\n%s", err, out, said)
	}
	out, said, err = run("--bots")
	if err != nil || !json.Valid([]byte(out)) || !strings.Contains(out, "JA4Fingerprint") || !strings.Contains(said, "  changes address; ") || !strings.Contains(said, "\n3. If nobody you want is among them, change its action from Count to Block") {
		t.Errorf("bots: %v\n%s\n%s", err, out, said)
	}
	if t.Failed() {
		return
	}
	print := strings.Split(strings.Split(out, `"SearchString": "`)[1], `"`)[0]
	if out, _, err = run("--fingerprint", print); err != nil || strings.Count(out, "SearchString") != 1 || !strings.Contains(out, print) {
		t.Errorf("one of them: %v\n%s", err, out)
	}
	if out, _, err = run("--fingerprint", "t13d1516h2_8daaf6152771_000000000000"); err == nil || out != "" || !strings.Contains(err.Error(), "no request in this range has it") {
		t.Errorf("one that isn't there: %v\n%s", err, out)
	}
	if out, said, err = run("--rate-limit", "auto", "--by", "fingerprint"); err != nil || !strings.Contains(out, `"RateBasedStatement"`) || !strings.Contains(said, "from everybody with one JA4 fingerprint, worked out from the logs, for /") {
		t.Errorf("a limit by fingerprint: %v\n%s\n%s", err, out, said)
	}
}

func TestReadBlockList(t *testing.T) {
	if got, err := readBlockList("-", strings.NewReader("203.0.113.60\n")); err != nil || got != "203.0.113.60\n" {
		t.Errorf("stdin: %q %v", got, err)
	}
	if _, err := readBlockList("-", strings.NewReader("An error occurred (AccessDenied)")); err == nil || !strings.Contains(err.Error(), "give the block list") {
		t.Errorf("no list: %v", err)
	}
}
