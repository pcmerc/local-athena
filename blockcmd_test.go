package main

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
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
		"leads, not verdicts", "--out FOLDER writes the files: local-athena-suspects.csv, local-athena-blocklist-ipv4.json, local-athena-blocklist.sh, local-athena-blocklist.tf.")

	// The files, which only this user can read.
	blocks := filepath.Join(t.TempDir(), "new", "blocks")
	if out, said, err = run("--out", blocks, "--last", "all"); err != nil || out != filepath.Join(blocks, "local-athena-suspects.csv")+"\n"+filepath.Join(blocks, "local-athena-blocklist-ipv4.json")+"\n"+filepath.Join(blocks, "local-athena-blocklist.sh")+"\n"+filepath.Join(blocks, "local-athena-blocklist.tf")+"\n" {
		t.Errorf("written: %v\n%s", err, out)
	}
	has("written", said, "Nothing is blocked or changed yet.", "    aws wafv2 create-ip-set --cli-input-json file://local-athena-blocklist-ipv4.json\n", "    sh local-athena-blocklist.sh IP_SET_NAME IP_SET_ID REGIONAL\n", "- The IP sets are for load balancers", "    terraform plan\n", "- With Terraform, use its file")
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
	if out, _, err = run("--format", "json"); err != nil || json.Unmarshal([]byte(out), &list) != nil || len(list.IPv4) != 1 || len(list.Files) != 4 || len(list.Skipped) != 1 {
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
	if out, said, err = run("--rate-limit", "/login", "--out", blocks); err != nil || out != filepath.Join(blocks, "local-athena-rate-rule.json")+"\n"+filepath.Join(blocks, "local-athena-rate-rule.tf.txt")+"\n" {
		t.Errorf("a limit, written: %v\n%s\n%s", err, out, said)
	}
	has("a limit, written", said, "The rule, for the JSON editor", "The same rule for Terraform, to paste into your aws_wafv2_web_acl:\n")
	// The same for what isn't AWS's: the file, and what to do with it.
	if out, said, err = run("--rate-limit", "/login", "--for", "nginx", "--window", "10s", "--out", blocks); err != nil || out != filepath.Join(blocks, "local-athena-rate-login-nginx.conf")+"\n" {
		t.Errorf("a limit for nginx: %v\n%s\n%s", err, out, said)
	}
	has("a limit for nginx", said, "10 requests in 10 seconds from one address, worked out from the logs, for /login (", "It only counts at first, and nothing is changed yet. In the folder with the file:\n",
		"    limit_req zone=local-athena-rate-login burst=9 nodelay;\n    limit_req_status 429;\n    limit_req_dry_run on;\n", "- These logs aren't nginx's own.")
	if strings.Contains(said, "AWS") {
		t.Errorf("a limit for nginx: AWS's words\n%s", said)
	}
	if out, said, err = run("--rate-limit", "/login", "--for", "Traefik"); err != nil || !strings.Contains(out, "\n      rateLimit:\n") {
		t.Errorf("a limit for Traefik: %v\n%s", err, out)
	}
	has("a limit for Traefik", said, "Nothing is changed yet. Traefik doesn't only count: it turns away from the start.")

	// For CloudFront's web ACL.
	if out, _, err = run("--scope", "cloudfront", "--format", "json"); err != nil || json.Unmarshal([]byte(out), &list) != nil || list.Scope != "CLOUDFRONT" || !strings.Contains(out, "create-ip-set --region us-east-1") {
		t.Errorf("for CloudFront: %v\n%s", err, out)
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

	// Who on it still gets through: these logs have no web ACL.
	if out, said, err = run("--check", set); err != nil || out != "203.0.113.60/32\n" {
		t.Errorf("a check: %v\n%s\n%s", err, out, said)
	}
	has("a check", said, "Of the 3 addresses on the list, 2026-12-14 10:00 to 2026-12-15 10:00 UTC: 1 still got through, 0 were stopped, 2 weren't seen.\n  203.0.113.60/32\n    alb_logs, app/lb-a/1: 4 let in, the last at 2026-12-15 10:00 UTC; 0 stopped\n",
		"What to look at:\n- AWS WAF only stops what comes to something its web ACL is associated with", "--out FOLDER writes the files: local-athena-block-check.csv.")
	if out, said, err = run("--check", set, "--last", "all", "--out", blocks); err != nil || out != filepath.Join(blocks, "local-athena-block-check.csv")+"\n" || !strings.Contains(said, ": 2 still got through, 0 were stopped, 1 wasn't seen.") || strings.Contains(said, "earlier run") {
		t.Errorf("a check, written: %v\n%s\n%s", err, out, said)
	}
	var check engine.BlockCheck
	if out, _, err = run("--check", set, "--from", "2026-12-10T00:00Z", "--to", "2026-12-14T00:00Z", "--format", "json"); err != nil || json.Unmarshal([]byte(out), &check) != nil || check.Unseen != 3 || check.From != "2026-12-10T00:00:00Z" {
		t.Errorf("a check, json: %v\n%s", err, out)
	}

	// For what isn't AWS's: the list, and then the same file checked, and
	// given back without who went quiet.
	proxy := filepath.Join(t.TempDir(), "nginx")
	ours := filepath.Join(proxy, "local-athena-blocklist-nginx.conf")
	if out, said, err = run("--for", "nginx", "--last", "all", "--out", proxy); err != nil || out != filepath.Join(proxy, "local-athena-suspects.csv")+"\n"+ours+"\n" {
		t.Errorf("for nginx: %v\n%s\n%s", err, out, said)
	}
	has("for nginx", said, "The block list for nginx, of 2 addresses:\n", "Nothing is blocked or changed yet.", "    include /etc/nginx/local-athena-blocklist-nginx.conf;\n", "    sudo nginx -t && sudo nginx -s reload\n", "- Behind a load balancer, nginx sees")
	if strings.Contains(said, "aws ") {
		t.Errorf("for nginx: AWS's steps\n%s", said)
	}
	if b, err = os.ReadFile(ours); err != nil || !strings.Contains(string(b), "\ndeny 203.0.113.60;\n") || !strings.Contains(string(b), "\ndeny 198.51.100.7;\n") {
		t.Errorf("for nginx: %v\n%s", err, b)
	}
	if out, said, err = run("--check", ours); err != nil || out != "203.0.113.60/32\n" {
		t.Errorf("nginx's, checked: %v\n%s\n%s", err, out, said)
	}
	has("nginx's, checked", said, "1 still got through", "a server behind this answered it, and not with 403", "What to look at:\n- nginx: is the file included")
	if out, said, err = run("--unblock", ours, "--out", proxy); err != nil || !strings.Contains(out, "local-athena-unblock-nginx.conf\n") {
		t.Errorf("nginx's, quiet: %v\n%s\n%s", err, out, said)
	}
	if b, err = os.ReadFile(filepath.Join(proxy, "local-athena-unblock-nginx.conf")); err != nil || !strings.Contains(string(b), "deny 203.0.113.60;") || strings.Contains(string(b), "198.51.100.7") {
		t.Errorf("nginx's, quiet: %v\n%s", err, b)
	}
	list = engine.Blocklist{}
	if out, _, err = run("--for", "Cloudflare", "--format", "json"); err != nil || json.Unmarshal([]byte(out), &list) != nil || list.For != "cloudflare" || list.Scope != "" || len(list.Files) != 3 {
		t.Errorf("for Cloudflare: %v\n%s", err, out)
	}

	// A network: those that attacked in it, and who else is there.
	if out, said, err = run("--network", "203.0.113.0/24"); err != nil || out != "203.0.113.60/32\n" {
		t.Errorf("a network: %v\n%s\n%s", err, out, said)
	}
	has("a network", said, "In 203.0.113.0/24, 1 address acted together or was suspicious alone in alb_logs, ", "Nobody else from it was seen since 2026-11-05, when these logs start.\n", "  203.0.113.60     suspicious alone: 4 requests, 0 answered, the last at 2026-12-15 10:00\n",
		"--whole blocks all of it", "The list is of those that acted: 1 address.\n", "local-athena-network.csv")
	if out, said, err = run("--network", "203.0.113.60/24", "--whole"); err != nil || out != "203.0.113.0/24\n" || !strings.Contains(said, "All of 203.0.113.0/24 is blocked by these.\n") || strings.Contains(said, "--whole") {
		t.Errorf("all of it: %v\n%s\n%s", err, out, said)
	}
	// One where nobody did anything is blocked only if all of it is asked for.
	if out, said, err = run("--network", "192.0.2.0/24"); err != nil || out != "" || !strings.Contains(said, "1 other of it was seen in any of the logs since 2026-11-05, with 41 requests, and did nothing of that kind in that table and range") || !strings.Contains(said, "There are no clients acting together in alb_logs, ") {
		t.Errorf("a quiet network: %v\n%s\n%s", err, out, said)
	}
	if out, said, err = run("--network", "192.0.2.0/24", "--whole"); err != nil || out != "192.0.2.0/24\n" || !strings.Contains(said, "All of 192.0.2.0/24 is blocked by these.\n") {
		t.Errorf("all of a quiet network: %v\n%s\n%s", err, out, said)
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
		{[]string{"--rate-limit", "/login", "--for", "aws", "--window", "10s"}, "AWS WAF counts over"},
		{[]string{"--rate-limit", "/login", "--window", "10s"}, "AWS WAF counts over 60, 120"},
		{[]string{"--rate-limit", "/login", "--for", "nginx", "--by", "fingerprint"}, "pick the WAF table"},
		{[]string{"--rate-limit", "/login", "--by", "country"}, "--by"},
		{[]string{"--rate-limit", "/login", "--by", "fingerprint"}, "pick the WAF table"},
		{[]string{"--requests", "50"}, "--rate-limit"},
		{[]string{"--check-limit", "login"}, "such as /login, or all"},
		{[]string{"--check-limit", "/login", "--window", "2d"}, "up to 1d"},
		{[]string{"--check-limit", "/login", "--requests", "5"}, "with its --window"},
		{[]string{"--check-limit", "all", "--requests", "5", "--window", "1m"}, "give both, and the page"},
		{[]string{"--check-limit", "/login", "--by", "address"}, "--by"},
		{[]string{"--check-limit", "/login", "--rate-limit", "/login"}, "--rate-limit and --check-limit make different things"},
		{[]string{"--check-limit", "/login", "--for", "nginx"}, "--check-limit from the logs"},
		{[]string{"--days", "10"}, "--unblock"},
		{[]string{"--unblock", set, "--days", "0"}, "--days"},
		{[]string{"--unblock", set, "--days", "60"}, "go back 40 days"},
		{[]string{"--unblock", set, "--last", "7d"}, "all of the logs"},
		{[]string{"--unblock", filepath.Join(logs, "nope")}, "--unblock"},
		{[]string{"--unblock", big}, "over 1 MB"},
		{[]string{"--reported", "--filter", "path=/"}, "all of the logs"},
		{[]string{"--check", set, "--unblock", set}, "--unblock and --check make different things"},
		{[]string{"--check", set, "--filter", "path=/"}, "every log"},
		{[]string{"--check", set, "--days", "10"}, "--unblock"},
		{[]string{"--check", filepath.Join(logs, "nope")}, "--check: "},
		{[]string{"--check", big}, "--check: that is over 1 MB"},
		{[]string{"--network", "10.1.2.0/24"}, "a private address"},
		{[]string{"--network", "203.0.113.60"}, "such as 198.51.100.0/24"},
		{[]string{"--network", "192.88.7.0/24"}, "nobody from 192.88.7.0/24"},
		{[]string{"--whole"}, "--network"},
		{[]string{"--scope", "global"}, "regional"},
		{[]string{"--for", "iptables"}, "aws, nginx, haproxy, envoy, traefik, cloudflare"},
		{[]string{"--for", "nginx", "--scanners"}, "--for is for a rate limit and lists of addresses that made requests"},
		{[]string{"--for", "nginx", "--check", set}, "see it from the list"},
		{[]string{"--for", "nginx", "--scope", "regional"}, "--scope is for AWS WAF's"},
		{[]string{"--rate-limit", "/login", "--scope", "cloudfront"}, "--scope"},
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

// Whom a rate limit turned away: those it shouldn't have alone on stdout, and
// all of them in the file.
func TestBlockCheckLimit(t *testing.T) {
	logs, cache, blocks := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "blocks")
	var lines []string
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	add := func(ip, ua, path string, status int) {
		at = at.Add(time.Second)
		lines = append(lines, fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d 153 "-" "%s"`, ip, at.Format("02/Jan/2006:15:04:05 -0700"), path, status, ua))
	}
	const firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
	for range 4 {
		for _, p := range []string{"/", "/boots", "/cart"} {
			add("203.0.113.5", firefox, p, 200)
		}
		add("203.0.113.5", firefox, "/login", 200)
	}
	add("203.0.113.5", firefox, "/login", 429)
	add("203.0.113.5", firefox, "/files/Zelda_Quimby.pdf", 200)
	for range 40 {
		add("198.51.100.9", "curl/8.5.0\x1b[31m", "/login", 429)
	}
	if err := os.WriteFile(filepath.Join(logs, "access.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (out, said string) {
		t.Helper()
		said = stderrOf(t, func() {
			var err error
			if out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), "block") }); err != nil {
				t.Errorf("%v: %v", args, err)
			}
		})
		if strings.Contains(out+said, "\x1b") {
			t.Errorf("%v: an escape from the logs is printed", args)
		}
		return out, said
	}
	out, said := run("--check-limit", "/login", "--requests", "4", "--window", "1m")
	if out != "203.0.113.5\n" {
		t.Errorf("printed: %q", out)
	}
	for _, want := range []string{"web_logs, 2026-12-15 10:00 to 2026-12-15 10:00 UTC: 41 requests of 2 addresses were turned away at /login. One of them looks like a real visitor.\n",
		"Looks like a real visitor: 1 address, 1 request\n  203.0.113.5      1 of its requests, 17 let in; a browser that was given 17 answers on 5 pages\n",
		"Suspicious: 1 address, 40 requests\n  198.51.100.9     40 of its requests, 0 let in; was given nothing it asked for, and went on\n",
		"What to look at:\n- A limit of 10 requests in 1 minute would have let that visitor through, and still stopped 1 of the 1 that don't look like one.\n", "--out FOLDER writes the files: local-athena-rate-check.csv."} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in\n%s", want, said)
		}
	}
	if out, said = run("--check-limit", "all", "--out", blocks); out != filepath.Join(blocks, "local-athena-rate-check.csv")+"\n" || !strings.Contains(said, "  at /login: 41 requests, of 2 addresses\n") || !strings.Contains(said, "- While nginx only counts") {
		t.Errorf("written: %s\n%s", out, said)
	}
	if b, err := os.ReadFile(filepath.Join(blocks, "local-athena-rate-check.csv")); err != nil || !strings.HasPrefix(string(b), "address,looks_like,why,") || strings.Count(string(b), "\n") != 3 {
		t.Errorf("the file: %v\n%s", err, b)
	}
	if out, said = run("--check-limit", "/cart", "--out", blocks); out != "" || !strings.Contains(said, "No rate limit turned anybody away at /cart in this range. The busiest address asked for it 4 times in 5 minutes.\n- nginx answers 503") {
		t.Errorf("none: %s\n%s", out, said)
	}
	var c engine.RateCheck
	if out, _ = run("--check-limit", "ALL", "--format", "json"); json.Unmarshal([]byte(out), &c) != nil || c.Turned != 41 || c.Visitors.Addresses != 1 {
		t.Errorf("json: %s", out)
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
	if err != nil || strings.Count(out, "\n") != 5 || !strings.Contains(said, "    sh local-athena-acl.sh NETWORK_ACL_ID\n") || !strings.Contains(said, "find out why it scans") || strings.Contains(said, "wafv2") {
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

// Cloudflare's logs of a zone with Bot Management have them too: its rule is
// an expression.
func TestBlockBotsCloudflare(t *testing.T) {
	logs, cache := t.TempDir(), t.TempDir()
	if _, err := sample.Write(logs, sample.Options{Format: "cloudflare", Days: 1, Rows: 2000, Seed: 7, FilesPerDay: 2, Scanners: true}); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (out, said string, err error) {
		t.Helper()
		said = stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), "block") })
		})
		return out, said, err
	}
	dir := filepath.Join(t.TempDir(), "out")
	out, said, err := run("--bots", "--out", dir)
	if err != nil || !regexp.MustCompile(`^\(cf\.bot_management\.ja4 in \{"t13d\w+" "t13d\w+"\}\)\n$`).MatchString(out) {
		t.Errorf("bots: %v\n%s\n%s", err, out, said)
	}
	for _, want := range []string{"  changes address; ", "  claims several browsers; ", "look at what the rule matched before", "--out has none: the expression is printed", "Nothing is changed in Cloudflare yet:\n  1. In its dashboard", "\n  2. Take the action Log first"} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in\n%s", want, said)
		}
	}
	if strings.Contains(said, "AWS") {
		t.Errorf("AWS:\n%s", said)
	}
	if out, _, err = run("--fingerprint", "t13d1713h1_5b57614c22b0_eca864cca44a"); err != nil || out != "(cf.bot_management.ja4 eq \"t13d1713h1_5b57614c22b0_eca864cca44a\")\n" {
		t.Errorf("one of them: %v\n%s", err, out)
	}
	if out, _, err = run("--fingerprint", `") or true or ("`); err == nil || out != "" {
		t.Errorf("one that isn't: %v\n%s", err, out)
	}
	if out, said, err = run("--bots", "--filter", "path=/static/app.js"); err != nil || out != "" || !strings.Contains(said, "looks like a bot that changes address") {
		t.Errorf("none: %v\n%s\n%s", err, out, said)
	}
	if _, _, err = run("--rate-limit", "/api/login", "--by", "fingerprint"); err == nil || !strings.Contains(err.Error(), "worked out from AWS WAF's logs") {
		t.Errorf("a limit by fingerprint: %v", err)
	}
}

func TestReadBlockList(t *testing.T) {
	if got, err := readBlockList("--check", "-", strings.NewReader("203.0.113.60\n"), engine.CheckBlocked); err != nil || got != "203.0.113.60\n" {
		t.Errorf("stdin: %q %v", got, err)
	}
	if _, err := readBlockList("--check", "-", strings.NewReader("An error occurred (AccessDenied)"), engine.CheckBlocked); err == nil || !strings.Contains(err.Error(), "give the block list") {
		t.Errorf("no list: %v", err)
	}
}

// A rule on countries: made, and checked once it is in place.
func TestBlockCountry(t *testing.T) {
	logs, cache := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(cache, "geoip"), 0o755); err != nil {
		t.Fatal(err)
	}
	geoiptest.Write(t, filepath.Join(cache, "geoip", geoip.DBIPFile("country")), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24": geoiptest.Country("US", "United States"), "192.0.2.0/24": geoiptest.Country("BR", "Brazil"), "198.51.100.0/24": geoiptest.Country("DE", "Germany")})
	start := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	write := func(name string, lines []string) {
		t.Helper()
		f, err := os.Create(filepath.Join(logs, name))
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		fmt.Fprintln(gz, strings.Join(lines, "\n"))
		if err := errors.Join(gz.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	// Brazil is blocked after an hour, and Germany isn't.
	var lb []string
	for i := range 60 {
		for _, ip := range []string{fmt.Sprintf("192.0.2.%d", 1+i%3), "198.51.100.9", "203.0.113.5"} {
			target, status, did := "10.0.0.1:80", 200, "waf,forward"
			if i >= 30 && strings.HasPrefix(ip, "192.") {
				target, status, did = "-", 403, "waf"
			}
			at := start.Add(time.Duration(i) * 2 * time.Minute).Format("2006-01-02T15:04:05.000000Z")
			lb = append(lb, fmt.Sprintf(`https %s app/lb-a/1 %s:41000 %s 0.001 0.010 0.000 %d %d 10 100 "GET https://shop.example.com:443/files/Zelda_Quimby.pdf HTTP/1.1" "Mozilla/5.0" - - arn:tg "Root=1-1" "shop.example.com" "-" 0 %s "%s" "-" "-" "%s" "%d" "-" "-"`,
				at, ip, target, status, status, at, did, target, status))
		}
	}
	write("1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261215T1000Z_10.0.0.1_a.log.gz", lb)
	var app []string
	for _, l := range []struct {
		after    time.Duration
		user, ip string
	}{{10 * time.Minute, "ana", "192.0.2.1"}, {11 * time.Minute, "kim", "198.51.100.9"}, {90 * time.Minute, "kim", "198.51.100.9"}} {
		at := start.Add(l.after).UnixMilli()
		app = append(app, fmt.Sprintf(`{"timestamp":%d,"ingestionTime":%[1]d,"logGroup":"Shop_Logs","logStream":"web-1","id":"%[1]d","message":"INFO Login succeeded for user %s from %s"}`, at, l.user, l.ip))
	}
	write("shop.cw-cloudwatch.gz", app)
	run := func(args ...string) (out, said string, err error) {
		t.Helper()
		said = stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), "block") })
		})
		if strings.Contains(out+said, "Quimby") {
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

	// The rule goes to stdout, and what it would do to stderr.
	out, said, err := run("--country", "br,DE", "--countries", "US,DE")
	if err != nil || !json.Valid([]byte(out)) {
		t.Fatalf("a rule: %v\n%s\n%s", err, out, said)
	}
	has("a rule", out, `"CountryCodes": [`, `"BR"`, `"DE"`, `"Count": {}`)
	has("a rule", said, "of the 180 requests in alb_logs, 2026-12-15 08:00 to 2026-12-15 09:58 UTC:\n  BR  60 requests, 30 answered without an error, from 3 addresses, 1 user\n  DE  60 requests, 60 answered without an error, from 1 address, 1 user\n- DE: among the countries you serve",
		"- 2 users that cloudwatch_logs names were in from there", "It only counts, and nothing is changed in AWS yet:\n1. ", "\n4. Then --check local-athena-country-rule.json says whether it works")
	blocks := filepath.Join(t.TempDir(), "blocks")
	rule := filepath.Join(blocks, "local-athena-country-rule.json")
	if out, said, err = run("--country", "BR", "--country", "DE", "--out", blocks); err != nil || out != rule+"\n"+filepath.Join(blocks, "local-athena-country-rule.tf.txt")+"\n" {
		t.Errorf("written: %v\n%s\n%s", err, out, said)
	}
	var made engine.CountryRule
	if out, _, err = run("--country", "BR", "--format", "json"); err != nil || json.Unmarshal([]byte(out), &made) != nil || len(made.Countries) != 1 || made.Countries[0].Requests != 60 || made.File == nil {
		t.Errorf("json: %v\n%s", err, out)
	}

	// Once it is there: who still gets in, and whom it turned away.
	for _, file := range []string{rule, filepath.Join(blocks, "local-athena-country-rule.tf.txt")} {
		if out, said, err = run("--check", file, "--last", "1h"); err != nil || out != "DE\n" {
			t.Errorf("checked: %v\n%s\n%s", err, out, said)
		}
		has("checked", said, "Of the 2 countries in the rule, 2026-12-15 08:58 to 2026-12-15 09:58 UTC: 1 still got through, 1 was stopped, 0 weren't seen.\n  DE\n    alb_logs, app/lb-a/1: 30 let in, the last at 2026-12-15 09:58 UTC; 0 stopped, from 1 address\n      AWS WAF let it in\n      such as 198.51.100.9\n",
			"1 user that cloudwatch_logs names, in from these countries before or in this range, may have been turned away:\n  ana: in from BR (192.0.2.1), the last at 2026-12-15 08:10; 10 requests stopped, the last at 2026-12-15 09:54; not in since\n")
	}
	if out, said, err = run("--check", rule, "--last", "1h", "--out", blocks); err != nil || out != filepath.Join(blocks, "local-athena-country-check.csv")+"\n" {
		t.Errorf("checked, written: %v\n%s\n%s", err, out, said)
	}
	if b, err := os.ReadFile(filepath.Join(blocks, "local-athena-country-check.csv")); err != nil || !strings.HasPrefix(string(b), "country,state,") || strings.Contains(string(b), "ana") {
		t.Errorf("the evidence: %v\n%s", err, b)
	}

	// One that lets in no others.
	if out, said, err = run("--country", "only us"); err != nil || !strings.Contains(out, `"NotStatement": {`) || !strings.Contains(out, `"US"`) {
		t.Errorf("only: %v\n%s\n%s", err, out, said)
	}
	has("only", said, "open the web ACL, add a rule", "A rule that lets in only US (60 requests) would have caught, of the 180 requests in alb_logs, 2026-12-15 08:00 to 2026-12-15 09:58 UTC:\n",
		"  BR  60 requests, 30 answered without an error, from 3 addresses, 1 user\n", "  All together: 120 requests, 90 answered without an error, from 4 addresses.\n", "- 2 users that cloudwatch_logs names were in from elsewhere",
		"Then --check local-athena-only-countries.json says")
	if out, said, err = run("--country", "only", "--countries", "US,DE", "--out", blocks); err != nil || !strings.Contains(said, "lets in only US (60 requests), DE (60 requests) would") {
		t.Errorf("only, by --countries: %v\n%s\n%s", err, out, said)
	}
	if out, said, err = run("--check", filepath.Join(blocks, "local-athena-only-countries.json"), "--last", "1h"); err != nil || out != "" {
		t.Errorf("only, checked: %v\n%s\n%s", err, out, said)
	}
	has("only, checked", said, "The rule lets in only US, DE.\nOf the 1 other country seen, 2026-12-15 08:58 to 2026-12-15 09:58 UTC: 0 still got through, 1 was stopped", "in from another country before or in this range, may have been turned away:\n  ana: in from BR")

	// One that leaves the allowlist's addresses alone: the lists it names are
	// written, and only said to be there without a folder for them.
	allow := filepath.Join(t.TempDir(), "allow.txt")
	if err := os.WriteFile(allow, []byte("192.0.2.1 # the payment partner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, said, err = run("--country", "BR", "--allowlist", allow); err != nil || strings.Contains(out, "IPSetReferenceStatement") {
		t.Errorf("without --known-good: %v\n%s\n%s", err, out, said)
	}
	has("without --known-good", said, "  BR  60 requests, 30 answered", "with --known-good the rule leaves those on the allowlist alone")
	if out, said, err = run("--country", "BR", "--allowlist", allow, "--known-good"); err != nil || !json.Valid([]byte(out)) || strings.Contains(out+said, "192.0.2.1") {
		t.Errorf("--known-good: %v\n%s\n%s", err, out, said)
	}
	has("--known-good", out, "IPSetReferenceStatement")
	has("--known-good", said, "  BR  40 requests, 20 answered", "leaves your known-good addresses alone", "20 requests, by 1 address there, aren't in the figures", "which isn't printed: --out FOLDER writes that too")
	spare := filepath.Join(t.TempDir(), "spare")
	if out, said, err = run("--country", "BR", "--allowlist", allow, "--known-good", "--out", spare); err != nil || strings.Count(out, spare) != strings.Count(out, "\n") || strings.Count(out, "\n") < 3 {
		t.Errorf("--known-good, written: %v\n%s\n%s", err, out, said)
	}
	listed := false
	for _, f := range strings.Fields(out) {
		b, err := os.ReadFile(f)
		if err != nil || strings.Contains(string(b), "payment") {
			t.Errorf("%s: %v\n%s", f, err, b)
		}
		listed = listed || strings.Contains(string(b), "192.0.2.1/32")
	}
	if !listed {
		t.Errorf("no file with the address in %s", out)
	}
	has("--known-good, written", said, "First, for the addresses it leaves alone:\n  Make an IP set")

	// Those lists once they are in AWS, and the allowlist has changed.
	set := filepath.Join(t.TempDir(), "sets.json")
	inAWS := `{"IPSet": {"Name": "local-athena-known-good-ipv4", "Id": "a1b2", "ARN": "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/local-athena-known-good-ipv4/a1b2", "IPAddressVersion": "IPV4", "Addresses": ["192.0.2.1/32", "203.0.113.77/32"]}, "LockToken": "x"}`
	writeFile(t, set, inAWS)
	writeFile(t, allow, "192.0.2.1 # the payment partner\n192.0.2.2\n198.51.100.0/24 until:2026-12-31\n")
	fixed := filepath.Join(t.TempDir(), "fixed")
	if out, said, err = run("--check-known-good", set, "--allowlist", allow); err != nil || out != "192.0.2.2\n" {
		t.Errorf("--check-known-good: %v\n%s\n%s", err, out, said)
	}
	has("--check-known-good", said, "Of the 2 entries of the allowlist with an address, 1 isn't in the IP set. Of the 2 addresses in it, 1 isn't on the allowlist.\n", "Missing from the IP sets, so the rule may block them:\n  192.0.2.2 ", "line 2; in BR",
		"In the IP sets and not on the allowlist, so they still get past the rule:\n  203.0.113.77 ", "the allowlist doesn't have it", "--out FOLDER writes the files: local-athena-known-good-add.sh, ")
	if out, said, err = run("--check-known-good", set, "--allowlist", allow, "--out", fixed); err != nil || strings.Count(out, "\n") != 3 {
		t.Errorf("--check-known-good, written: %v\n%s\n%s", err, out, said)
	}
	has("--check-known-good, written", said, "sh local-athena-known-good-add.sh")
	if b, err := os.ReadFile(filepath.Join(fixed, "local-athena-known-good-add.sh")); err != nil || !strings.Contains(string(b), "192.0.2.2/32") || strings.Contains(string(b), "payment") {
		t.Errorf("what adds them: %v\n%s", err, b)
	}
	var drift engine.AllowDrift
	if out, _, err = run("--check-known-good", set, "--allowlist", allow, "--format", "json"); err != nil || json.Unmarshal([]byte(out), &drift) != nil || len(drift.Missing) != 1 || len(drift.Left) != 1 {
		t.Errorf("--check-known-good, json: %v\n%s", err, out)
	}
	writeFile(t, allow, "192.0.2.1\n203.0.113.77\n")
	if out, said, err = run("--check-known-good", set, "--allowlist", allow, "--out", fixed); err != nil || out != "" || !strings.Contains(said, "There is nothing to change.") {
		t.Errorf("--check-known-good, the same: %v\n%s\n%s", err, out, said)
	}

	for _, x := range []struct{ args, want string }{
		{"--known-good", "--known-good is for --country"},
		{"--country only", "--country only: say which to let in"},
		{"--country only,XX", `--country: "XX" is not a country`},
		{"--country XX", `--country: "XX" is not a country`},
		{"--country UK", "the United Kingdom's code is GB"},
		{"--country ,", "--country: pick a country"},
		{"--country BR --filter path=/login", "leave out --filter"},
		{"--country BR --bots", "give one at a time"},
		{"--country BR --for nginx", "--for is for"},
		{"--country BR --tables cloudwatch_logs", "a rule on countries is made from HTTP logs, or AWS WAF's"},
		{"--unblock " + rule, "--unblock: that is a rule for countries"},
		{"--check " + set, "Compare with AWS"},
		{"--check-known-good " + rule, "--check-known-good: "},
		{"--check-known-good " + set + " --allowlist off", "there is no allowlist"},
		{"--check-known-good " + set + " --check " + rule, "give one at a time"},
		{"--check-known-good " + set + " --filter path=/login", "leave out --filter"},
		{"--check-known-good " + set + " --days 7", "--days is for"},
	} {
		if _, said, err := run(strings.Fields(x.args)...); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v\n%s", x.args, err, said)
		}
	}
}
