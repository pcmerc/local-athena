package engine

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBlockAddress(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.13":          "203.0.113.13/32",
		" 203.0.113.13 ":        "203.0.113.13/32",
		"203.0.113.13:443":      "203.0.113.13/32",
		"2001:db8::1":           "2001:db8::1/128",
		"2001:DB8:0:0::1":       "2001:db8::1/128",
		"[2001:db8::1]:443":     "2001:db8::1/128",
		"::ffff:203.0.113.13":   "203.0.113.13/32",
		"10.0.0.1":              "",
		"192.168.1.1":           "",
		"172.16.0.9":            "",
		"fd00::1":               "",
		"127.0.0.1":             "",
		"::1":                   "",
		"0.0.0.0":               "",
		"224.0.0.1":             "",
		"fe80::1%eth0":          "",
		"-":                     "",
		"":                      "",
		"1.2.3.4; rm -rf /":     "",
		"1.2.3.4\n5.6.7.8":      "",
		"$(id)":                 "",
		"203.0.113.13/24":       "",
		"203.0.113.013":         "",
		"203.0.113.13 2.2.2.2":  "",
		"'203.0.113.13'":        "",
		"203.0.113.13\x00":      "",
		"2001:db8::1%25eth0":    "",
		"[2001:db8::1%eth0]:80": "",
	} {
		got, why := blockAddress(in)
		if got != want || (got == "") == (why == "") {
			t.Errorf("blockAddress(%q) = %q, %q; want %q", in, got, why, want)
		}
	}
}

func TestBlocklist(t *testing.T) {
	ctx := context.Background()
	hour := DashboardRequest{Table: "alb_logs", From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
	e := suspectsFixture(t, true)
	b, err := e.Blocklist(ctx, hour)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(b.IPv4, " ") != "203.0.113.50/32 198.51.100.97/32 203.0.113.51/32 203.0.113.53/32 203.0.113.52/32 203.0.113.54/32" ||
		len(b.IPv6) != 0 || len(b.Skipped) != 0 || b.Suspects != 6 || b.More {
		t.Errorf("blocklist: %+v", b)
	}
	if b.From != "2026-12-10T10:00:00Z" || b.To != "2026-12-10T11:00:00Z" || b.Table != "alb_logs" {
		t.Errorf("range: %s %s - %s", b.Table, b.From, b.To)
	}
	files := map[string]BlocklistFile{}
	for _, f := range b.Files {
		files[f.Name] = f
	}
	if len(files) != 3 || files["local-athena-blocklist-ipv6.json"].Name != "" {
		t.Errorf("files: %v", files)
	}

	// The IP set JSON is create-ip-set's input.
	var set struct {
		Name, Scope, Description, IPAddressVersion string
		Addresses                                  []string
	}
	if err := json.Unmarshal([]byte(files["local-athena-blocklist-ipv4.json"].Text), &set); err != nil {
		t.Fatal(err)
	}
	if set.Name != "local-athena-blocklist" || set.Scope != "REGIONAL" || set.IPAddressVersion != "IPV4" || len(set.Addresses) != 6 ||
		set.Description != "Suspicious clients in alb_logs, 2026-12-10 10:00Z to 2026-12-10 11:00Z, from local-athena" {
		t.Errorf("IP set: %+v", set)
	}

	// The CSV: every suspect, with its evidence.
	recs, err := csv.NewReader(strings.NewReader(files["local-athena-suspects.csv"].Text)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 7 || strings.Join(recs[0][:6], ",") != "address,blocklist,client_ip,risk,days,why" ||
		recs[0][len(recs[0])-2] != "first_seen" || recs[1][0] != "203.0.113.50/32" || recs[1][1] != "yes" ||
		!strings.Contains(recs[1][5], "nuclei user agent") || !strings.HasPrefix(recs[1][len(recs[1])-2], "2026-12-10 10:20:00") {
		t.Errorf("csv: %q", recs)
	}

	// The filters narrow it, as on the dashboard.
	f := hour
	f.Filter.ClientIP = "203.0.113.50"
	if b, err := e.Blocklist(ctx, f); err != nil || strings.Join(b.IPv4, " ") != "203.0.113.50/32" {
		t.Errorf("filtered: %+v %v", b, err)
	}
	// Nothing suspicious: no addresses, no script.
	f = hour
	f.Filter.ClientIP = "198.51.100.1"
	if b, err := e.Blocklist(ctx, f); err != nil || len(b.IPv4) != 0 || len(b.Files) != 1 {
		t.Errorf("nothing suspicious: %+v %v", b, err)
	}
	if _, err := e.Blocklist(ctx, DashboardRequest{Filter: DashboardFilter{Status: "abc"}}); err == nil {
		t.Error("a bad filter accepted")
	}
}

// A private client is left out, and said so; a client column that holds
// something else can't put it in the script.
func TestBlocklistSkips(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i, c := range []string{"10.9.9.9", "2001:db8::7"} {
		for j, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
			lines = append(lines, changeLine(at.Add(time.Duration(i*10+j)*time.Second), c, browser, "10.0.0.1:80", p, 404, 0.01))
		}
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := open(t, Options{Source: dir, Table: "alb_logs", Lazy: true})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := e.Blocklist(context.Background(), DashboardRequest{Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.IPv4) != 0 || strings.Join(b.IPv6, " ") != "2001:db8::7/128" || len(b.Skipped) != 1 ||
		b.Skipped[0].Client != "10.9.9.9" || !strings.HasPrefix(b.Skipped[0].Why, "a private address") {
		t.Errorf("blocklist: %+v", b)
	}
	var csvText string
	for _, f := range b.Files {
		if f.Name == "local-athena-suspects.csv" {
			csvText = f.Text
		}
	}
	if !strings.Contains(csvText, `"left out: a private address`) {
		t.Errorf("csv: %s", csvText)
	}
}

// The script, run against a stand-in for the AWS CLI.
func TestBlocklistScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	b := &Blocklist{Table: "alb_logs", IPv4: []string{"203.0.113.50/32", "198.51.100.7/32"}, IPv6: []string{"2001:db8::7/128"}}
	script := filepath.Join(dir, "block.sh")
	if err := os.WriteFile(script, []byte(blocklistScript(b, at, at.Add(time.Hour))), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	// The IP set holds 198.51.100.7/32 and 192.0.2.1/32 now.
	fake := `#!/bin/sh
log="$FAKE_DIR/calls"
echo "$*" >> "$log"
case "$*" in
  *get-ip-set*LockToken*) echo tok-1 ;;
  *get-ip-set*IPAddressVersion*) echo "${FAKE_VERSION:-IPV4}" ;;
  *get-ip-set*Addresses*) printf '%s\n' "$FAKE_CURRENT" ;;
  *update-ip-set*)
    for a in "$@"; do case $a in file://*) echo "addresses: $(cat "${a#file://}")" >> "$log" ;; esac; done
    echo '{"NextLockToken": "tok-2"}' ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	shells := []string{"sh"}
	for _, sh := range []string{"bash", "zsh", "dash"} {
		if _, err := exec.LookPath(sh); err == nil {
			shells = append(shells, sh)
		}
	}
	for _, sh := range shells {
		t.Run(sh, func(t *testing.T) { blocklistScriptIn(t, sh, dir, script, bin) })
	}
}

func blocklistScriptIn(t *testing.T, sh, dir, script, bin string) {
	run := func(env []string, args ...string) (string, string, int) {
		os.Remove(filepath.Join(dir, "calls"))
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "FAKE_DIR=" + dir,
			"FAKE_CURRENT=198.51.100.7/32\t192.0.2.1/32"}, env...)...)
		cmd.Stdin = strings.NewReader("y\n") // not read: the answer comes from the terminal
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), string(calls), code
	}

	out, calls, code := run(nil, "--yes", "blocklist", "abc-123")
	if code != 0 || !strings.Contains(out, "Adding 1 IPV4 addresses to blocklist (REGIONAL, 2 in it now):\n  203.0.113.50/32\n") ||
		!strings.Contains(out, "Done: blocklist holds 3 addresses.") {
		t.Errorf("--yes: %d %s", code, out)
	}
	if !strings.Contains(calls, "wafv2 update-ip-set --lock-token tok-1 --addresses file://") ||
		!strings.Contains(calls, " --name blocklist --scope REGIONAL --id abc-123\n") ||
		!strings.Contains(calls, `addresses: ["192.0.2.1/32","198.51.100.7/32","203.0.113.50/32"]`) ||
		strings.Contains(calls, "--region") {
		t.Errorf("calls: %s", calls)
	}

	// IPv6 sets get the IPv6 addresses; CloudFront's are in us-east-1.
	_, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT="}, "--yes", "v6", "id-6", "CLOUDFRONT")
	if code != 0 || !strings.Contains(calls, "--name v6 --scope CLOUDFRONT --id id-6 --region us-east-1\n") ||
		!strings.Contains(calls, `addresses: ["2001:db8::7/128"]`) {
		t.Errorf("ipv6: %d %s", code, calls)
	}

	// Without --yes and no terminal to answer from, nothing changes.
	out, calls, code = run(nil, "blocklist", "abc-123")
	if code == 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "Nothing changed.") {
		t.Errorf("no answer: %d %s %s", code, out, calls)
	}
	// Everything there already: no update.
	out, calls, code = run([]string{"FAKE_CURRENT=198.51.100.7/32\t203.0.113.50/32"}, "--yes", "blocklist", "abc-123")
	if code != 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "already") {
		t.Errorf("nothing new: %d %s %s", code, out, calls)
	}
	// Wrong arguments.
	for _, args := range [][]string{{}, {"only-name"}, {"n", "i", "GLOBAL"}, {"n", "i", "REGIONAL", "extra"}} {
		if _, calls, code := run(nil, args...); code != 2 || calls != "" {
			t.Errorf("%q: %d %s", args, code, calls)
		}
	}
}
