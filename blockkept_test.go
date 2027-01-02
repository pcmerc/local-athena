package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// check, backtest and digest tell who on the block list that --blocklist
// names still gets in, and later runs know since when each is on it.
func TestBlocklistCommands(t *testing.T) {
	logs, cache := blockLogs(t), t.TempDir()
	list := filepath.Join(t.TempDir(), "list.txt")
	writeFile(t, list, "203.0.113.60\n198.51.100.7\n")
	made := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(list, made, made); err != nil {
		t.Fatal(err)
	}
	run := func(cmd string, args ...string) (string, error) {
		t.Helper()
		var out string
		var err error
		said := stderrOf(t, func() {
			out, err = stdout(t, func() error { return runMain(append([]string{logs, "--cache-dir", cache}, args...), cmd) })
		})
		all := out + said
		if err != nil {
			all += err.Error()
		}
		if strings.Contains(all, "Quimby") {
			t.Errorf("%s %v shows a path:\n%s", cmd, args, all)
		}
		return all, err
	}
	const who = "blocked address that still gets in: 203.0.113.60 (4 requests let in: no web ACL is in front of this load balancer, at `app/lb-a/1`)"
	kept := filepath.Join(cache, "events", sourcesKey([]string{logs})+".blocklist")
	for _, c := range []struct {
		cmd   string
		args  []string
		fails bool
		want  string
	}{
		{"check", []string{"--alert", "blocklist"}, false, "no block list is kept"},
		{"check", []string{"--alert", "blocklist", "--blocklist", list}, true, "1 new " + who},
		{"backtest", []string{"--alert", "blocklist"}, false, "1 new " + who}, // it is kept now
		{"digest", []string{"--day", "2026-12-15"}, false, "\n1 " + who + "\n"},
		{"digest", []string{"--day", "2026-11-06"}, false, "Fri 6 Nov"}, // before the block
		{"check", []string{"--alert", "blocklist", "--blocklist", filepath.Join(cache, "none")}, true, "--blocklist: "},
	} {
		all, err := run(c.cmd, c.args...)
		if (err != nil) != c.fails || !strings.Contains(all, c.want) || c.want == "Fri 6 Nov" && strings.Contains(all, "gets in") {
			t.Errorf("%s %v: %v, no %q in\n%s", c.cmd, c.args, err, c.want, all)
		}
	}
	b, err := os.ReadFile(kept + ".json")
	if err != nil || strings.Count(string(b), `"since": "2026-12-01T00:10:00Z"`)+strings.Count(string(b), `"since":"2026-12-01T00:10:00Z"`) != 2 {
		t.Errorf("kept: %s, %v", b, err)
	}
	// Kept by a run with --encrypt-cache.
	writeFile(t, kept+".sealed", "x")
	for _, c := range [][]string{{"check", "--alert", "blocklist"}, {"check", "--alert", "blocklist", "--blocklist", list}, {"digest", "--day", "2026-12-15"}} {
		if all, _ := run(c[0], c[1:]...); !strings.Contains(all, "add --encrypt-cache") || strings.Contains(all, who) {
			t.Errorf("%v with an encrypted one:\n%s", c, all)
		}
	}
}

// The digest counts what the allowlist and --known-good-sets' IP sets don't
// share, and names none of them: it goes to others than the owner.
func TestKnownGoodSetsFlag(t *testing.T) {
	logs, cache := blockLogs(t), t.TempDir()
	allow, sets := filepath.Join(t.TempDir(), "allow.txt"), filepath.Join(t.TempDir(), "sets.json")
	writeFile(t, allow, "192.0.2.200 # the partner\n")
	writeFile(t, sets, `{"IPSet": {"Name": "local-athena-known-good-ipv4", "Id": "a1", "IPAddressVersion": "IPV4", "Addresses": ["203.0.113.9/32"]}}`)
	run := func(args ...string) (string, error) {
		t.Helper()
		var out string
		var err error
		said := stderrOf(t, func() {
			out, err = stdout(t, func() error {
				return runMain(append([]string{logs, "--cache-dir", cache, "--day", "2026-12-15"}, args...), "digest")
			})
		})
		if err != nil {
			said += err.Error()
		}
		return out + said, err
	}
	const differ = "the allowlist"
	all, err := run("--allowlist", allow, "--known-good-sets", sets)
	if err != nil || !strings.Contains(all, differ) || !strings.Contains(all, "block --check-known-good") || strings.Contains(all, "203.0.113.9") || strings.Contains(all, "192.0.2.200") && strings.Contains(all, "partner") {
		t.Errorf("%v\n%s", err, all)
	}
	writeFile(t, allow, "203.0.113.9\n")
	if all, err = run("--allowlist", allow, "--known-good-sets", sets); err != nil || strings.Contains(all, "--check-known-good") {
		t.Errorf("the same: %v\n%s", err, all)
	}
	if all, err = run("--allowlist", "off", "--known-good-sets", sets); err == nil || !strings.Contains(all, "--known-good-sets: ") {
		t.Errorf("no allowlist: %v\n%s", err, all)
	}
	if all, err = run("--allowlist", allow, "--known-good-sets", filepath.Join(cache, "none")); !strings.Contains(all, "--known-good-sets") {
		t.Errorf("no file: %v\n%s", err, all)
	}
}
