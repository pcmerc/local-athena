package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A fakeAWS is a stand-in for the AWS CLI: a script that answers from the
// FAKE_ variables and writes down what it is asked.
const fakeAWS = `#!/bin/sh
log="$FAKE_DIR/calls"
echo "$*" >> "$log"
sent() { for a in "$@"; do case $a in file://*) echo "sent: $(tr -d '\n' < "${a#file://}")" >> "$log" ;; esac; done; }
case "$*" in
  *wafv2*get-ip-set*LockToken*) echo tok-1 ;;
  *wafv2*get-ip-set*IPAddressVersion*) echo "${FAKE_VERSION:-IPV4}" ;;
  *wafv2*get-ip-set*Addresses*) [ -z "${FAKE_FAIL:-}" ] || exit 254; printf '%s\n' "$FAKE_CURRENT" ;;
  *wafv2*update-ip-set*) sent "$@"; echo '{"NextLockToken": "tok-2"}' ;;
  *describe-rule-group*UpdateToken) echo tok-1 ;;
  *describe-rule-group*RulesString) printf '%s\n' "$FAKE_RULE" ;;
  *describe-rule-group*'length(keys('*) echo "${FAKE_SETS:-1}" ;;
  *describe-rule-group*RuleOrder) echo "${FAKE_ORDER:-STRICT_ORDER}" ;;
  *describe-rule-group*Description) echo "${FAKE_DESC:-None}" ;;
  *describe-rule-group*KeyId) echo "${FAKE_KEY:-None}" ;;
  *describe-rule-group*Type) if [ -n "${FAKE_KEY:-}" ]; then echo CUSTOMER_KMS; else echo AWS_OWNED_KMS_KEY; fi ;;
  *describe-rule-group*Definition*) printf '%s\n' "$FAKE_CURRENT" ;;
  *update-rule-group*) sent "$@"; echo '{"UpdateToken": "tok-2"}' ;;
  *describe-network-acls*) printf '%s\n' "$FAKE_CURRENT" ;;
  *create-network-acl-entry*|*delete-network-acl-entry*) cat; echo '{"Return": true}' ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
`

// inShells runs a script in each shell there is, with run(env, args...)
// giving what it printed, what it asked of AWS and how it ended.
func inShells(t *testing.T, script string, f func(t *testing.T, run func(env []string, args ...string) (string, string, int))) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	for _, sh := range []string{"sh", "bash", "zsh", "dash"} {
		if _, err := exec.LookPath(sh); err != nil {
			continue
		}
		t.Run(sh, func(t *testing.T) {
			dir := t.TempDir()
			bin, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "tmp")
			for _, d := range []string{bin, tmp} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fakeAWS), 0o755); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "script.sh")
			if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			f(t, func(env []string, args ...string) (string, string, int) {
				os.Remove(filepath.Join(dir, "calls"))
				cmd := exec.Command(sh, append([]string{file}, args...)...)
				cmd.Env = append(append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_DIR="+dir, "TMPDIR="+tmp), env...)
				cmd.Stdin = strings.NewReader("y\n") // not read: the answer comes from the terminal
				out, err := cmd.CombinedOutput()
				calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
				code := 0
				if ee, ok := err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				} else if err != nil {
					t.Fatal(err)
				}
				if left, _ := os.ReadDir(tmp); len(left) != 0 {
					t.Errorf("it left %s behind", left[0].Name())
				}
				return string(out), string(calls), code
			})
		})
	}
}

func hasAll(t *testing.T, what, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s has no %q:\n%s", what, w, s)
		}
	}
}

func TestWAFScript(t *testing.T) {
	const long = "2001:0db8:0000:0000:0000:0000:0000:0007/128"
	add := wafScript("# Made from logs.", "REGIONAL", []string{"203.0.113.50/32", "198.51.100.7/32"}, []string{"2001:db8::7/128"}, false)
	inShells(t, add, func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		two := []string{"FAKE_CURRENT=198.51.100.7/32\t192.0.2.1/32"}
		out, calls, code := run(two, "--yes", "blocklist", "abc-123")
		if code != 0 || strings.Contains(calls, "--region") {
			t.Errorf("--yes: %d %s", code, calls)
		}
		hasAll(t, "--yes", out, "Adding 1 IPV4 address to blocklist (REGIONAL, 2 in it now):\n  203.0.113.50/32\n", "Done: blocklist holds 3 addresses.")
		hasAll(t, "--yes", calls, "wafv2 update-ip-set --lock-token tok-1 --addresses file://", " --name blocklist --scope REGIONAL --id abc-123\n",
			`sent: ["192.0.2.1/32","198.51.100.7/32","203.0.113.50/32"]`)

		// IPv6 sets get the IPv6 addresses; CloudFront's are in us-east-1.
		_, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT="}, "--yes", "v6", "id-6", "CLOUDFRONT")
		if code != 0 {
			t.Errorf("ipv6: %d", code)
		}
		hasAll(t, "ipv6", calls, "--name v6 --scope CLOUDFRONT --id id-6 --region us-east-1\n", `sent: ["2001:db8::7/128"]`)
		// AWS WAF lists them with every digit.
		out, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT=" + long}, "--yes", "v6", "id-6")
		if code != 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "already") {
			t.Errorf("ipv6 there already: %d %s %s", code, out, calls)
		}

		// Without --yes and no terminal to answer from, nothing changes.
		out, calls, code = run(two, "blocklist", "abc-123")
		if code == 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "Nothing changed.") {
			t.Errorf("no answer: %d %s %s", code, out, calls)
		}
		// Everything there already: no update.
		out, calls, code = run([]string{"FAKE_CURRENT=198.51.100.7/32\t203.0.113.50/32"}, "--yes", "blocklist", "abc-123")
		if code != 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "already") {
			t.Errorf("nothing new: %d %s %s", code, out, calls)
		}
		// AWS doesn't answer, or not with addresses: no update with what is
		// left, which would empty the set.
		if out, calls, code = run([]string{"FAKE_FAIL=1"}, "--yes", "blocklist", "abc-123"); code == 0 || strings.Contains(calls, "update-ip-set") {
			t.Errorf("no answer from AWS: %d %s %s", code, out, calls)
		}
		if out, calls, code = run([]string{`FAKE_CURRENT=192.0.2.1/32","0.0.0.0/1`}, "--yes", "blocklist", "abc-123"); code == 0 || strings.Contains(calls, "update-ip-set") {
			t.Errorf("odd answer from AWS: %d %s %s", code, out, calls)
		}
		// Wrong arguments.
		for _, args := range [][]string{{}, {"only-name"}, {"n", "i", "GLOBAL"}, {"n", "i", "REGIONAL", "extra"}} {
			if _, calls, code := run(nil, args...); code != 2 || calls != "" {
				t.Errorf("%q: %d %s", args, code, calls)
			}
		}
	})

	off := wafScript("# Made from logs.", "REGIONAL", []string{"203.0.113.50/32", "198.51.100.7/32"}, []string{"2001:db8::7/128"}, true)
	inShells(t, off, func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		out, calls, code := run([]string{"FAKE_CURRENT=198.51.100.7/32\t192.0.2.1/32\t192.0.2.0/28"}, "--yes", "blocklist", "abc-123")
		if code != 0 {
			t.Errorf("--yes: %d", code)
		}
		hasAll(t, "--yes", out, "Taking 1 IPV4 address off blocklist (REGIONAL, 3 in it now):\n  198.51.100.7/32\n", "Done: blocklist holds 2 addresses.")
		hasAll(t, "--yes", calls, `sent: ["192.0.2.0/28","192.0.2.1/32"]`)
		// All of them, one written long.
		_, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT=" + long}, "--yes", "v6", "id-6")
		if code != 0 || !strings.Contains(calls, "sent: []") {
			t.Errorf("ipv6: %d %s", code, calls)
		}
		for _, now := range []string{"192.0.2.1/32", "None", ""} {
			out, calls, code = run([]string{"FAKE_CURRENT=" + now}, "--yes", "blocklist", "abc-123")
			if code != 0 || strings.Contains(calls, "update-ip-set") || !strings.Contains(out, "None of them is in blocklist: nothing changed.") {
				t.Errorf("not there (%s): %d %s %s", now, code, out, calls)
			}
		}
		if out, calls, code = run([]string{"FAKE_CURRENT=198.51.100.7/32"}, "blocklist", "abc-123"); code == 0 || strings.Contains(calls, "update-ip-set") {
			t.Errorf("no answer: %d %s %s", code, out, calls)
		}
	})
}

// More addresses than fit in one argument of a program.
func TestWAFScriptLarge(t *testing.T) {
	var now, all []string
	for i := range 9999 {
		now = append(now, fmt.Sprintf("198.%d.%d.%d/32", 18+i/62500, i/250%250, i%250))
	}
	all = append(append(all, now...), "203.0.113.50/32")
	inShells(t, wafScript("# Made from logs.", "REGIONAL", all, nil, false), func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		// Most of the list in the environment, as much as one variable takes.
		have := strings.Join(now[:6000], "\t")
		out, calls, code := run([]string{"FAKE_CURRENT=" + have}, "--yes", "blocklist", "abc-123")
		if code != 0 || !strings.Contains(out, "Adding 4000 IPV4 addresses") || !strings.Contains(out, "holds 10000 addresses") || strings.Count(calls, `/32"`) != 10000 {
			t.Errorf("%d %.200s", code, out)
		}
		if _, _, code := run([]string{"FAKE_CURRENT=192.0.2.1/32"}, "--yes", "blocklist", "abc-123"); code == 0 {
			t.Error("more than an IP set takes")
		}
	})
}

func TestFirewallFiles(t *testing.T) {
	addrs := []string{"203.0.113.50/32", "2001:db8::7/128"}
	j, err := firewallJSON("Port scanners, from local-athena", addrs)
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		RuleGroupName, Type, Description string
		Capacity                         int
		RuleGroup                        firewallGroup
	}
	if err := json.Unmarshal(j, &g); err != nil {
		t.Fatal(err)
	}
	if g.RuleGroupName != "local-athena-blocklist" || g.Type != "STATEFUL" || g.Capacity < 1 || g.RuleGroup.StatefulRuleOptions.RuleOrder != "STRICT_ORDER" ||
		g.RuleGroup.RulesSource.RulesString != firewallRule || strings.Join(g.RuleGroup.RuleVariables.IPSets[firewallSet].Definition, " ") != strings.Join(addrs, " ") {
		t.Errorf("rule group: %s", j)
	}
	if len(firewallSet) > 32 || !strings.Contains(string(j), "$"+firewallSet+" any -> any any") {
		t.Errorf("rule: %s", j)
	}

	ours := "FAKE_RULE=" + firewallRule
	sent := func(t *testing.T, calls string) (g firewallGroup) {
		t.Helper()
		_, body, ok := strings.Cut(calls, "sent: ")
		if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &g); !ok || err != nil {
			t.Fatalf("what was sent: %v\n%s", err, calls)
		}
		if g.RulesSource.RulesString != firewallRule || len(g.RuleVariables.IPSets) != 1 {
			t.Errorf("sent: %s", body)
		}
		return g
	}
	inShells(t, firewallScript("# Made from logs.", addrs, false), func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		out, calls, code := run([]string{ours, "FAKE_CURRENT=192.0.2.1/32", "FAKE_DESC=Ours, and yours", "FAKE_KEY=arn:aws:kms:x"}, "--yes", "grp")
		if code != 0 {
			t.Fatalf("--yes: %d %s", code, out)
		}
		hasAll(t, "--yes", out, "Adding 2 addresses to grp (1 in it now):\n  203.0.113.50/32\n  2001:db8::7/128\n", "Done: grp holds 3 addresses.")
		hasAll(t, "--yes", calls, "update-rule-group --update-token tok-1 --rule-group-name grp --type STATEFUL --rule-group file://",
			"--description Ours, and yours --encryption-configuration Type=CUSTOMER_KMS,KeyId=arn:aws:kms:x\n")
		if g := sent(t, calls); g.StatefulRuleOptions.RuleOrder != "STRICT_ORDER" || strings.Join(g.RuleVariables.IPSets[firewallSet].Definition, " ") != "192.0.2.1/32 2001:db8::7/128 203.0.113.50/32" {
			t.Errorf("sent: %+v", g)
		}
		// Its own order is kept, and a description that names a file isn't sent.
		_, calls, _ = run([]string{ours, "FAKE_CURRENT=192.0.2.1/32", "FAKE_ORDER=None", "FAKE_DESC=file:///etc/hostname"}, "--yes", "grp")
		if g := sent(t, strings.ReplaceAll(calls, "\nsent: \n", "\n")); g.StatefulRuleOptions.RuleOrder != "DEFAULT_ACTION_ORDER" || strings.Contains(calls, "--description") || strings.Contains(calls, "--encryption") {
			t.Errorf("order: %s", calls)
		}
		for name, env := range map[string][]string{
			"other rules":    {"FAKE_RULE=pass tcp any any -> any 443 (sid:1;)", "FAKE_CURRENT=192.0.2.1/32"},
			"more variables": {ours, "FAKE_SETS=2", "FAKE_CURRENT=192.0.2.1/32"},
			"all there":      {ours, "FAKE_CURRENT=203.0.113.50/32\t2001:db8::7/128"},
			"not addresses":  {ours, `FAKE_CURRENT=192.0.2.1/32"`},
		} {
			if out, calls, code := run(env, "--yes", "grp"); strings.Contains(calls, "update-rule-group") || (code == 0) != (name == "all there") || !strings.Contains(strings.ToLower(out), "nothing changed") {
				t.Errorf("%s: %d %s %s", name, code, out, calls)
			}
		}
		if out, calls, code := run([]string{ours, "FAKE_CURRENT=192.0.2.1/32"}, "grp"); code == 0 || strings.Contains(calls, "update-rule-group") {
			t.Errorf("no answer: %d %s", code, out)
		}
		if _, calls, code := run(nil); code != 2 || calls != "" {
			t.Errorf("no arguments: %d", code)
		}
	})
	inShells(t, firewallScript("# Made from logs.", addrs, true), func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		out, calls, code := run([]string{ours, "FAKE_CURRENT=192.0.2.1/32\t2001:0db8:0000:0000:0000:0000:0000:0007/128"}, "--yes", "grp")
		if code != 0 {
			t.Fatalf("--yes: %d %s", code, out)
		}
		hasAll(t, "--yes", out, "Taking 1 address off grp (2 in it now):\n", "Done: grp holds 1 address.")
		if g := sent(t, calls); strings.Join(g.RuleVariables.IPSets[firewallSet].Definition, " ") != "192.0.2.1/32" {
			t.Errorf("sent: %+v", g)
		}
		if out, calls, code := run([]string{ours, "FAKE_CURRENT=203.0.113.50/32"}, "--yes", "grp"); code == 0 || strings.Contains(calls, "update-rule-group") || !strings.Contains(out, "delete it instead") {
			t.Errorf("all of them: %d %s", code, out)
		}
	})
}

func TestACLScripts(t *testing.T) {
	row := func(n int, action, proto, v4, v6 string) string {
		return strings.Join([]string{fmt.Sprint(n), action, proto, v4, v6}, "\t")
	}
	last := []string{row(32767, "deny", "-1", "0.0.0.0/0", "None"), row(32768, "deny", "-1", "None", "::/0")}
	env := func(rows ...string) []string {
		return []string{"FAKE_CURRENT=" + strings.Join(append(rows, last...), "\n")}
	}
	addrs := []string{"203.0.113.50/32", "2001:db8::7/128", "198.51.100.7/32", "203.0.113.51/32"}
	inShells(t, aclAddScript("# Made from logs.", addrs), func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		// Around the rules it has: 2 is taken, and one is denied already.
		out, calls, code := run(env(row(100, "allow", "-1", "0.0.0.0/0", "None"), row(2, "deny", "-1", "198.51.100.7/32", "None"), row(200, "deny", "6", "203.0.113.51/32", "None")), "--yes", "acl-1")
		if code != 0 {
			t.Fatalf("--yes: %d %s", code, out)
		}
		hasAll(t, "--yes", out, "Adding these inbound rules to acl-1 (3 in it now):\n  1: deny all traffic from 203.0.113.50/32\n  3: deny all traffic from 2001:db8::7/128\n  4: deny all traffic from 203.0.113.51/32\n",
			"Done: acl-1 denies 3 more addresses.")
		hasAll(t, "--yes", calls, "--network-acl-id acl-1 --ingress --rule-number 1 --protocol -1 --rule-action deny --cidr-block 203.0.113.50/32\n",
			"--rule-number 3 --protocol -1 --rule-action deny --ipv6-cidr-block 2001:db8::7/128\n")
		if strings.Contains(out, "don't fit") {
			t.Errorf("room for all: %s", out)
		}

		// Room for two more of 4, and then ahead of the first that allows.
		allow := row(3, "allow", "6", "0.0.0.0/0", "None")
		out, calls, code = run(env(allow, row(9, "allow", "-1", "None", "::/0")), "--yes", "acl-1", "4")
		if code != 0 || strings.Count(calls, "create-network-acl-entry") != 2 || !strings.Contains(out, "2 more don't fit.") {
			t.Errorf("two: %d %s", code, out)
		}
		out, calls, code = run(env(allow), "--yes", "acl-1")
		if code != 0 || strings.Count(calls, "create-network-acl-entry") != 2 || strings.Contains(calls, "--rule-number 3 ") {
			t.Errorf("before the first that allows: %d %s", code, out)
		}
		for name, e := range map[string][]string{"full": {"--yes", "acl-1", "1"}, "not asked": {"acl-1"}} {
			if out, calls, code := run(env(allow), e...); code == 0 || strings.Contains(calls, "create-network-acl-entry") {
				t.Errorf("%s: %d %s", name, code, out)
			}
		}
		// None that allows: then anywhere.
		if _, calls, code := run(env(), "--yes", "acl-1"); code != 0 || strings.Count(calls, "create-network-acl-entry") != 4 {
			t.Errorf("empty: %d %s", code, calls)
		}
		for _, args := range [][]string{{}, {"acl-1", "x"}, {"acl-1", "41"}, {"acl-1", "999"}, {"acl-1", "20", "3"}} {
			if _, calls, code := run(nil, args...); code != 2 || calls != "" {
				t.Errorf("%q: %d %s", args, code, calls)
			}
		}
	})
	inShells(t, aclRemoveScript("# Made from logs.", addrs), func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		// Only rules that deny one of them everything.
		out, calls, code := run(env(row(1, "deny", "-1", "203.0.113.50/32", "None"), row(2, "deny", "-1", "None", "2001:db8::7/128"), row(3, "deny", "-1", "192.0.2.1/32", "None"),
			row(4, "allow", "-1", "198.51.100.7/32", "None"), row(5, "deny", "6", "203.0.113.51/32", "None")), "--yes", "acl-1")
		if code != 0 || strings.Count(calls, "delete-network-acl-entry") != 2 {
			t.Errorf("--yes: %d %s", code, calls)
		}
		hasAll(t, "--yes", out, "Deleting these inbound rules of acl-1:\n  1: deny all traffic from 203.0.113.50/32\n  2: deny all traffic from 2001:db8::7/128\n", "Done: acl-1 denies 2 addresses less.")
		hasAll(t, "--yes", calls, "delete-network-acl-entry --network-acl-id acl-1 --ingress --rule-number 1\n", "--ingress --rule-number 2\n")
		if out, calls, code := run(env(), "--yes", "acl-1"); code != 0 || strings.Contains(calls, "delete") || !strings.Contains(out, "nothing changed") {
			t.Errorf("none: %d %s", code, out)
		}
		if _, calls, code := run(env(row(1, "deny", "-1", "203.0.113.50/32", "None")), "acl-1"); code == 0 || strings.Contains(calls, "delete") {
			t.Errorf("no answer: %d", code)
		}
	})
}
