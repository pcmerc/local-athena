package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/engine"
)

const knownSet = `{\"IPSet\":{\"Name\":\"local-athena-known-good-ipv4\",\"Id\":\"a1\",\"IPAddressVersion\":\"IPV4\",\"Addresses\":[\"198.51.100.2/32\",\"203.0.113.9/32\"]}}`

// Comparing the allowlist with the IP sets in AWS, and keeping those for the
// digest, is the owner's alone: the allowlist is.
func TestAllowlistKnownAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte("198.51.100.2  # the payment partner\n192.0.2.77  # an uptime check\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := allowlist.Open(path, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f := newTeamFixture(t, func(o *engine.Options) {
		o.BlockedPath, o.Allowlist = filepath.Join(t.TempDir(), "x.blocklist.json"), a
	})
	for _, c := range [][3]string{{"POST", "compare", `{"sets":"` + knownSet + `"}`}, {"GET", "known", ""}, {"POST", "known/keep", `{"sets":"` + knownSet + `"}`}, {"POST", "known/forget", `{}`}} {
		if code, out := f.do(t, f.teamURL, c[0], "/api/allowlist/"+c[1], f.alice, c[2]); code != 403 || out["kind"] != "forbidden" || strings.Contains(fmt.Sprint(out), "192.0.2.77") {
			t.Errorf("alice, %s: %d %v", c[1], code, out)
		}
		if code, _ := f.do(t, f.owner, c[0], "/api/allowlist/"+c[1], "", c[2]); code != 403 {
			t.Errorf("no token, %s: %d", c[1], code)
		}
	}
	owner := func(method, path, body string) map[string]any {
		t.Helper()
		code, out := f.do(t, f.owner, method, "/api/allowlist/"+path, f.s.Token, body)
		if code != 200 {
			t.Fatalf("%s %s: %d %v", path, body, code, out)
		}
		return out
	}
	differs := func(what string, out map[string]any) {
		t.Helper()
		missing, _ := out["missing"].([]any)
		left, _ := out["left"].([]any)
		if len(missing) != 1 || len(left) != 1 || missing[0].(map[string]any)["address"] != "192.0.2.77" || left[0].(map[string]any)["address"] != "203.0.113.9" || left[0].(map[string]any)["why"] != "gone" {
			t.Errorf("%s: %v", what, out)
		}
	}
	differs("compared", owner("POST", "compare", `{"sets":"`+knownSet+`","last":-1}`))
	for _, bad := range []string{`{}`, `{"sets":"hello"}`, `{"sets":"","kept":true}`} {
		if code, out := f.do(t, f.owner, "POST", "/api/allowlist/compare", f.s.Token, bad); code != 400 || out["error"] == "" {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}

	if out := owner("GET", "known", ""); out["kept"] != nil || out["problem"] != nil {
		t.Errorf("nothing is kept: %v", out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/allowlist/known/keep", f.s.Token, `{"sets":"hello"}`); code != 400 || out["error"] == "" {
		t.Errorf("no sets: %d %v", code, out)
	}
	out := owner("POST", "known/keep", `{"sets":"`+knownSet+`"}`)
	if k, _ := out["kept"].(map[string]any); k["addresses"] != 2.0 || k["file"] != nil || fmt.Sprint(owner("GET", "known", "")["kept"]) != fmt.Sprint(k) {
		t.Errorf("kept: %v", out)
	}
	differs("the kept ones", owner("POST", "compare", `{"kept":true,"last":-1}`))
	// The team sees the block lists that are kept, and nothing of these.
	if code, out := f.do(t, f.teamURL, "GET", "/api/blocklist/kept", f.alice, ""); code != 200 || out["kept"] != nil || out["rule"] != nil || strings.Contains(fmt.Sprint(out), "known") {
		t.Errorf("alice sees: %d %v", code, out)
	}
	// The digest has the numbers for the owner, and no word of it for the team.
	for _, c := range []struct {
		base, token string
		says        bool
	}{{f.owner, f.s.Token, true}, {f.teamURL, f.alice, false}} {
		code, out := f.do(t, c.base, "POST", "/api/digest", c.token, `{}`)
		if text := fmt.Sprint(out); code != 200 || strings.Contains(text, "llowlist") != c.says || strings.Contains(text, "192.0.2.77") || strings.Contains(text, "203.0.113.9") {
			t.Errorf("digest, owner %v: %d %v", c.says, code, out)
		}
	}
	if out := owner("POST", "known/forget", `{}`); out["kept"] != nil {
		t.Errorf("forgotten: %v", out)
	}

	// Given as a block list, they are said to be what they are.
	if code, out := f.do(t, f.owner, "POST", "/api/blockcheck", f.s.Token, `{"list":"`+knownSet+`"}`); code != 400 || out["kind"] != "known_good" {
		t.Errorf("checked as a block list: %d %v", code, out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/unblock", f.s.Token, `{"list":"`+knownSet+`"}`); code != 400 || out["kind"] != "known_good" {
		t.Errorf("unblocked as a block list: %d %v", code, out)
	}
}

// Without an allowlist there is nothing to compare, and --known-good-sets' are
// changed in their file alone.
func TestAllowlistKnownOff(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/allowlist/compare", s.Token, `{"sets":"`+knownSet+`"}`); code != 409 || out["kind"] != "no_allowlist" {
		t.Errorf("no allowlist: %d %v", code, out)
	}
	sets := filepath.Join(t.TempDir(), "sets.json")
	if err := os.WriteFile(sets, []byte(strings.ReplaceAll(knownSet, `\"`, `"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := allowlist.Open(filepath.Join(t.TempDir(), "allowlist.txt"), allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, ts = setupWith(t, func(o *engine.Options) {
		o.BlockedPath, o.KnownSets, o.Allowlist = filepath.Join(t.TempDir(), "x.json"), sets, a
	})
	for path, body := range map[string]string{"keep": `{"sets":"` + knownSet + `"}`, "forget": `{}`} {
		if code, out := do(t, ts, "POST", "/api/allowlist/known/"+path, s.Token, body); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "--known-good-sets") {
			t.Errorf("%s: %d %v", path, code, out)
		}
	}
	if _, out := do(t, ts, "GET", "/api/allowlist/known", s.Token, ""); out["kept"].(map[string]any)["file"] != true {
		t.Errorf("%v", out)
	}
}
