package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
)

func TestBlockKeptAPI(t *testing.T) {
	store := filepath.Join(t.TempDir(), "x.blocklist.json")
	f := newTeamFixture(t, func(o *engine.Options) { o.BlockedPath = store })
	kept := func() any {
		t.Helper()
		code, out := f.do(t, f.teamURL, "GET", "/api/blocklist/kept", f.alice, "")
		if code != 200 {
			t.Errorf("kept: %d %v", code, out)
		}
		return out["kept"]
	}
	if k := kept(); k != nil {
		t.Errorf("nothing is kept: %v", k)
	}
	if code, _ := f.do(t, f.owner, "GET", "/api/blocklist/kept", "", ""); code != 403 {
		t.Errorf("no token: %d", code)
	}
	// Keeping one, and no longer, is the owner's.
	for _, path := range []string{"keep", "forget"} {
		if code, out := f.do(t, f.teamURL, "POST", "/api/blocklist/"+path, f.alice, `{"list":"203.0.113.50"}`); code != 403 || out["kind"] != "forbidden" {
			t.Errorf("alice, %s: %d %v", path, code, out)
		}
	}
	for _, bad := range []string{`{}`, `{"list":"hello"}`, `{"list":"203.0.113.50","from":"x"}`} {
		if code, out := f.do(t, f.owner, "POST", "/api/blocklist/keep", f.s.Token, bad); code != 400 || out["error"] == "" {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
	code, out := f.do(t, f.owner, "POST", "/api/blocklist/keep", f.s.Token, `{"list":"203.0.113.50 198.51.100.0/24","last":-1}`)
	if k, _ := out["kept"].(map[string]any); code != 200 || k["addresses"] != 2.0 || k["watched"] != false || k["file"] != nil || fmt.Sprint(kept()) != fmt.Sprint(out["kept"]) {
		t.Errorf("%d %v, then %v", code, out, kept())
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/blockcheck", f.alice, `{"kept":true,"last":-1}`); code != 200 || len(out["addresses"].([]any)) != 2 {
		t.Errorf("checked: %d %v", code, out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/blocklist/forget", f.s.Token, `{}`); code != 200 || out["kept"] != nil || kept() != nil {
		t.Errorf("%d %v", code, out)
	}
	if code, out := f.do(t, f.owner, "POST", "/api/blockcheck", f.s.Token, `{"kept":true}`); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "no block list is kept") {
		t.Errorf("checked with none: %d %v", code, out)
	}
}

// A rule on countries is kept beside the list, by the owner alone, and one
// doesn't take the other away.
func TestCountryRuleKeptAPI(t *testing.T) {
	store := filepath.Join(t.TempDir(), "x.blocklist.json")
	geo := t.TempDir()
	geoiptest.Write(t, filepath.Join(geo, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{"203.0.113.0/24": geoiptest.Country("BR", "Brazil")})
	db, err := geoip.Open(geo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := newTeamFixture(t, func(o *engine.Options) { o.BlockedPath, o.GeoIP = store, db })
	owner := func(path, body string) map[string]any {
		t.Helper()
		code, out := f.do(t, f.owner, "POST", "/api/blocklist/"+path, f.s.Token, body)
		if code != 200 {
			t.Fatalf("%s %s: %d %v", path, body, code, out)
		}
		return out
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/blocklist/keep", f.alice, `{"list":"BR, VN"}`); code != 403 || out["kind"] != "forbidden" {
		t.Errorf("alice: %d %v", code, out)
	}
	owner("keep", `{"list":"203.0.113.50","last":-1}`)
	out := owner("keep", `{"list":"only US, CA","last":-1}`)
	rule, _ := out["rule"].(map[string]any)
	if fmt.Sprint(rule["countries"]) != "[US CA]" || rule["only"] != true || rule["watched"] != false || rule["file"] != nil || out["kept"] == nil {
		t.Errorf("kept: %v", out)
	}
	// Alice sees and checks it, but can't take it away.
	if code, got := f.do(t, f.teamURL, "GET", "/api/blocklist/kept", f.alice, ""); code != 200 || fmt.Sprint(got) != fmt.Sprint(out) {
		t.Errorf("alice sees %d %v, want %v", code, got, out)
	}
	if code, got := f.do(t, f.teamURL, "POST", "/api/blockcheck", f.alice, `{"kept":true,"countries":true,"last":-1}`); code != 200 || fmt.Sprint(got["only"]) != "[US CA]" {
		t.Errorf("checked: %d %v", code, got)
	}
	if code, _ := f.do(t, f.teamURL, "POST", "/api/blocklist/forget", f.alice, `{"countries":true}`); code != 403 {
		t.Errorf("alice forgets it: %d", code)
	}
	if out := owner("forget", `{"countries":true}`); out["rule"] != nil || out["kept"] == nil {
		t.Errorf("forgot the rule: %v", out)
	}
	if code, got := f.do(t, f.owner, "POST", "/api/blockcheck", f.s.Token, `{"kept":true,"countries":true}`); code != 400 || !strings.Contains(fmt.Sprint(got["error"]), "country") {
		t.Errorf("checked with none: %d %v", code, got)
	}
	owner("keep", `{"list":"BR"}`)
	if out := owner("forget", `{}`); out["rule"] == nil || out["kept"] != nil {
		t.Errorf("forgot the list: %v", out)
	}
	for _, bad := range []string{`{"list":"only"}`, `{"list":"BR, XQ7"}`} {
		if code, got := f.do(t, f.owner, "POST", "/api/blocklist/keep", f.s.Token, bad); code != 400 || got["error"] == "" {
			t.Errorf("%s: %d %v", bad, code, got)
		}
	}
}

// --country-rule's is changed with the flag alone.
func TestCountryRuleFromFlagAPI(t *testing.T) {
	s, ts := setupWith(t, func(o *engine.Options) {
		o.BlockedPath, o.CountryRule = filepath.Join(t.TempDir(), "x.json"), "BR,VN"
	})
	for path, body := range map[string]string{"keep": `{"list":"US"}`, "forget": `{"countries":true}`} {
		if code, out := do(t, ts, "POST", "/api/blocklist/"+path, s.Token, body); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "--country-rule") {
			t.Errorf("%s: %d %v", path, code, out)
		}
	}
	// A block list still can be.
	_, out := do(t, ts, "POST", "/api/blocklist/keep", s.Token, `{"list":"203.0.113.51"}`)
	if rule, _ := out["rule"].(map[string]any); rule["file"] != true || fmt.Sprint(rule["countries"]) != "[BR VN]" || out["kept"] == nil {
		t.Errorf("%v", out)
	}
}

// --blocklist's list is changed in its file alone.
func TestBlockKeptFile(t *testing.T) {
	list := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(list, []byte("203.0.113.50"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, ts := setupWith(t, func(o *engine.Options) { o.BlockedPath, o.Blocklist = filepath.Join(t.TempDir(), "x.json"), list })
	for _, path := range []string{"keep", "forget"} {
		if code, out := do(t, ts, "POST", "/api/blocklist/"+path, s.Token, `{"list":"203.0.113.51"}`); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "--blocklist") {
			t.Errorf("%s: %d %v", path, code, out)
		}
	}
	if _, out := do(t, ts, "GET", "/api/blocklist/kept", s.Token, ""); out["kept"].(map[string]any)["file"] != true {
		t.Errorf("%v", out)
	}
	s, ts = setup(t) // and with nowhere to keep one, it says so
	if code, out := do(t, ts, "GET", "/api/blocklist/kept", s.Token, ""); code != 200 || out["kept"] != nil || out["problem"] == "" {
		t.Errorf("%d %v", code, out)
	}
}
