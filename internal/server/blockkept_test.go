package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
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
