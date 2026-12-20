package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestRedactAPI(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 200, FilesPerDay: 2}); err != nil {
		t.Fatal(err)
	}
	rd := redact.New(bytes.Repeat([]byte{9}, 32))
	e, err := engine.Open(engine.Options{Source: dir, Redactor: rd})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })

	if code, out := do(t, ts, "GET", "/api/info", s.Token, ""); code != 200 || out["redact"] != true {
		t.Fatalf("info: %d %v", code, out["redact"])
	}
	items := `{"items":[{"col":"client_ip","value":"203.0.113.9"},{"filter":"user_agent","value":"curl/8"},{"value":"seen 203.0.113.9 twice"},{"col":"path","value":"/a/1?x=2"}]}`
	if code, _ := do(t, ts, "POST", "/api/redact", "", items); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/redact", s.Token, items)
	cl := rd.Value(redact.Client, "203.0.113.9")
	want := []any{cl, rd.AgentLabel("curl/8"), "seen " + cl + " twice", "/a/{n}"}
	if code != 200 || len(out["values"].([]any)) != 4 {
		t.Fatalf("redact: %d %v", code, out)
	}
	for i, v := range out["values"].([]any) {
		if v != want[i] {
			t.Errorf("value %d: %v, want %v", i, v, want[i])
		}
	}
	if code, out := do(t, ts, "POST", "/api/redact", s.Token, `{"items":`+strings.Repeat(`[`, 1)+`]`); code != 400 {
		t.Errorf("bad JSON: %d %v", code, out)
	}
	many, _ := json.Marshal(map[string]any{"items": make([]redact.Item, maxRedactItems+1)})
	if code, _ := do(t, ts, "POST", "/api/redact", s.Token, string(many)); code != 400 {
		t.Errorf("too many: %d", code)
	}

	// A label in a dashboard's filter; one that matches nothing here.
	code, out = do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1}`)
	if code != 200 {
		t.Fatal(code)
	}
	clients := out["panels"].(map[string]any)["clients"].(map[string]any)["result"].(map[string]any)
	ip := clients["rows"].([]any)[0].([]any)[0].(string)
	body, _ := json.Marshal(map[string]any{"last": -1, "filter": map[string]string{"client_ip": rd.Value(redact.Client, ip)}})
	if code, out := do(t, ts, "POST", "/api/dashboard", s.Token, string(body)); code != 200 {
		t.Errorf("labelled filter: %d %v", code, out["error"])
	}
	code, out = do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1,"filter":{"client_ip":"client-00000000"}}`)
	if code != 422 || out["kind"] != "unknown_label" || !strings.HasPrefix(out["error"].(string), "no client in this range") {
		t.Errorf("unknown label: %d %v", code, out)
	}

	// curl, redacted.
	code, out = do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1}`)
	reqs := out["panels"].(map[string]any)["requests"].(map[string]any)["result"].(map[string]any)
	var id string
	for i, c := range reqs["columns"].([]any) {
		if c == "trace_id" {
			id = reqs["rows"].([]any)[0].([]any)[i].(string)
		}
	}
	body, _ = json.Marshal(map[string]any{"id": id, "redact": true})
	code, out = do(t, ts, "POST", "/api/curl", s.Token, string(body))
	if cmd, _ := out["command"].(string); code != 200 || strings.Contains(cmd, " -A ") || strings.Contains(cmd, "?") {
		t.Errorf("redacted curl: %d %v", code, out)
	}

	// CSV, redacted.
	form := url.Values{"token": {s.Token}, "sql": {"SELECT client_ip, user_agent, elb_status_code FROM alb_logs LIMIT 20"}, "redact": {"1"}}
	res, err := http.PostForm(ts.URL+"/api/export", form)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	row := regexp.MustCompile(`^client-[0-9a-f]{8},(\(redacted\)|-|),[0-9]+$`)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if res.StatusCode != 200 || lines[0] != "client_ip,user_agent,elb_status_code" || len(lines) != 21 {
		t.Fatalf("redacted export: %d %q", res.StatusCode, b)
	}
	for _, l := range lines[1:] {
		if !row.MatchString(l) {
			t.Errorf("redacted row %q", l)
		}
	}
}

// Without a key, nothing is redacted, and the page is told so.
func TestRedactOff(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "GET", "/api/info", s.Token, ""); code != 200 || out["redact"] != false {
		t.Fatalf("info: %d %v", code, out["redact"])
	}
	code, out := do(t, ts, "POST", "/api/redact", s.Token, `{"items":[{"value":"x"}]}`)
	if code != 503 || out["kind"] != "no_redact" {
		t.Errorf("redact: %d %v", code, out)
	}
	form := url.Values{"token": {s.Token}, "sql": {"SELECT 1"}, "redact": {"1"}}
	res, err := http.PostForm(ts.URL+"/api/export", form)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 400 || !strings.Contains(string(b), "need the key") {
		t.Errorf("redacted export without a key: %d %s", res.StatusCode, b)
	}
}
