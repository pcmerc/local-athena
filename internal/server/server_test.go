package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

func setup(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith is setup with options of its own, set by mod.
func setupWith(t *testing.T, mod func(*engine.Options)) (*Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 200, FilesPerDay: 2}); err != nil {
		t.Fatal(err)
	}
	o := engine.Options{Source: dir}
	if mod != nil {
		mod(&o)
	}
	e, err := engine.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })
	return s, ts
}

func do(t *testing.T, ts *httptest.Server, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(res.Body)
	json.Unmarshal(b, &out)
	return res.StatusCode, out
}

// The page is served to anyone who can reach the port, so it must not
// carry the token; the token comes in the link (OpenURL).
func TestIndexHasNoToken(t *testing.T) {
	s, ts := setup(t)
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if strings.Contains(string(b), s.Token) || strings.Contains(string(b), "local-athena-token") {
		t.Fatal("the page carries the token")
	}
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "base-uri 'none'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	for h, want := range map[string]string{"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY"} {
		if got := res.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
	for _, p := range []string{"/app.js", "/boot.js", "/style.css", "/favicon.svg"} {
		r, _ := http.Get(ts.URL + p)
		if r.StatusCode != 200 {
			t.Fatalf("%s: %d", p, r.StatusCode)
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), s.Token) {
			t.Fatalf("%s carries the token", p)
		}
	}
}

func TestOpenURL(t *testing.T) {
	s := New(nil)
	if err := s.Listen("127.0.0.1", 0); err != nil {
		t.Fatal(err)
	}
	defer s.listener.Close()
	u := s.OpenURL()
	if !strings.HasPrefix(u, s.URL()+"#token=") || !strings.HasSuffix(u, s.Token) || len(s.Token) < 32 {
		t.Fatalf("OpenURL() = %q", u)
	}
}

// A token changed while the server runs (a kept token's reset) works at
// once, and the one before it stops working.
func TestSetToken(t *testing.T) {
	s, ts := setup(t)
	old := s.Token
	if code, _ := do(t, ts, "GET", "/api/status", old, ""); code != 200 {
		t.Fatalf("before: %d", code)
	}
	code, out := do(t, ts, "GET", "/api/status", "wrong", "")
	if msg, _ := out["error"].(string); code != 403 || !strings.Contains(msg, "with --keep-token it keeps one") {
		t.Fatalf("not kept: %d %v", code, out)
	}
	s.TokenKept = true
	s.SetToken("a-new-token-of-thirty-two-chars-x")
	if code, _ := do(t, ts, "GET", "/api/status", "a-new-token-of-thirty-two-chars-x", ""); code != 200 {
		t.Fatalf("new token: %d", code)
	}
	code, out = do(t, ts, "GET", "/api/status", old, "")
	if msg, _ := out["error"].(string); code != 403 || out["kind"] != "token" || !strings.Contains(msg, "until local-athena token reset makes a new one") {
		t.Fatalf("old token: %d %v", code, out)
	}
	if s.currentToken() != "a-new-token-of-thirty-two-chars-x" {
		t.Errorf("current token %q", s.currentToken()) // what OpenURL puts in the link
	}
}

func TestAPIAuth(t *testing.T) {
	_, ts := setup(t)
	if code, _ := do(t, ts, "GET", "/api/info", "", ""); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	if code, out := do(t, ts, "GET", "/api/info", "wrong", ""); code != 403 || out["kind"] != "token" {
		t.Fatalf("bad token: %d %v", code, out)
	}
	if code, _ := do(t, ts, "GET", "/api/status", "", ""); code != 403 {
		t.Fatalf("status, no token: %d", code)
	}
	// DNS rebinding: a foreign Host header is refused even with the token.
	s, ts2 := setup(t)
	req, _ := http.NewRequest("GET", ts2.URL+"/api/info", nil)
	req.Host = "evil.example.com"
	req.Header.Set(TokenHeader, s.Token)
	res, _ := http.DefaultClient.Do(req)
	if res.StatusCode != 403 {
		t.Fatalf("foreign host: %d", res.StatusCode)
	}
}

func TestHostAllowed(t *testing.T) {
	hn, _ := os.Hostname()
	// Bound to every interface, as in the Docker image: the check still holds.
	s := &Server{bindHost: "0.0.0.0"}
	for host, want := range map[string]bool{
		"localhost:8642":          true,
		"LOCALHOST":               true,
		"127.0.0.1:8642":          true,
		"[::1]:8642":              true,
		"192.168.1.20:8642":       true,
		"[fe80::1]:8642":          true,
		hn + ":8642":              true,
		"evil.example.com:8642":   false,
		"evil.example.com":        false,
		"localhost.evil.example":  false,
		"athena.internal.example": false,
		"":                        false,
	} {
		if got := s.hostAllowed(host); got != want {
			t.Errorf("hostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	s.AllowedHosts = []string{"Athena.Internal.Example"}
	if !s.hostAllowed("athena.internal.example:443") || s.hostAllowed("evil.example.com") {
		t.Error("AllowedHosts not honoured")
	}
	s.AllowedHosts = []string{"*"}
	if !s.hostAllowed("evil.example.com") {
		t.Error("* should allow any host")
	}
	// The bind name itself is always fine.
	s = &Server{bindHost: "athena.lan"}
	if !s.hostAllowed("athena.lan:8642") {
		t.Error("bind host refused")
	}
}

func TestQueryFlow(t *testing.T) {
	s, ts := setup(t)
	code, info := do(t, ts, "GET", "/api/info", s.Token, "")
	if code != 200 || info["table"] != "alb_logs" || len(info["samples"].([]any)) == 0 {
		t.Fatalf("info: %d %v", code, info)
	}
	code, out := do(t, ts, "POST", "/api/query", s.Token, `{"sql":"SELECT count(*) AS n FROM alb_logs;","limit":5}`)
	if code != 200 || out["rows"].([]any)[0].([]any)[0].(float64) != 200 {
		t.Fatalf("query: %d %v", code, out)
	}
	// What it would cost on Athena comes with it: the files of alb_logs.
	if a, ok := out["athena"].(map[string]any); !ok || a["files"].(float64) != 2 || a["cost"].(float64) <= 0 || a["price"].(float64) != engine.DefaultAthenaPrice {
		t.Fatalf("athena: %v", out["athena"])
	}
	if _, out = do(t, ts, "POST", "/api/query", s.Token, `{"sql":"SELECT 42"}`); out["athena"] != nil {
		t.Fatalf("athena for no table: %v", out["athena"])
	}
	code, out = do(t, ts, "POST", "/api/query", s.Token, `{"sql":"SELEC 1"}`)
	if code != 400 || out["kind"] != "sql" {
		t.Fatalf("bad sql: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/query", s.Token, `{"sql":"  ; "}`)
	if code != 400 {
		t.Fatalf("empty: %d %v", code, out)
	}
	code, out = do(t, ts, "GET", "/api/progress?id=nothing", s.Token, "")
	if code != 200 || out["done"] != true {
		t.Fatalf("progress: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/reload", s.Token, `{}`)
	if code != 200 || out["files_loaded_now"].(float64) != 0 || out["rows"].(float64) != 200 || out["generation"].(float64) != 1 { // nothing new
		t.Fatalf("reload: %d %v", code, out)
	}
	code, out = do(t, ts, "GET", "/api/status", s.Token, "")
	if code != 200 || out["generation"].(float64) != 1 || out["rows"].(float64) != 200 || out["follow"] != nil {
		t.Fatalf("status: %d %v", code, out)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/schema", nil)
	req.Header.Set(TokenHeader, s.Token)
	res, _ := http.DefaultClient.Do(req)
	var schema []engine.TableInfo
	json.NewDecoder(res.Body).Decode(&schema)
	if len(schema) < 2 || schema[0].Name != "alb_logs" || schema[0].Columns[0].Doc == "" {
		t.Fatalf("schema: %+v", schema)
	}
}

func TestExport(t *testing.T) {
	s, ts := setup(t)
	form := url.Values{"token": {s.Token}, "sql": {"SELECT elb_status_code, count(*) n FROM alb_logs GROUP BY 1 ORDER BY 1"}, "filename": {"../x y.csv"}}
	res, err := http.PostForm(ts.URL+"/api/export", form)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.HasPrefix(string(b), "elb_status_code,n\n") {
		t.Fatalf("export: %d %q", res.StatusCode, b)
	}
	if cd := res.Header.Get("Content-Disposition"); cd != `attachment; filename="..xy.csv"` {
		t.Fatalf("disposition %q", cd)
	}
	form.Set("token", "bad")
	if res, _ := http.PostForm(ts.URL+"/api/export", form); res.StatusCode != 403 {
		t.Fatalf("bad token export: %d", res.StatusCode)
	}
	form.Set("token", s.Token)
	form.Set("sql", "SELECT broken(")
	res, _ = http.PostForm(ts.URL+"/api/export", form)
	b, _ = io.ReadAll(res.Body)
	if res.StatusCode != 400 || !strings.Contains(string(b), "Export failed") {
		t.Fatalf("bad sql export: %d %s", res.StatusCode, b)
	}
}

func TestDashboardAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/dashboard", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1}`)
	if code != 200 {
		t.Fatalf("dashboard: %d %v", code, out)
	}
	panels := out["panels"].(map[string]any)
	for _, p := range []string{"totals", "series", "errors", "paths", "slow_paths", "targets", "clients", "user_agents", "ua_kinds"} {
		if _, ok := panels[p]; !ok {
			t.Errorf("panel %s missing", p)
		}
	}
	totals := panels["totals"].(map[string]any)["result"].(map[string]any)["rows"].([]any)[0].([]any)
	if totals[0].(float64) != 200 {
		t.Errorf("requests = %v, want 200", totals[0])
	}
	if out["from"] != out["data_from"] || out["bucket_seconds"].(float64) <= 0 {
		t.Errorf("range: %v - %v, bucket %v", out["from"], out["to"], out["bucket_seconds"])
	}
	code, out = do(t, ts, "POST", "/api/dashboard", s.Token, `{"from":"yesterday","to":"today"}`)
	if code != 400 || !strings.Contains(out["error"].(string), "yesterday") {
		t.Errorf("bad time: %d %v", code, out)
	}
}

// streamLines posts body to the dashboard stream and reads its lines.
func streamLines(t *testing.T, ts *httptest.Server, token, body string) (int, string, []map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+"/api/dashboard/stream", strings.NewReader(body))
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var lines []map[string]any
	dec := json.NewDecoder(res.Body)
	for {
		var m map[string]any
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, m)
	}
	return res.StatusCode, res.Header.Get("Content-Type"), lines
}

func TestDashboardStreamAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _, _ := streamLines(t, ts, "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	if code, _, _ := streamLines(t, ts, "nope", `{}`); code != 403 {
		t.Fatalf("wrong token: %d", code)
	}
	code, ctype, lines := streamLines(t, ts, s.Token, `{"last":-1}`)
	if code != 200 || ctype != "application/x-ndjson; charset=utf-8" || len(lines) < 3 {
		t.Fatalf("stream: %d %s, %d lines", code, ctype, len(lines))
	}
	d := lines[0]["dashboard"].(map[string]any)
	panels := d["panels"].(map[string]any)
	if panels["totals"] == nil || panels["series"] == nil {
		t.Fatalf("first line: %v", lines[0])
	}
	pending := map[string]bool{}
	for _, p := range d["pending"].([]any) {
		pending[p.(string)] = true
	}
	for _, m := range lines[1 : len(lines)-1] {
		name, _ := m["panel"].(string)
		if !pending[name] || m["result"] == nil || m["error"] != nil {
			t.Errorf("line %v", m)
		}
		delete(pending, name)
	}
	if len(pending) > 0 {
		t.Errorf("never sent: %v", pending)
	}
	if last := lines[len(lines)-1]; last["done"] != true || last["elapsed_ms"].(float64) <= 0 {
		t.Errorf("last line: %v", last)
	}
	// Errors before the first line are replies like any API's.
	code, _, lines = streamLines(t, ts, s.Token, `{"from":"yesterday","to":"today"}`)
	if code != 400 || len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), "yesterday") {
		t.Errorf("bad time: %d %v", code, lines)
	}
	code, _, lines = streamLines(t, ts, s.Token, `{"table":"nope"}`)
	if code != 400 || len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), "cannot chart") {
		t.Errorf("bad table: %d %v", code, lines)
	}
	code, _, _ = streamLines(t, ts, s.Token, `{"last":`)
	if code != 400 {
		t.Errorf("bad JSON: %d", code)
	}
}

func TestTraceAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/trace", "", `{"id":"x"}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1}`)
	if code != 200 || out["trace_id_column"] != "trace_id" {
		t.Fatalf("dashboard: %d %v", code, out["trace_id_column"])
	}
	res := out["panels"].(map[string]any)["requests"].(map[string]any)["result"].(map[string]any)
	var id string
	for i, c := range res["columns"].([]any) {
		if c == "trace_id" {
			id = res["rows"].([]any)[0].([]any)[i].(string)
		}
	}
	body, _ := json.Marshal(map[string]string{"id": id})
	code, out = do(t, ts, "POST", "/api/trace", s.Token, string(body))
	if code != 200 || out["id"] != id || out["table"] != "alb_logs" || out["request"] == nil || out["nearby"] == nil {
		t.Fatalf("trace: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/trace", s.Token, `{"id":"' OR 1=1 --"}`)
	if code != 404 || out["kind"] != "not_found" {
		t.Errorf("unknown id: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/trace", s.Token, `{}`)
	if code != 400 {
		t.Errorf("empty: %d %v", code, out)
	}
	// Asked for redacted, it is that or nothing: there is no key here.
	body, _ = json.Marshal(map[string]any{"id": id, "redact": true})
	if code, out = do(t, ts, "POST", "/api/trace", s.Token, string(body)); code == 200 || out["request"] != nil {
		t.Errorf("redacted, with no key: %d %v", code, out)
	}
}

func TestEventsAPI(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 50, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir, EventsPath: filepath.Join(t.TempDir(), "events.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })

	if code, _ := do(t, ts, "POST", "/api/events", "", `{"action":"add","time":"2026-12-15T14:05:00Z","label":"x"}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, ev := do(t, ts, "POST", "/api/events", s.Token, `{"action":"add","time":"2026-12-15T14:05Z","label":"Deploy <b>v2</b>\n"}`)
	if code != 200 || ev["label"] != "Deploy <b>v2</b>" || ev["time"] != "2026-12-15T14:05:00Z" || ev["id"] == "" {
		t.Fatalf("add: %d %v", code, ev)
	}
	for _, body := range []string{
		`{"action":"add","time":"soon","label":"x"}`,
		`{"action":"add","time":"2026-12-15T14:05Z","label":"  "}`,
		`{"action":"add","time":"2026-12-15T14:05Z","label":"` + strings.Repeat("x", 201) + `"}`,
		`{"action":"rename"}`,
	} {
		if code, out := do(t, ts, "POST", "/api/events", s.Token, body); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	// A timeline note: added with the event, edited later.
	id := ev["id"].(string)
	code, ed := do(t, ts, "POST", "/api/events", s.Token, `{"action":"edit","id":"`+id+`","time":"2026-12-15T14:06Z","label":"Deploy v2","note":"Saw 5xx on /pay.\r\nRolled back."}`)
	if code != 200 || ed["note"] != "Saw 5xx on /pay.\nRolled back." || ed["time"] != "2026-12-15T14:06:00Z" || ed["edited"] == nil || ed["id"] != id {
		t.Fatalf("edit: %d %v", code, ed)
	}
	for body, want := range map[string]int{
		`{"action":"edit","id":"nope","time":"2026-12-15T14:06Z","label":"x"}`:                                                  404,
		`{"action":"edit","id":"` + id + `","time":"2026-12-15T14:06Z","label":""}`:                                             400,
		`{"action":"edit","id":"` + id + `","time":"2026-12-15T14:06Z","label":"x","note":"` + strings.Repeat("n", 4001) + `"}`: 400,
		`{"action":"add","time":"2026-12-15T14:06Z","label":"x","note":"` + strings.Repeat("n\n", 101) + `"}`:                   400,
	} {
		if code, out := do(t, ts, "POST", "/api/events", s.Token, body); code != want {
			t.Errorf("%.80s: %d %v, want %d", body, code, out, want)
		}
	}
	if code, out := do(t, ts, "POST", "/api/events", s.Token, `{"action":"delete","id":"nope"}`); code != 404 {
		t.Fatalf("delete unknown: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/events", s.Token, `{"action":"delete","id":"`+ev["id"].(string)+`"}`); code != 200 || out["deleted"] != true {
		t.Fatalf("delete: %d %v", code, out)
	}
	if code, info := do(t, ts, "GET", "/api/info", s.Token, ""); code != 200 || info["events"].(map[string]any)["editable"] != true {
		t.Fatalf("info: %v", info["events"])
	}
}

func TestSavedQueriesAPI(t *testing.T) {
	s, ts := setup(t)
	// Off: the list says so, the rest are 404.
	code, out := do(t, ts, "GET", "/api/queries", s.Token, "")
	if code != 200 || out["enabled"] != false {
		t.Fatalf("off list: %d %v", code, out)
	}
	if code, _ := do(t, ts, "PUT", "/api/queries/x", s.Token, `{"sql":"select 1"}`); code != 404 {
		t.Fatalf("off save: %d", code)
	}

	dir := filepath.Join(t.TempDir(), "queries")
	s.Queries = queries.New(dir)
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		if code, _ := do(t, ts, m, "/api/queries/x", "", `{"sql":"select 1"}`); code != 403 {
			t.Fatalf("%s without the token: %d", m, code)
		}
	}
	if code, out := do(t, ts, "PUT", "/api/queries/Slow%20paths", s.Token, `{"sql":"-- Slowest paths\nselect 1"}`); code != 200 ||
		out["name"] != "Slow paths" || out["description"] != "Slowest paths" {
		t.Fatalf("save: %d %v", code, out)
	}
	if code, out := do(t, ts, "PUT", "/api/queries/Slow%20paths", s.Token, `{"sql":"select 2"}`); code != 409 || out["kind"] != "exists" {
		t.Fatalf("save over: %d %v", code, out)
	}
	if code, out := do(t, ts, "PUT", "/api/queries/Slow%20paths", s.Token, `{"sql":"select 2","replace":true}`); code != 200 || out["sql"] != "select 2\n" {
		t.Fatalf("replace: %d %v", code, out)
	}
	code, out = do(t, ts, "GET", "/api/queries", s.Token, "")
	if qs, _ := out["queries"].([]any); code != 200 || out["enabled"] != true || out["dir"] != dir || len(qs) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	if code, out := do(t, ts, "GET", "/api/queries/Slow%20paths", s.Token, ""); code != 200 || out["sql"] != "select 2\n" {
		t.Fatalf("get: %d %v", code, out)
	}
	// Names that are paths never reach the file system.
	for _, p := range []string{"..%2Fevil", "%2E%2E", ".hidden", "a%5Cb", "CON", "a%00b"} {
		if code, out := do(t, ts, "PUT", "/api/queries/"+p, s.Token, `{"sql":"select 1"}`); code != 400 && code != 404 {
			t.Errorf("save %s: %d %v", p, code, out)
		}
	}
	if code, _ := do(t, ts, "PUT", "/api/queries/empty", s.Token, `{"sql":"  "}`); code != 400 {
		t.Errorf("save empty: %d", code)
	}
	if ents, _ := os.ReadDir(filepath.Dir(dir)); len(ents) != 1 {
		t.Errorf("files next to the folder: %v", ents)
	}
	if code, _ := do(t, ts, "DELETE", "/api/queries/Slow%20paths", s.Token, ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, out := do(t, ts, "GET", "/api/queries/Slow%20paths", s.Token, ""); code != 404 || out["kind"] != "not_found" {
		t.Fatalf("get after delete: %d %v", code, out)
	}
}

// A query with a pinned one's placeholders runs in the editor too, over the
// range and filters of the dashboard the page sends along.
func TestQueryFilledIn(t *testing.T) {
	s, ts := setup(t)
	ask := func(sql, dash string) map[string]any {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"sql": sql, "dashboard": json.RawMessage(dash)})
		code, out := do(t, ts, "POST", "/api/query", s.Token, string(body))
		if code != 200 {
			t.Fatalf("%s: %d %v", sql, code, out)
		}
		return out
	}
	all := ask("SELECT count(*) AS n FROM {table} WHERE time >= {from} AND time < {to} AND {filter}", `{"last":-1}`)
	f := all["filled"].(map[string]any)
	if fmt.Sprint(f["uses"]) != "[{filter} {from} {table} {to}]" || f["table"] != "alb_logs" || f["filters"] != 0.0 || !strings.Contains(f["sql"].(string), "FROM alb_logs WHERE time >= TIMESTAMP '") {
		t.Errorf("filled in: %v", f)
	}
	n := all["rows"].([]any)[0].([]any)[0].(float64)
	if got := ask("SELECT count(*) FROM alb_logs", `{}`); got["filled"] != nil || got["rows"].([]any)[0].([]any)[0] != n || n == 0 {
		t.Errorf("%v of the dashboard's %v rows: %v", got["rows"], n, got["filled"])
	}
	bad := ask("SELECT count(*) FROM alb_logs WHERE {filter}", `{"last":-1,"filter":{"status":"5xx"}}`)
	if f = bad["filled"].(map[string]any); f["filters"] != 1.0 || !strings.Contains(f["sql"].(string), "BETWEEN 500 AND 599") || bad["rows"].([]any)[0].([]any)[0].(float64) >= n {
		t.Errorf("with a filter: %v %v", bad["rows"], f)
	}
	// What Athena would read is of the query as it ran: some days of it.
	if bad["athena"] == nil || ask("SELECT time_bucket({bucket}, time) AS t, count(*) FROM alb_logs GROUP BY 1", `{"last":-1}`)["athena"] == nil {
		t.Error("no cost on Athena")
	}
	// A filter is a value, whatever is in it.
	if f = ask("SELECT count(*) FROM alb_logs WHERE {filter}", `{"last":-1,"filter":{"path":"/x' OR 1=1 --"}}`); f["rows"].([]any)[0].([]any)[0] != 0.0 {
		t.Errorf("a filter with a quote in it: %v", f)
	}
	for body, want := range map[string]string{
		`{"sql":"SELECT {from}","dashboard":{"table":"nope"}}`:                  "the query has {from} in it, which the dashboard fills in",
		`{"sql":"SELECT {from}","dashboard":{"from":"yesterday","to":"today"}}`: "the query has {from} in it",
		`{"sql":"SELECT {when}"}`:                                               "syntax error",
	} {
		if code, out := do(t, ts, "POST", "/api/query", s.Token, body); code != 400 || !strings.Contains(out["error"].(string), want) {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
}

func TestPanelsAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/panels", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	// Saved queries off: no panels.
	if code, out := do(t, ts, "POST", "/api/panels", s.Token, `{"last":-1}`); code != 200 || len(out["panels"].([]any)) != 0 {
		t.Fatalf("off: %d %v", code, out)
	}
	s.Queries = queries.New(filepath.Join(t.TempDir(), "queries"))
	for name, sql := range map[string]string{
		"b statuses": "-- Statuses\n-- panel: bar\nSELECT elb_status_code, count(*) AS n FROM {table} WHERE time >= {from} AND time < {to} AND {filter} GROUP BY 1",
		"a plain":    "SELECT 1",
	} {
		if _, err := s.Queries.Save(name, sql, false); err != nil {
			t.Fatal(err)
		}
	}
	code, out := do(t, ts, "POST", "/api/panels", s.Token, `{"last":-1,"filter":{"status":"5xx"}}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	ps := out["panels"].([]any)
	if len(ps) != 1 {
		t.Fatalf("panels: %v", ps)
	}
	p := ps[0].(map[string]any)
	if p["name"] != "b statuses" || p["show"] != "bar" || p["description"] != "Statuses" || p["error"] != nil ||
		!strings.Contains(p["sql"].(string), "BETWEEN 500 AND 599") {
		t.Errorf("%v", p)
	}
	if code, out := do(t, ts, "POST", "/api/panels", s.Token, `{"from":"yesterday","to":"today"}`); code != 400 {
		t.Errorf("bad range: %d %v", code, out)
	}
}

func TestCostAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/cost", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/cost", s.Token, `{"last":-1,"filter":{"status":"5xx"}}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	c := out["cost"].(map[string]any)
	if c["kind"] != "alb" || c["total"].(float64) <= 0 || len(c["items"].([]any)) == 0 || fmt.Sprint(c["ignored"]) != "[status]" {
		t.Errorf("%v", c)
	}
	if code, out := do(t, ts, "POST", "/api/cost", s.Token, `{"from":"yesterday","to":"today"}`); code != 400 {
		t.Errorf("bad range: %d %v", code, out)
	}
}

func TestBlocklistAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/blocklist", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/blocklist", s.Token, `{"last":-1}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	files := out["files"].([]any)
	if len(files) == 0 || files[0].(map[string]any)["name"] != "local-athena-suspects.csv" {
		t.Errorf("files: %v", files)
	}
	for _, k := range []string{"ipv4", "ipv6", "skipped"} {
		if _, ok := out[k].([]any); !ok {
			t.Errorf("%s: %v", k, out[k])
		}
	}
	if out["for"] != "aws" {
		t.Errorf("for %v", out["for"])
	}
	if code, out := do(t, ts, "POST", "/api/blocklist", s.Token, `{"last":-1,"for":"haproxy"}`); code != 200 || out["for"] != "haproxy" || out["scope"] != nil {
		t.Errorf("for HAProxy: %d %v", code, out)
	}
	for _, bad := range []string{`{"filter":{"ua_kind":"x"}}`, `{"last":-1,"scope":"global"}`, `{"last":-1,"for":"iptables"}`, `{"last":-1,"network":"10.0.0.0/24"}`, `{"last":-1,"network":"hello"}`, `{"last":-1,"network":"192.88.7.0/24"}`, `{"table":"none","last":-1,"network":"203.0.113.0/24"}`} {
		if code, out := do(t, ts, "POST", "/api/blocklist", s.Token, bad); code != 400 || out["error"] == "" {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
	client, err := s.Engine.Query(context.Background(), "SELECT CAST(client_ip AS VARCHAR), ip_network(client_ip) FROM alb_logs WHERE NOT ip_in(client_ip, '10.0.0.0/8') LIMIT 1", 1, "")
	if err != nil || len(client.Rows) != 1 {
		t.Fatalf("a client: %+v %v", client, err)
	}
	code, out = do(t, ts, "POST", "/api/blocklist", s.Token, fmt.Sprintf(`{"last":-1,"network":%q,"whole":true,"scope":"cloudfront"}`, client.Rows[0][1]))
	if code != 200 || out["scope"] != "CLOUDFRONT" || fmt.Sprint(out["ipv4"]) != fmt.Sprintf("[%v]", client.Rows[0][1]) || out["network"].(map[string]any)["whole"] != true {
		t.Errorf("a network: %d %v", code, out)
	}
}

func TestRateLimitAPI(t *testing.T) {
	_, plain := setup(t)
	if code, _ := do(t, plain, "POST", "/api/ratelimit", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 2000, FilesPerDay: 2, Format: "alb", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })
	code, out := do(t, ts, "POST", "/api/ratelimit", s.Token, `{"last":-1,"page":"/api/login","window":60}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	file, _ := out["file"].(map[string]any)
	if text := fmt.Sprint(file["text"]); out["page"] != "/api/login" || !strings.Contains(text, `"Count": {}`) || !strings.Contains(text, `"EvaluationWindowSec": 60`) || strings.Contains(text, `"Block"`) {
		t.Errorf("%v", out)
	}
	for _, body := range []string{`{"last":-1,"window":61}`, `{"last":-1,"limit":1}`, `{"last":-1,"limit":"x"}`, `{"last":-1,"table":"nope"}`, `{"last":-1,"page":"` + strings.Repeat("x", 5000) + `"}`} {
		if code, out := do(t, ts, "POST", "/api/ratelimit", s.Token, body); code != 400 {
			t.Errorf("%.60s: %d %v", body, code, out)
		}
	}
}

func TestRateCheckAPI(t *testing.T) {
	_, plain := setup(t)
	if code, _ := do(t, plain, "POST", "/api/ratecheck", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	dir := t.TempDir()
	var lines strings.Builder
	for i := range 30 {
		fmt.Fprintf(&lines, "198.51.100.9 - - [15/Dec/2026:10:00:%02d +0000] \"GET /login HTTP/1.1\" %d 153 \"-\" \"curl/8.5.0\"\n", i, map[bool]int{true: 200, false: 429}[i < 5])
	}
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })
	code, out := do(t, ts, "POST", "/api/ratecheck", s.Token, `{"last":-1,"page":"/login","window":60,"limit":5}`)
	if code != 200 || fmt.Sprint(out["turned_away"]) != "25" || fmt.Sprint(out["addresses"]) != "1" || out["page"] != "/login" || len(out["files"].([]any)) != 1 || len(out["clients"].([]any)) != 1 {
		t.Errorf("%d %v", code, out)
	}
	for _, body := range []string{`{"last":-1,"window":-1}`, `{"last":-1,"window":100000}`, `{"last":-1,"limit":-1}`, `{"last":-1,"limit":"x"}`, `{"last":-1,"table":"nope"}`, `{"last":-1,"page":"` + strings.Repeat("x", 5000) + `"}`} {
		if code, out := do(t, ts, "POST", "/api/ratecheck", s.Token, body); code != 400 {
			t.Errorf("%.60s: %d %v", body, code, out)
		}
	}
}

func TestRateLimitByFingerprintAPI(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 3000, FilesPerDay: 2, Format: "waf", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })
	code, out := do(t, ts, "POST", "/api/ratelimit", s.Token, `{"last":-1,"by":"fingerprint","window":60,"page":"/api/search"}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	file, _ := out["file"].(map[string]any)
	if text := strings.Join(strings.Fields(fmt.Sprint(file["text"])), " "); out["by"] != "fingerprint" || fmt.Sprint(out["bys"]) != "[address fingerprint]" || len(out["prints"].([]any)) == 0 ||
		!strings.Contains(text, `"AggregateKeyType": "CUSTOM_KEYS"`) || !strings.Contains(text, `"JA4Fingerprint": { "FallbackBehavior": "NO_MATCH" }`) || !strings.Contains(text, `"Count": {}`) {
		t.Errorf("%v", out)
	}
	if code, out := do(t, ts, "POST", "/api/ratelimit", s.Token, `{"last":-1,"by":"moon"}`); code != 400 {
		t.Errorf("by the moon: %d %v", code, out)
	}
}

func TestBotRuleAPI(t *testing.T) {
	_, plain := setup(t)
	if code, _ := do(t, plain, "POST", "/api/botrule", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 2000, FilesPerDay: 2, Format: "waf", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(engine.Options{Source: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(e)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); e.Close() })
	code, out := do(t, ts, "POST", "/api/botrule", s.Token, `{"last":-1}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	file, _ := out["file"].(map[string]any)
	prints := out["fingerprints"].([]any)
	if len(prints) < 3 || !strings.Contains(fmt.Sprint(file["text"]), `"Count": {}`) || !strings.HasPrefix(fmt.Sprint(out["name"]), "local-athena-bots-20") {
		t.Errorf("%v", out)
	}
	// None ticked is none, not the ones that look like a bot.
	if code, out = do(t, ts, "POST", "/api/botrule", s.Token, `{"last":-1,"fingerprints":[]}`); code != 200 || out["file"] != nil {
		t.Errorf("none: %d %v", code, out["file"])
	}
	many := strings.TrimSuffix(strings.Repeat(`"x",`, engine.MaxBotRule+1), ",")
	for _, body := range []string{`{"last":-1,"fingerprints":[` + many + `]}`, `{"last":-1,"fingerprints":"x"}`, `{"filter":{"action":"\u0000"}}`} {
		if code, out := do(t, ts, "POST", "/api/botrule", s.Token, body); code != 400 {
			t.Errorf("%.60s: %d %v", body, code, out)
		}
	}
	// A client's page has its fingerprint, and a bot's others.
	bot := ""
	for _, p := range prints {
		if m := p.(map[string]any); m["looks_like"] == "changes address" {
			bot = m["fingerprint"].(string)
		}
	}
	res, err := e.Query(context.Background(), "SELECT CAST(client_ip AS VARCHAR) FROM waf_logs WHERE ja4fingerprint = '"+bot+"' LIMIT 1", 1, "")
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("no client of %q: %v", bot, err)
	}
	code, out = do(t, ts, "POST", "/api/client", s.Token, fmt.Sprintf(`{"client":%q}`, res.Rows[0][0]))
	if list, _ := out["fingerprints"].([]any); code != 200 || len(list) != 1 || list[0].(map[string]any)["fingerprint"] != bot || len(list[0].(map[string]any)["others"].([]any)) < 5 {
		t.Errorf("client: %d %v", code, out["fingerprints"])
	}
}

// The digest page: a day of the logs, all of them or one, redacted or not.
func TestDigestAPI(t *testing.T) {
	_, plain := setup(t)
	if code, _ := do(t, plain, "POST", "/api/digest", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	dir := t.TempDir()
	for _, f := range []string{"waf", "cloudtrail"} {
		if _, err := sample.Write(dir, sample.Options{Days: 2, Rows: 2000, FilesPerDay: 2, Format: f, Scanners: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, rd := range []*redact.Redactor{redact.New(bytes.Repeat([]byte{7}, 32)), nil} {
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
		if rd == nil { // no key, no copy
			if code, out := do(t, ts, "POST", "/api/digest", s.Token, `{"redact":true}`); code != 503 || out["kind"] != "no_redact" || out["text"] != nil {
				t.Errorf("no key: %d %v", code, out)
			}
			continue
		}
		code, out := do(t, ts, "POST", "/api/digest", s.Token, `{}`)
		text, _ := out["text"].(string)
		secs, _ := out["sections"].([]any)
		if code != 200 || !strings.HasPrefix(text, "Digest, ") || strings.Contains(text, "No alerts") || len(secs) != 2 || out["redacted"] != false || !strings.Contains(text, "alice") {
			t.Fatalf("%d %v", code, out)
		}
		one := secs[0].(map[string]any)
		if one["table"] == "" || strings.HasPrefix(one["head"].(string), one["table"].(string)) || len(one["lines"].([]any)) == 0 || strings.HasPrefix(one["lines"].([]any)[0].(string), " ") {
			t.Errorf("a section: %v", one)
		}
		code, out = do(t, ts, "POST", "/api/digest", s.Token, `{"redact":true}`)
		if all := fmt.Sprint(out); code != 200 || out["redacted"] != true || !strings.HasPrefix(all[strings.Index(all, "text:"):], "text:Redacted digest, ") || strings.Contains(all, "alice") ||
			regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+\b`).MatchString(all) {
			t.Errorf("redacted: %d %v", code, out)
		}
		day := out["from"].(string)[:10] // the logs' last day but one, all of it
		code, out = do(t, ts, "POST", "/api/digest", s.Token, fmt.Sprintf(`{"day":%q,"table":"waf_logs"}`, day))
		if secs, _ = out["sections"].([]any); code != 200 || len(secs) != 1 || out["from"] != day+"T00:00:00Z" || len(out["tables"].([]any)) != 2 {
			t.Errorf("a day: %d %v", code, out)
		}
		// The same day as it is in Tokyo, nine hours ahead all year; and the
		// last 24 hours, told in its time.
		code, out = do(t, ts, "POST", "/api/digest", s.Token, fmt.Sprintf(`{"day":%q,"tz":"Asia/Tokyo","table":"waf_logs"}`, day))
		at, _ := time.Parse(time.DateOnly, day)
		if at = at.Add(-9 * time.Hour); code != 200 || out["from"] != at.Format(time.RFC3339) || out["to"] != at.AddDate(0, 0, 1).Format(time.RFC3339) || !strings.HasSuffix(out["title"].(string), " 00:00 JST") {
			t.Errorf("a day in Tokyo: %d %v", code, out)
		}
		if code, out = do(t, ts, "POST", "/api/digest", s.Token, `{"tz":"Asia/Tokyo","table":"waf_logs"}`); code != 200 || !strings.HasSuffix(out["title"].(string), " JST") || strings.HasPrefix(out["from"].(string), at.Format("2006-01-02T15")) {
			t.Errorf("the last day in Tokyo's time: %d %v", code, out)
		}
		for _, body := range []string{`{"tz":"Mars/Base"}`, `{"tz":"../../etc/passwd"}`, `{"tz":"/etc/localtime"}`, `{"day":"2026-12-15","tz":"Asia/Tokyo UTC"}`, `{"day":"2026-12-15 UTC UTC"}`, `{"day":"2199-01-01"}`, `{"day":"x"}`, `{"table":"nosuch"}`, `{"table":"waf_logs; DROP TABLE waf_logs"}`, `{"day":7}`} {
			if code, out := do(t, ts, "POST", "/api/digest", s.Token, body); code != 400 || out["text"] != nil {
				t.Errorf("%s: %d %v", body, code, out)
			}
		}
	}
}

func TestDeployCompareAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/deploy-compare", "", `{}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	code, d := do(t, ts, "POST", "/api/dashboard", s.Token, `{"last":-1}`)
	if code != 200 {
		t.Fatalf("%d %v", code, d)
	}
	from, _ := time.Parse(time.RFC3339, d["data_from"].(string))
	to, _ := time.Parse(time.RFC3339, d["data_to"].(string))
	at := from.Add(to.Sub(from) / 2).Format(time.RFC3339)
	code, out := do(t, ts, "POST", "/api/deploy-compare", s.Token, `{"at":"`+at+`","window":120}`)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if out["at"] != at || out["window"] != 120.0 || len(out["sides"].([]any)) < 2 || out["paths"] == nil || out["verdict"] == "" {
		t.Errorf("%v", out)
	}
	for _, body := range []string{`{"at":"yesterday"}`, `{"at":"` + at + `","window":2}`, `{"at":"1999-01-01T00:00:00Z"}`} {
		if code, out := do(t, ts, "POST", "/api/deploy-compare", s.Token, body); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
}

func TestBacktestAPI(t *testing.T) {
	s, ts := setup(t)
	if code, _ := do(t, ts, "POST", "/api/backtest", "", `{"rule":"5xx>2%"}`); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	// About 8 requests an hour: under 1000 from the first check to the last.
	code, out := do(t, ts, "POST", "/api/backtest", s.Token, `{"rule":"requests<1000/1h"}`)
	res, _ := out["results"].([]any)
	if code != 200 || len(res) != 1 {
		t.Fatalf("backtest: %d %v", code, out)
	}
	r := res[0].(map[string]any)
	eps, _ := r["episodes"].([]any)
	if r["rule"] != "requests<1000/1h" || r["table"] != "alb_logs" || r["fired"] != 1.0 || len(eps) != 1 || r["checks"].(float64) < 60 {
		t.Fatalf("result: %v", r)
	}
	if ep := eps[0].(map[string]any); ep["end"] != nil || ep["start"] == "" {
		t.Errorf("episode: %v", ep)
	}
	// An objective: its fast and slow burns, over the stretch asked for.
	code, out = do(t, ts, "POST", "/api/backtest", s.Token, `{"rule":"availability=99%","from":"2026-12-15T12:00:00Z","to":"2026-12-15T18:00:00Z","table":"alb_logs"}`)
	if res, _ := out["results"].([]any); code != 200 || len(res) != 2 || res[0].(map[string]any)["from"] != "2026-12-15T12:00:00Z" {
		t.Fatalf("objective: %d %v", code, out)
	}
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"rule":"5xx>"}`, 400},
		{`{"rule":""}`, 400},
		{`{"rule":"5xx>2%","from":"yesterday"}`, 400},
		{`{"rule":"5xx>2%","table":"nope"}`, 400},
		{`{"rule":"5xx>2%","from":"2026-12-15T12:00:00Z","to":"2026-12-15T11:00:00Z"}`, 400},
	} {
		if code, out := do(t, ts, "POST", "/api/backtest", s.Token, c.body); code != c.code {
			t.Errorf("%s: %d %v, want %d", c.body, code, out, c.code)
		}
	}
	// One test at a time.
	s.backtesting.Lock()
	code, out = do(t, ts, "POST", "/api/backtest", s.Token, `{"rule":"5xx>2%"}`)
	s.backtesting.Unlock()
	if code != 429 {
		t.Errorf("while busy: %d %v", code, out)
	}
}

// TestHiddenPathsAPI hides a path from the page, as its Hide… does: the
// pattern goes in the file, the logs are read again, and nothing the page
// can ask for has the path any more.
func TestHiddenPathsAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	f, err := hidepaths.Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	s, ts := setupWith(t, func(o *engine.Options) { o.Hide = f })
	info := func() map[string]any {
		t.Helper()
		code, out := do(t, ts, "GET", "/api/info", s.Token, "")
		if code != 200 {
			t.Fatal(code, out)
		}
		h, _ := out["hide_paths"].(map[string]any)
		return h
	}
	if h := info(); h["file"] != path || h["can_add"] != true || h["active"] != false {
		t.Errorf("info: %v", h)
	}
	sql := func(q string) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"sql": q})
		return do(t, ts, "POST", "/api/query", s.Token, string(b))
	}
	const byPath = "SELECT regexp_extract(request_url, '://[^/]+(/[^?]*)', 1), count(*) FROM alb_logs GROUP BY 1 ORDER BY 1"
	code, before := sql(byPath)
	if code != 200 || !strings.Contains(fmt.Sprint(before["rows"]), "/api/items") {
		t.Fatalf("before: %d %v", code, before)
	}
	// Until something is hidden, the owner's SQL can do as it likes.
	if code, out := sql("CREATE TEMP TABLE mine AS SELECT 1"); code != 200 {
		t.Errorf("SQL with nothing hidden: %d %v", code, out)
	}

	code, out := do(t, ts, "POST", "/api/hidden-paths", s.Token, `{"path":"/api/items/{n}"}`)
	picks, _ := out["suggest"].([]any)
	if code != 200 || out["file"] != path || out["strict"] != false || len(picks) == 0 || len(out["rules"].([]any)) != 0 {
		t.Fatalf("list: %d %v", code, out)
	}
	if p := picks[0].(map[string]any); p["pattern"] != "/api/items/*" || p["shown"] != "/api/items/{hidden}" {
		t.Errorf("suggested: %v", p)
	}
	for _, body := range []string{`{"pattern":""}`, `{"pattern":"/"}`, `{"pattern":"api"}`, `{"pattern":"/a\n/b"}`, `{"pattern":"/a b"}`, `{"pattern":"strict"}`} {
		if code, out := do(t, ts, "POST", "/api/hidden-paths/add", s.Token, body); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if p := picks[len(picks)-1].(map[string]any); p["pattern"] != "/api/items/*?*" || p["shown"] != "/api/items/{hidden}?{hidden}" {
		t.Errorf("suggested last: %v", p)
	}
	// A preview says what it would hide, and hides nothing.
	code, out = do(t, ts, "POST", "/api/hidden-paths/preview", s.Token, `{"pattern":"/api/items/*"}`)
	tables, _ := out["tables"].([]any)
	if code != 200 || len(tables) == 0 || out["hits"].(float64) == 0 || out["hits"].(float64) >= out["rows"].(float64) {
		t.Errorf("preview: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/hidden-paths/preview", s.Token, `{"pattern":"text ("}`); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "regular expression") {
		t.Errorf("preview of a mistake: %d %v", code, out)
	}
	if h := info(); h["active"] != false {
		t.Errorf("a preview hid something: %v", h)
	}
	// Looking for more to hide says what and where, and hides nothing.
	code, out = do(t, ts, "POST", "/api/hidden-paths/find", s.Token, `{}`)
	if _, ok := out["finds"].([]any); code != 200 || !ok || out["rows"].(float64) == 0 || out["rows"] != out["of"] {
		t.Errorf("find: %d %v", code, out)
	}
	s.finding.Lock()
	if code, _ := do(t, ts, "POST", "/api/hidden-paths/find", s.Token, `{}`); code != 409 {
		t.Errorf("find twice at once: %d", code)
	}
	s.finding.Unlock()
	for _, p := range []string{"/api/hidden-paths", "/api/hidden-paths/add", "/api/hidden-paths/preview", "/api/hidden-paths/find", "/api/hidden-paths/change", "/api/hidden-paths/remove"} {
		if code, _ := do(t, ts, "POST", p, "", `{"pattern":"/api/*"}`); code != 403 {
			t.Errorf("%s without the token: %d", p, code)
		}
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a refused pattern made the file")
	}

	code, out = do(t, ts, "POST", "/api/hidden-paths/add", s.Token, `{"pattern":"/api/items/*"}`)
	st, _ := out["stats"].(map[string]any)
	if code != 200 || out["added"] != true || out["patterns"] != 1.0 || st["rebuilt"] != engine.HideRebuilt || st["hide_problem"] != nil {
		t.Fatalf("add: %d %v", code, out)
	}
	if h := info(); h["active"] != true || h["count"] != 1.0 {
		t.Errorf("info: %v", h)
	}
	if code, out := do(t, ts, "POST", "/api/hidden-paths/add", s.Token, `{"pattern":"/api/items/*"}`); code != 200 || out["added"] != false || out["patterns"] != 1.0 {
		t.Errorf("again: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/hidden-paths", s.Token, `{}`); code != 200 || fmt.Sprint(out["rules"]) != "[map[line:16 pattern:/api/items/* shown:/api/items/{hidden}]]" {
		t.Errorf("list: %d %v", code, out)
	}

	// The same requests, without the paths.
	code, after := sql(byPath)
	got := fmt.Sprint(after["rows"])
	if code != 200 || strings.Contains(strings.ReplaceAll(got, "/api/items/{hidden}", ""), "/api/items/") || !strings.Contains(got, "/api/items/{hidden}") {
		t.Errorf("after: %d %s", code, got)
	}
	total := func(m map[string]any) (n float64) {
		for _, r := range m["rows"].([]any) {
			c, _ := r.([]any)[1].(float64)
			n += c
		}
		return n
	}
	if total(before) == 0 || total(before) != total(after) {
		t.Errorf("%v requests before, %v after", total(before), total(after))
	}
	// The log files still have them, which no SQL here can read now, the
	// owner's own either.
	for _, q := range []string{"SELECT * FROM read_text('" + path + "')", "CREATE TEMP TABLE mine2 AS SELECT 1", "ATTACH 'x.duckdb'"} {
		if code, out := sql(q); code != 400 {
			t.Errorf("%s: %d %v", q, code, out)
		}
		resp, err := http.PostForm(ts.URL+"/api/export", url.Values{"token": {s.Token}, "sql": {q}})
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 400 {
			t.Errorf("exported %s: %d %s", q, resp.StatusCode, b)
		}
		resp.Body.Close()
	}

	// Changing it, which takes saying what is on the line.
	for body, want := range map[string]int{
		`{"line":16,"was":"/api/items/*","pattern":""}`:       400,
		`{"line":16,"was":"/api/items/*","pattern":"/"}`:      400,
		`{"line":16,"was":"/api/items/*","pattern":"/a\n/b"}`: 400,
		`{"line":16,"was":"","pattern":"/a/*"}`:               400,
		`{"line":0,"was":"/api/items/*","pattern":"/a/*"}`:    400,
		`{"line":11,"was":"/api/items/*","pattern":"/a/*"}`:   409,
		`{"line":16,"was":"/api/other/*","pattern":"/a/*"}`:   409,
		`{"line":16,"was":"/api/items/*","to":"/a/*"}`:        400,
	} {
		if code, out := do(t, ts, "POST", "/api/hidden-paths/change", s.Token, body); code != want {
			t.Errorf("change %s: %d %v", body, code, out)
		}
	}
	for body, want := range map[string]int{
		`{"line":16,"was":"/api/items/*","pattern":"/a/*"}`: 400,
		`{"line":16}`:                      400,
		`{"line":16,"was":"/api/other/*"}`: 409,
	} {
		if code, out := do(t, ts, "POST", "/api/hidden-paths/remove", s.Token, body); code != want {
			t.Errorf("remove %s: %d %v", body, code, out)
		}
	}
	if code, again := sql(byPath); code != 200 || fmt.Sprint(again["rows"]) != got {
		t.Errorf("a refused change showed something: %d %v", code, again)
	}
	code, out = do(t, ts, "POST", "/api/hidden-paths/change", s.Token, `{"line":16,"was":"/api/items/*","pattern":"/static/*"}`)
	if code != 200 || out["patterns"] != 1.0 || out["active"] != true || out["stats"].(map[string]any)["rebuilt"] != engine.HideRebuilt {
		t.Fatalf("change: %d %v", code, out)
	}
	if _, now := sql(byPath); !strings.Contains(fmt.Sprint(now["rows"]), "/static/{hidden}") || !strings.Contains(fmt.Sprint(now["rows"]), "/api/items/42") || total(now) != total(before) {
		t.Errorf("changed: %v", now["rows"])
	}
	if code, _ := sql("CREATE TEMP TABLE mine3 AS SELECT 1"); code != 400 {
		t.Errorf("the SQL fence is down with a pattern left: %d", code)
	}
	// The last one goes: all is as it was before.
	code, out = do(t, ts, "POST", "/api/hidden-paths/remove", s.Token, `{"line":16,"was":"/static/*"}`)
	if code != 200 || out["patterns"] != 0.0 || out["active"] != false || out["stats"].(map[string]any)["hide_problem"] != nil {
		t.Fatalf("remove: %d %v", code, out)
	}
	if h := info(); h["active"] != false || h["can_add"] != true {
		t.Errorf("info: %v", h)
	}
	if _, now := sql(byPath); fmt.Sprint(now["rows"]) != fmt.Sprint(before["rows"]) {
		t.Errorf("removed: %v, want %v", now["rows"], before["rows"])
	}
	if code, out := do(t, ts, "POST", "/api/reload", s.Token, `{}`); code != 200 {
		t.Errorf("reload: %d %v", code, out)
	}
	if h := info(); h["active"] != false {
		t.Errorf("info after a reload: %v", h)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "/api/items") {
		t.Errorf("the file still says what was hidden: %s", b)
	}

	s, ts = setupWith(t, func(o *engine.Options) { o.HideOff = true })
	if h := info(); h != nil {
		t.Errorf("off: %v", h)
	}
	for _, p := range []string{"add", "change", "remove"} {
		if code, out := do(t, ts, "POST", "/api/hidden-paths/"+p, s.Token, `{"line":1,"was":"/api/*","pattern":"/api/*"}`); code != 409 || out["kind"] != "no_hide_paths" {
			t.Errorf("off, %s: %d %v", p, code, out)
		}
	}
}

// With addresses hidden, a client is a label everywhere: its page opens by
// the label, and for the owner by the address too.
func TestHiddenAddressesAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(path, []byte("addresses all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := hidepaths.Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	key := redact.New([]byte("k"))
	plain, plainTS := setup(t)
	code, out := do(t, plainTS, "POST", "/api/query", plain.Token, `{"sql":"SELECT client_ip, count(*) FROM alb_logs GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1"}`)
	if code != 200 {
		t.Fatal(code, out)
	}
	ip := out["rows"].([]any)[0].([]any)[0].(string)
	n := out["rows"].([]any)[0].([]any)[1]

	s, ts := setupWith(t, func(o *engine.Options) {
		o.Hide, o.HideKey = f, func() (*redact.Redactor, error) { return key, nil }
	})
	code, out = do(t, ts, "GET", "/api/info", s.Token, "")
	if h, _ := out["hide_paths"].(map[string]any); code != 200 || h["addresses"] != true || out["geoip"] != nil || out["ip_ranges"] != nil {
		t.Errorf("info: %d %v", code, h)
	}
	label := key.StoredLabel(netip.MustParseAddr(ip))
	for _, who := range []string{label, ip} {
		code, out := do(t, ts, "POST", "/api/client", s.Token, `{"client":"`+who+`"}`)
		if code != 200 || out["client"] != label {
			t.Fatalf("%s: %d %v", who, code, out)
		}
		if src := out["sources"].([]any)[0].(map[string]any); src["rows"] != n {
			t.Errorf("%s: %v rows, want %v", who, src["rows"], n)
		}
		if strings.Contains(fmt.Sprint(out), ip) {
			t.Errorf("%s: the reply has the address", who)
		}
	}
	code, out = do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"`+label+`"}`)
	if code == 200 {
		t.Errorf("a label on the allowlist: %v", out)
	}
	for _, f := range []string{`{"country":"US"}`, `{"asn":"AS1"}`, `{"listed":"tor"}`} {
		code, out := do(t, ts, "POST", "/api/dashboard", s.Token, `{"filter":`+f+`}`)
		if code == 200 || !strings.Contains(fmt.Sprint(out), "addresses in these logs are hidden") {
			t.Errorf("%s: %d %v", f, code, out)
		}
	}
	if _, err := s.Engine.ClientView(t.Context(), engine.ClientRequest{Client: ip}); err == nil || strings.Contains(err.Error(), label) {
		t.Errorf("someone else is told an address's label: %v", err)
	}
}

func TestAllowlistAPI(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"203.0.113.7"}`); code != 409 || out["kind"] != "no_allowlist" {
		t.Errorf("off: %d %v", code, out)
	}
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	f, err := allowlist.Open(path, allowlist.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, ts = setupWith(t, func(o *engine.Options) { o.Allowlist = f })
	if code, out := do(t, ts, "GET", "/api/info", s.Token, ""); code != 200 {
		t.Fatal(code, out)
	} else if a, _ := out["allowlist"].(map[string]any); a["file"] != path || a["can_add"] != true {
		t.Errorf("info: %v", out["allowlist"])
	}
	code, out := do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"203.0.113.7","note":"the office"}`)
	if code != 200 || out["added"] != true || out["line"] != float64(5) || out["address"] != "203.0.113.7" || out["entries"] != float64(1) {
		t.Fatalf("add: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"203.0.113.7"}`); code != 200 || out["added"] != false || out["line"] != float64(5) {
		t.Errorf("again: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"[2001:db8::1]:443"}`); code != 200 || out["address"] != "2001:db8::1" {
		t.Errorf("v6: %d %v", code, out)
	}
	for _, body := range []string{`{"client":"nope"}`, `{"client":"10.0.0.0/8"}`, `{"client":"203.0.113.8\n198.51.100.0/24"}`,
		`{"client":"203.0.113.8","note":"` + strings.Repeat("x", 1001) + `"}`} {
		if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, body); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if code, _ := do(t, ts, "POST", "/api/allowlist", "", `{"client":"203.0.113.9"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	b, _ := os.ReadFile(path)
	if lines := strings.Count(string(b), "\n"); lines != 6 || !strings.Contains(string(b), "203.0.113.7  # added in the web UI on ") ||
		!strings.HasSuffix(strings.Split(string(b), "\n")[4], ": the office") {
		t.Errorf("file:\n%s", b)
	}

	// For a while: an until: date.
	if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, `{"client":"192.0.2.50","days":30}`); code != 200 || out["line"] != float64(7) {
		t.Errorf("for 30 days: %d %v", code, out)
	}
	for _, body := range []string{`{"client":"192.0.2.51","days":-1}`, `{"client":"192.0.2.51","days":4000}`} {
		if code, out := do(t, ts, "POST", "/api/allowlist", s.Token, body); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	b, _ = os.ReadFile(path)
	if !strings.Contains(string(b), "192.0.2.50 until:"+time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)+"  # added") {
		t.Errorf("file:\n%s", b)
	}

	// The review: each entry, what it covered and whether it's stale.
	code, out = do(t, ts, "POST", "/api/allowlist/review", s.Token, `{}`)
	if code != 200 || out["file"] != path {
		t.Fatalf("review: %d %v", code, out)
	}
	rv, _ := out["review"].(map[string]any)
	entries, _ := rv["entries"].([]any)
	if len(entries) != 3 {
		t.Fatalf("review entries: %v", rv)
	}
	first, _ := entries[0].(map[string]any)
	if first["line"] != float64(5) || first["text"] != "203.0.113.7" || first["stale"] != true {
		t.Errorf("review entry: %v", first)
	}
	if third, _ := entries[2].(map[string]any); third["until"] == nil {
		t.Errorf("no until: %v", third)
	}

	// Remove: the right text, then the same again, then the wrong text.
	if code, out := do(t, ts, "POST", "/api/allowlist/remove", s.Token, `{"line":5,"text":"203.0.113.7"}`); code != 200 || out["removed"] != float64(5) {
		t.Errorf("remove: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/allowlist/remove", s.Token, `{"line":5,"text":"203.0.113.7"}`); code != 409 || out["kind"] != "changed" {
		t.Errorf("remove again: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/allowlist/remove", s.Token, `{"line":6,"text":"10.0.0.0/8"}`); code != 409 || out["kind"] != "changed" {
		t.Errorf("remove the wrong text: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/allowlist/remove", s.Token, `{"line":0,"text":"x"}`); code != 400 {
		t.Errorf("remove line 0: %d", code)
	}
	b, _ = os.ReadFile(path)
	if lines := strings.Split(string(b), "\n"); !strings.HasPrefix(lines[4], "# removed in the web UI on ") || lines[5] != "2001:db8::1  # added in the web UI on "+time.Now().UTC().Format(time.DateOnly) {
		t.Errorf("file after remove:\n%s", b)
	}
}

// A teammate's dashboard doesn't say where the allowlist is kept.
func TestForCaller(t *testing.T) {
	d := &engine.Dashboard{Allowlist: &engine.AllowlistState{Error: "/home/me/.config/local-athena/allowlist.txt: line 2: nope"}}
	forCaller(caller{Owner: true}, d)
	if !strings.Contains(d.Allowlist.Error, "/home/me") {
		t.Error("the owner's error changed")
	}
	forCaller(caller{}, d)
	if strings.Contains(d.Allowlist.Error, "/home/me") || !strings.Contains(d.Allowlist.Error, "nobody is left out") {
		t.Errorf("teammate: %s", d.Allowlist.Error)
	}
	forCaller(caller{}, &engine.Dashboard{}) // none: nothing to do
}

func TestSilencesAPI(t *testing.T) {
	r, err := engine.ParseAlertRule("5xx>50%")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "x.silences.json")
	s, ts := setupWith(t, func(o *engine.Options) { o.Alerts, o.SilencesPath = []engine.AlertRule{r}, path })
	code, out := do(t, ts, "POST", "/api/silences", s.Token, `{"rule":"5xx>50%","minutes":60,"note":"deploying"}`)
	if code != 200 || out["id"] == "" || out["rule"] != "5xx>50%" || out["note"] != "deploying" {
		t.Fatalf("add: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if _, st := do(t, ts, "GET", "/api/status", s.Token, ""); len(st["silences"].([]any)) != 1 {
		t.Errorf("status: %v", st["silences"])
	}
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"minutes":0}`, 400},
		{`{"minutes":20000}`, 400},
		{`{"rule":"p95>1s","minutes":5}`, 409},
		{`{"table":"nope","minutes":5}`, 409},
		{`{"minutes":5,"note":"` + strings.Repeat("x", 1000) + `"}`, 400},
		{`{"minutes":5,"note":"` + strings.Repeat("x", 300) + `"}`, 409},
		{`{"minutes":"5"}`, 400},
	} {
		if code, out := do(t, ts, "POST", "/api/silences", s.Token, c.body); code != c.code {
			t.Errorf("%.60s: %d %v, want %d", c.body, code, out, c.code)
		}
	}
	if code, _ := do(t, ts, "POST", "/api/silences", "", `{"minutes":5}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	if code, out := do(t, ts, "POST", "/api/silences/end", s.Token, `{"id":"`+id+`"}`); code != 200 || out["ended"] != id {
		t.Errorf("end: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/silences/end", s.Token, `{"id":"`+id+`"}`); code != 404 || out["kind"] != "no_silence" {
		t.Errorf("end again: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/silences/end", s.Token, `{}`); code != 400 {
		t.Errorf("end nothing: %d", code)
	}
}

func TestFindingsAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.closed.json")
	s, ts := setupWith(t, func(o *engine.Options) {
		o.ClosedPath = path
		if err := os.WriteFile(filepath.Join(o.Source, "finding.json"), []byte(`{"schemaVersion":"2.0","accountId":"111111111111","region":"us-east-1","id":"abc","arn":"arn:aws:guardduty:us-east-1:111111111111:detector/d1/finding/abc",`+
			`"type":"Recon:EC2/Portscan","severity":5,"createdAt":"2026-12-01T10:00:00Z","updatedAt":"2026-12-01T10:00:00Z","title":"A scan","description":"A scan.","resource":{"resourceType":"Instance"},`+
			`"service":{"serviceName":"guardduty","detectorId":"d1","archived":false,"count":1,"eventFirstSeen":"2026-12-01T09:00:00Z","eventLastSeen":"2026-12-01T09:59:00Z"}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	for _, c := range []struct {
		path, body string
		code       int
		kind       string
	}{
		{"close", `{}`, 400, ""},
		{"close", `{"id":"nope"}`, 404, "no_finding"},
		{"close", `{"id":"abc","note":"` + strings.Repeat("x", 300) + `"}`, 400, ""},
		{"close", `{"id":"` + strings.Repeat("x", 5000) + `"}`, 400, ""},
		{"reopen", `{}`, 400, ""},
		{"reopen", `{"id":"abc"}`, 404, "not_closed"},
	} {
		if code, out := do(t, ts, "POST", "/api/findings/"+c.path, s.Token, c.body); code != c.code || c.kind != "" && out["kind"] != c.kind {
			t.Errorf("%s %.60s: %d %v, want %d %s", c.path, c.body, code, out, c.code, c.kind)
		}
	}
	for _, p := range []string{"close", "reopen"} {
		if code, _ := do(t, ts, "POST", "/api/findings/"+p, "", `{"id":"abc"}`); code != 403 {
			t.Errorf("%s without the token: %d", p, code)
		}
	}
	code, out := do(t, ts, "POST", "/api/findings/close", s.Token, `{"id":"abc","note":"our own scan","keep":true}`)
	if code != 200 || out["id"] != "abc" || out["note"] != "our own scan" || out["keep"] != true || out["level"] != "medium" {
		t.Fatalf("close: %d %v", code, out)
	}
	board := func() map[string]any {
		t.Helper()
		_, d := do(t, ts, "POST", "/api/dashboard", s.Token, `{"table":"guardduty_findings","from":"2026-12-01T09:00:00Z","to":"2026-12-01T11:00:00Z"}`)
		panels, _ := d["panels"].(map[string]any)
		return panels
	}
	if closed, _ := board()["closed"].(map[string]any); closed == nil || !strings.Contains(fmt.Sprint(closed["result"]), "our own scan") {
		t.Errorf("closed: %v", closed)
	}
	if code, out := do(t, ts, "POST", "/api/findings/reopen", s.Token, `{"id":"abc"}`); code != 200 || out["open"] != "abc" {
		t.Errorf("reopen: %d %v", code, out)
	}
	if closed := board()["closed"]; closed != nil {
		t.Errorf("closed after it was opened again: %v", closed)
	}

	// All of a type, as many as the page was told.
	const pick = `"pick":{"table":"guardduty_findings","type":"Recon:EC2/Portscan"}`
	code, out = do(t, ts, "POST", "/api/findings/pick", s.Token, `{`+pick+`}`)
	check, _ := out["check"].(string)
	if code != 200 || out["findings"] != 1.0 || out["threats"] != 1.0 || check == "" || len(out["list"].([]any)) != 0 {
		t.Fatalf("pick: %d %v", code, out)
	}
	for _, c := range []struct {
		path, body string
		code       int
		kind       string
	}{
		{"pick", `{"pick":{"resource":"a {hidden} b"}}`, 400, "hidden"},
		{"pick", `{"pick":{"levels":["dire"]}}`, 409, "finding"},
		{"close", `{` + pick + `}`, 400, ""},
		{"close", `{` + pick + `,"check":"other"}`, 409, "changed"},
		{"close", `{"check":"` + check + `"}`, 400, ""},
		{"close", `{"pick":{"type":"none"},"check":"` + check + `"}`, 404, "no_finding"},
		{"reopen", `{` + pick + `,"check":"` + check + `"}`, 404, "no_finding"},
		{"reopen", `{` + pick + `}`, 400, ""},
	} {
		if code, out := do(t, ts, "POST", "/api/findings/"+c.path, s.Token, c.body); code != c.code || c.kind != "" && out["kind"] != c.kind {
			t.Errorf("%s %s: %d %v, want %d %s", c.path, c.body, code, out, c.code, c.kind)
		}
	}
	code, out = do(t, ts, "POST", "/api/findings/close", s.Token, `{`+pick+`,"check":"`+check+`","note":"all of them"}`)
	batch, _ := out["batch"].(string)
	if code != 200 || out["findings"] != 1.0 || batch == "" {
		t.Fatalf("close: %d %v", code, out)
	}
	if closed, _ := board()["closed"].(map[string]any); closed == nil || !strings.Contains(fmt.Sprint(closed["result"]), "all of them") {
		t.Errorf("closed: %v", closed)
	}
	if code, out := do(t, ts, "POST", "/api/findings/pick", s.Token, `{"pick":{"batch":"abc"},"closed":true}`); code != 200 || out["findings"] != 1.0 || out["check"] != check {
		t.Errorf("pick closed: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/findings/reopen", s.Token, `{"pick":{"batch":"`+batch+`"},"check":"`+check+`"}`); code != 200 || out["findings"] != 1.0 {
		t.Errorf("reopen: %d %v", code, out)
	}
	if closed := board()["closed"]; closed != nil {
		t.Errorf("closed after all were opened again: %v", closed)
	}
}

func TestClientAPI(t *testing.T) {
	s, ts := setup(t)
	res, err := s.Engine.Query(context.Background(), "SELECT client_ip FROM alb_logs WHERE client_ip IS NOT NULL LIMIT 1", 1, "")
	if err != nil || len(res.Rows) != 1 {
		t.Fatal(err, res)
	}
	ip := fmt.Sprint(res.Rows[0][0])
	code, out := do(t, ts, "POST", "/api/client", s.Token, `{"client":"`+ip+`"}`)
	if code != 200 || out["client"] != ip || len(out["sources"].([]any)) == 0 {
		t.Fatalf("%d %v", code, out)
	}
	src := out["sources"].([]any)[0].(map[string]any)
	if src["table"] != "alb_logs" || src["rows"].(float64) < 1 || src["recent"] == nil {
		t.Errorf("source: %v", src)
	}
	if code, out := do(t, ts, "POST", "/api/client", s.Token, `{"client":"not an address"}`); code != 400 {
		t.Errorf("bad: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/client", "", `{"client":"`+ip+`"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
}

func TestMapAPI(t *testing.T) {
	// Without a GeoIP database the map says what it takes.
	s, ts := setup(t)
	code, out := do(t, ts, "POST", "/api/map", s.Token, `{"table":"alb_logs","last":86400,"layer":"clients"}`)
	if code != 200 || out["table"] != "alb_logs" || out["countries"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	l := out["layers"].([]any)[0].(map[string]any)
	if l["need"] != "geoip" || !strings.Contains(fmt.Sprint(l["missing"]), "geoip download") {
		t.Errorf("layer: %v", l)
	}
	if code, out := do(t, ts, "POST", "/api/map", s.Token, `{"filter":{"country":"x' OR 1=1"}}`); code != 400 {
		t.Errorf("bad country: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/map", "", `{}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	// The outlines are the same for everyone, and say nothing of the logs.
	res, err := http.Get(ts.URL + "/world.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var world struct {
		W, H int
		Land map[string]struct {
			D string
			P [2]int
		}
	}
	if err := json.NewDecoder(res.Body).Decode(&world); err != nil || world.W == 0 || world.H == 0 || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("world.json: %v, %d by %d, %s", err, world.W, world.H, res.Header.Get("Content-Type"))
	}
	path := regexp.MustCompile(`^[mlz0-9 -]*$`)
	for _, c := range []string{"US", "DE", "BR", "SG", "GF", "TW", "XK", "HK", "GI"} {
		if _, ok := world.Land[c]; !ok {
			t.Errorf("the map has no %s", c)
		}
	}
	for c, l := range world.Land {
		if !path.MatchString(l.D) || l.P[0] < 0 || l.P[0] > world.W || l.P[1] < 0 || l.P[1] > world.H {
			t.Errorf("%s: at %v, %.60s", c, l.P, l.D)
		}
	}
}

func TestUserAPI(t *testing.T) {
	// Logs of a load balancer alone name nobody.
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/user", s.Token, `{"user":"jane"}`); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "name no users") {
		t.Errorf("no application's log: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/user", "", `{"user":"jane"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
}

func TestRecordOpenedAPI(t *testing.T) {
	s, ts := setup(t)
	res, err := s.Engine.Query(context.Background(), "SELECT max(url_extract_path(request_url)) FROM alb_logs", 1, "")
	if err != nil || len(res.Rows) != 1 {
		t.Fatal(res, err)
	}
	path := res.Rows[0][0].(string)
	body, _ := json.Marshal(map[string]any{"path": path})
	code, out := do(t, ts, "POST", "/api/opened", s.Token, string(body))
	opens, _ := out["opens"].([]any)
	file, _ := out["file"].(map[string]any)
	if code != 200 || len(opens) == 0 || file == nil || strings.Count(file["text"].(string), "\n") != len(opens)+1 || !strings.HasPrefix(file["text"].(string), "first,last,client,") {
		t.Errorf("%d %v", code, out)
	}
	if text := fmt.Sprint(out); strings.Contains(text, path) {
		t.Errorf("the answer has the path asked for: %s", text)
	}
	if code, _ := do(t, ts, "POST", "/api/opened", "", string(body)); code != 403 {
		t.Errorf("no token: %d", code)
	}
	for _, bad := range []string{`{}`, `{"path":"/quimbyish/{hidden}"}`, `{"path":"/quimbyish*x"}`, `{"path":"/quimbyish","table":"nope"}`, `{"path":"/quimbyish","from":"noon"}`, `{"path":"/quimbyish`} {
		if code, out := do(t, ts, "POST", "/api/opened", s.Token, bad); code != 400 || strings.Contains(fmt.Sprint(out), "quimbyish") {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
}

func TestWatchedAPI(t *testing.T) {
	s, ts := setupWith(t, func(o *engine.Options) {
		o.BlockedPath = filepath.Join(t.TempDir(), "x.blocklist.json")
		o.HideKey = func() (*redact.Redactor, error) { return redact.New([]byte("k")), nil }
	})
	tok := s.Token
	list := func(out map[string]any) int {
		t.Helper()
		l, ok := out["records"].([]any)
		if !ok {
			t.Fatalf("no list: %v", out)
		}
		return len(l)
	}
	if code, out := do(t, ts, "GET", "/api/watched", tok, ""); code != 200 || list(out) != 0 || out["alert"] != false {
		t.Errorf("none: %d %v", code, out)
	}
	code, out := do(t, ts, "POST", "/api/watched/add", tok, `{"path":"/quimby/17","note":"ticket 4711"}`)
	if code != 200 || list(out) != 1 || out["number"] != 1.0 || out["was"] != false || strings.Contains(fmt.Sprint(out), "quimby") || !strings.Contains(fmt.Sprint(out), "ticket 4711") {
		t.Errorf("add: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/watched/add", tok, `{"path":"/quimby/17/"}`); code != 200 || list(out) != 1 || out["was"] != true {
		t.Errorf("again: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/opened", tok, `{"watched":1}`); code != 200 || out["watched"] != 1.0 {
		t.Errorf("who opened it: %d %v", code, out)
	}
	for _, c := range []struct{ path, body string }{
		{"add", `{}`}, {"add", `{"path":"/"}`}, {"add", `{"path":"/quimby/17/labs"}`}, {"add", `{"path":"/quimby/{hidden}"}`}, {"add", `{"path":"/quimby/18","note":"a\nb"}`}, {"add", `{"path":"/quimby`},
		{"remove", `{}`}, {"remove", `{"number":9}`},
	} {
		if code, out := do(t, ts, "POST", "/api/watched/"+c.path, tok, c.body); code != 400 || strings.Contains(fmt.Sprint(out), "quimby") {
			t.Errorf("%s %s: %d %v", c.path, c.body, code, out)
		}
	}
	if code, out := do(t, ts, "POST", "/api/watched/remove", tok, `{"number":1}`); code != 200 || list(out) != 0 {
		t.Errorf("remove: %d %v", code, out)
	}
	for _, p := range []string{"add", "remove"} {
		if code, _ := do(t, ts, "POST", "/api/watched/"+p, "", `{}`); code != 403 {
			t.Errorf("%s with no token: %d", p, code)
		}
	}
	if code, _ := do(t, ts, "GET", "/api/watched", "", ""); code != 403 {
		t.Errorf("no token: %d", code)
	}
}

func TestUserOpenedAPI(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/user-opened", s.Token, `{"user":"jane"}`); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "name no users") {
		t.Errorf("no application's log: %d %v", code, out)
	}
	if code, _ := do(t, ts, "POST", "/api/user-opened", "", `{"user":"jane"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	for _, bad := range []string{`{}`, `{"user":"{hidden}"}`, `{"user":"jane","from":"noon"}`, `{"user":"jane`} {
		if code, out := do(t, ts, "POST", "/api/user-opened", s.Token, bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, out)
		}
	}
}

func TestKeepPreviewAPI(t *testing.T) {
	s, ts := setup(t)
	if code, out := do(t, ts, "POST", "/api/keep/preview", s.Token, `{"keep":"1h"}`); code != 404 || out["kind"] != "keep_off" {
		t.Errorf("without a parser: %d %v", code, out)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["keep_preview"] != false {
		t.Errorf("info without a parser: %v", info["keep_preview"])
	}
	s.ParseKeep = func(v string) (time.Duration, int64, error) {
		switch v {
		case "1h":
			return time.Hour, 0, nil
		case "off":
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("%q is not a keep", v)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["keep_preview"] != true {
		t.Errorf("info: %v", info["keep_preview"])
	}
	code, out := do(t, ts, "POST", "/api/keep/preview", s.Token, `{"keep":"1h"}`)
	if rows, _ := out["rows"].(float64); code != 200 || out["by"] != "age" || out["cut"] == nil || rows <= 0 || out["drop"].(float64) <= 0 || out["drop"].(float64) >= rows {
		t.Errorf("1h: %d %v", code, out)
	}
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"keep":""}`, 400},
		{`{"keep":"` + strings.Repeat("1", 100) + `"}`, 400},
		{`{"keep":"soon"}`, 400},
		{`{"keep":"off"}`, 400},
		{`{"keep":1}`, 400},
	} {
		if code, out := do(t, ts, "POST", "/api/keep/preview", s.Token, c.body); code != c.code {
			t.Errorf("%.40s: %d %v, want %d", c.body, code, out, c.code)
		}
	}
	if code, _ := do(t, ts, "POST", "/api/keep/preview", "", `{"keep":"1h"}`); code != 403 {
		t.Errorf("without the token: %d", code)
	}
}
