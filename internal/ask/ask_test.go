package ask

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAPI answers like the Messages API, with reply, and keeps each request.
type fakeAPI struct {
	mu      sync.Mutex
	bodies  []map[string]any
	headers []http.Header
	status  int
	reply   map[string]any
	block   chan struct{}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	f.mu.Lock()
	f.bodies = append(f.bodies, v)
	f.headers = append(f.headers, r.Header.Clone())
	status, reply, block := f.status, f.reply, f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]any{"type": "authentication_error", "message": "invalid x-api-key"}})
		return
	}
	_ = json.NewEncoder(w).Encode(reply)
}

func message(stop, text string) map[string]any {
	return map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": DefaultModel,
		"content":     []any{map[string]any{"type": "thinking", "thinking": "", "signature": "s"}, map[string]any{"type": "text", "text": text}},
		"stop_reason": stop, "stop_details": nil,
		"usage": map[string]any{"input_tokens": 120, "output_tokens": 40, "cache_read_input_tokens": 900}}
}

func testAsker(t *testing.T, f *fakeAPI, o Options) *Asker {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	o.BaseURL, o.APIKey = srv.URL, "test-key"
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var schema = []Table{{Name: "alb_logs", Kind: "table", Columns: []Column{
	{"time", "TIMESTAMP", "When the load balancer got the request (UTC)"},
	{"elb_status_code", "INTEGER", "Status code the load balancer sent"},
	{"request_url", "VARCHAR", "The URL asked for"},
}}, {Name: "events", Kind: "view", Columns: []Column{{"time", "TIMESTAMP", ""}, {"label", "VARCHAR", "What happened\nnext line"}}}}

func TestAsk(t *testing.T) {
	f := &fakeAPI{reply: message("end_turn", `{"sql":"SELECT request_url AS path, count(*) AS errors FROM alb_logs WHERE elb_status_code >= 500 GROUP BY 1 ORDER BY 2 DESC LIMIT 10","explanation":"The ten paths with the most 5xx."}`)}
	a := testAsker(t, f, Options{})
	ans, err := a.Ask(context.Background(), Request{Question: "  which paths fail most?  ", Focus: "alb_logs", Tables: schema,
		Functions: []Function{{"geo_country", "ISO country code"}}, Dialect: "DuckDB v2.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans.SQL, "SELECT request_url") || ans.Explanation != "The ten paths with the most 5xx." || ans.Warning != "" ||
		ans.Model != DefaultModel || ans.InputTokens != 1020 || ans.OutputTokens != 40 {
		t.Errorf("answer: %+v", ans)
	}
	body, h := f.bodies[0], f.headers[0]
	if body["model"] != DefaultModel || body["fallbacks"] != "default" || body["max_tokens"] != 16000.0 {
		t.Errorf("request: %v", body)
	}
	if th := body["thinking"].(map[string]any); th["type"] != "adaptive" {
		t.Errorf("thinking: %v", th)
	}
	oc := body["output_config"].(map[string]any)
	format := oc["format"].(map[string]any)
	if oc["effort"] != "medium" || format["type"] != "json_schema" || format["schema"].(map[string]any)["additionalProperties"] != false {
		t.Errorf("output_config: %v", oc)
	}
	if !strings.Contains(h.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") || h.Get("X-Api-Key")+h.Get("Authorization") != "Bearer test-key" && h.Get("X-Api-Key") != "test-key" {
		t.Errorf("headers: %v", h)
	}
	// What is sent: the schema and the question, each description on one line.
	sys, _ := json.Marshal(body["system"])
	msgs, _ := json.Marshal(body["messages"])
	for _, want := range []string{"SQL engine: DuckDB v2.0.1", "table alb_logs", "  elb_status_code INTEGER -- Status code the load balancer sent",
		"view events", "What happened next line", "geo_country -- ISO country code", `"cache_control":{"type":"ephemeral"}`} {
		if !strings.Contains(string(sys), want) {
			t.Errorf("system lacks %q: %s", want, sys)
		}
	}
	if !strings.Contains(string(msgs), `The person is looking at the table alb_logs.\n\n\u003cquestion\u003e\nwhich paths fail most?\n\u003c/question\u003e`) {
		t.Errorf("messages: %s", msgs)
	}
}

func TestAskFailures(t *testing.T) {
	ctx := context.Background()
	req := Request{Question: "how many requests?", Tables: schema}
	for name, c := range map[string]struct {
		f      *fakeAPI
		status int
		msg    string
	}{
		"refusal":    {&fakeAPI{reply: message("refusal", "")}, 422, "declined"},
		"cut off":    {&fakeAPI{reply: message("max_tokens", `{"sql":"SELE`)}, 502, "cut off"},
		"not json":   {&fakeAPI{reply: message("end_turn", "SELECT 1")}, 502, "wasn't in the form"},
		"bad key":    {&fakeAPI{status: 401}, 502, "refused the credentials (401)"},
		"bad schema": {&fakeAPI{status: 400}, 502, "refused the request (400"},
		// A right-to-left override makes the editor show the WHERE backwards.
		"bidi":       {&fakeAPI{reply: message("end_turn", `{"sql":"SELECT * FROM alb_logs WHERE elb_status_code = 500 \u202e-- ","explanation":"x"}`)}, 502, "hidden characters"},
		"zero width": {&fakeAPI{reply: message("end_turn", `{"sql":"SELECT\u200b 1","explanation":"x"}`)}, 502, "hidden characters"},
		"control":    {&fakeAPI{reply: message("end_turn", `{"sql":"SELECT 1\u001b[2K","explanation":"x"}`)}, 502, "hidden characters"},
	} {
		a := testAsker(t, c.f, Options{})
		_, err := a.Ask(ctx, req)
		var ae *Error
		if !errors.As(err, &ae) || ae.Status != c.status || !strings.Contains(ae.Msg, c.msg) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "test-key") {
			t.Errorf("%s: the key is in the error", name)
		}
	}
	a := testAsker(t, &fakeAPI{}, Options{})
	for _, q := range []string{"", "   ", strings.Repeat("x", MaxQuestion+1), "\xff\xfe"} {
		if _, err := a.Ask(ctx, Request{Question: q, Tables: schema}); err == nil {
			t.Errorf("%q: asked", q)
		}
	}
	if _, err := a.Ask(ctx, Request{Question: "hi"}); err == nil {
		t.Error("no tables: asked")
	}
	if _, err := New(Options{Effort: "huge"}); err == nil {
		t.Error("a bad effort taken")
	}
}

func TestAskLimits(t *testing.T) {
	ctx := context.Background()
	req := Request{Question: "how many requests?", Tables: schema}
	f := &fakeAPI{reply: message("end_turn", `{"sql":"SELECT count(*) FROM alb_logs","explanation":"All requests."}`), block: make(chan struct{})}
	a := testAsker(t, f, Options{PerHour: 2})
	done := make(chan error)
	go func() { _, err := a.Ask(ctx, req); done <- err }()
	// Wait until the first is with the API, then ask again: one at a time.
	for i := 0; ; i++ {
		f.mu.Lock()
		n := len(f.bodies)
		f.mu.Unlock()
		if n == 1 {
			break
		}
		if i > 500 {
			t.Fatal("the first question never arrived")
		}
		time.Sleep(5 * time.Millisecond)
	}
	var ae *Error
	if _, err := a.Ask(ctx, req); !errors.As(err, &ae) || ae.Status != 429 || !strings.Contains(ae.Msg, "still on the last question") {
		t.Errorf("busy: %v", err)
	}
	close(f.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ask(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Ask(ctx, req); !errors.As(err, &ae) || ae.Status != 429 || !strings.Contains(ae.Msg, "2 questions in the last hour") {
		t.Errorf("per hour: %v", err)
	}
	// The hour passes.
	a.mu.Lock()
	for i := range a.asked {
		a.asked[i] = a.asked[i].Add(-2 * time.Hour)
	}
	a.mu.Unlock()
	if _, err := a.Ask(ctx, req); err != nil {
		t.Errorf("after the hour: %v", err)
	}
}

func TestCheck(t *testing.T) {
	for sql, want := range map[string]string{
		"":                                       "",
		"SELECT 1":                               "",
		"  with x AS (SELECT 1) SELECT * FROM x": "",
		"-- top paths\nSELECT 1;":                "",
		"/* c */ (SELECT 1) UNION (SELECT 2)":    "",
		"FROM alb_logs LIMIT 5":                  "",
		"DROP TABLE alb_logs":                    "This isn't a plain query: read it before you run it.",
		"COPY alb_logs TO '/tmp/x.csv'":          "This isn't a plain query: read it before you run it.",
		"SELECT 1; DROP TABLE alb_logs":          "This is more than one statement: read it before you run it.",
		"ATTACH 'x.db'":                          "This isn't a plain query: read it before you run it.",
	} {
		if got := check(sql); got != want {
			t.Errorf("check(%q) = %q, want %q", sql, got, want)
		}
	}
}

func TestHasCredentials(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"XDG_CONFIG_HOME": dir, "HOME": dir}
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	get := func(k string) string { return env[k] }
	if HasCredentials(get) {
		t.Error("credentials found in an empty home")
	}
	env["ANTHROPIC_API_KEY"] = "sk-x"
	if !HasCredentials(get) {
		t.Error("the key isn't seen")
	}
}

func TestHidden(t *testing.T) {
	for s, want := range map[string]bool{
		"SELECT 1":                     false,
		"SELECT\n\tcount(*)\r\nFROM t": false,
		"SELECT 'café ünï 日本'":         false,
		"SELECT '\u202e'":              true,
		"SELECT\u2066 1":               true,
		"SELECT\u00ad 1":               true,
		"SELECT\u2028 1":               true,
		"SELECT\x00 1":                 true,
		"SELECT\u0085 1":               true,
	} {
		if got := hidden(s); got != want {
			t.Errorf("hidden(%q) = %v", s, got)
		}
	}
}

func TestAskTimeout(t *testing.T) {
	f := &fakeAPI{reply: message("end_turn", `{"sql":"SELECT 1","explanation":"x"}`), block: make(chan struct{})}
	a := testAsker(t, f, Options{Timeout: 100 * time.Millisecond})
	t.Cleanup(func() { close(f.block) }) // before the server closes
	start := time.Now()
	_, err := a.Ask(context.Background(), Request{Question: "how many requests?", Tables: schema})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusGatewayTimeout || !strings.Contains(ae.Msg, "too long") {
		t.Errorf("got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s: the deadline didn't hold across retries", d)
	}
}

func TestAskCancel(t *testing.T) {
	f := &fakeAPI{reply: message("end_turn", `{"sql":"SELECT 1","explanation":"x"}`), block: make(chan struct{})}
	a := testAsker(t, f, Options{})
	t.Cleanup(func() { close(f.block) })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := a.Ask(ctx, Request{Question: "how many requests?", Tables: schema})
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != 499 {
		t.Errorf("got %v", err)
	}
}
