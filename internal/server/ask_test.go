package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/local-athena/internal/ask"
	"github.com/pcmerc/local-athena/internal/engine"
)

func TestAskAPI(t *testing.T) {
	s, ts := setup(t)
	// Off unless --ask.
	if code, out := do(t, ts, "POST", "/api/ask", s.Token, `{"question":"how many?"}`); code != 404 || out["kind"] != "ask_off" {
		t.Errorf("off: %d %v", code, out)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["ask"] != nil || info["table"] != "alb_logs" {
		t.Errorf("info without --ask: %v", info["ask"])
	}

	var mu sync.Mutex
	var sent []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": ask.DefaultModel,
			"content":     []any{map[string]any{"type": "text", "text": `{"sql":"SELECT count(*) AS requests FROM alb_logs","explanation":"Counts every request."}`}},
			"stop_reason": "end_turn", "usage": map[string]any{"input_tokens": 10, "output_tokens": 5}})
	}))
	defer api.Close()
	a, err := ask.New(ask.Options{BaseURL: api.URL, APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	s.Asker = a
	if code, _ := do(t, ts, "POST", "/api/ask", "", `{"question":"how many?"}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	if _, info := do(t, ts, "GET", "/api/info", s.Token, ""); info["ask"].(map[string]any)["model"] != ask.DefaultModel {
		t.Errorf("info: %v", info["ask"])
	}
	code, out := do(t, ts, "POST", "/api/ask", s.Token, `{"question":"how many requests are there?","table":"alb_logs"}`)
	if code != 200 || out["sql"] != "SELECT count(*) AS requests FROM alb_logs" || out["explanation"] != "Counts every request." || out["model"] != ask.DefaultModel {
		t.Fatalf("%d %v", code, out)
	}
	// What went to the API holds the schema and the question, not the logs.
	if len(sent) != 1 {
		t.Fatalf("requests: %d", len(sent))
	}
	body := sent[0]
	for _, want := range []string{"table alb_logs", "elb_status_code", "how many requests are there?", "looking at the table alb_logs"} {
		if !strings.Contains(body, want) {
			t.Errorf("sent no %q", want)
		}
	}
	// Not one value from the logs, nor where they are.
	r, err := s.Engine.Query(context.Background(), `SELECT DISTINCT CAST(client_ip AS VARCHAR), request_url, user_agent, trace_id FROM alb_logs LIMIT 50`, 50, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range r.Rows {
		for i, v := range row {
			if s := engine.TextValue(v, r.Types[i]); len(s) > 6 && strings.Contains(body, s) {
				t.Errorf("a log value went to the API: %q", s)
			}
		}
	}
	if src := s.Engine.Info().Source; strings.Contains(body, src) {
		t.Errorf("the source path went to the API: %s", src)
	}
	// A table that isn't loaded isn't named as the one looked at.
	if code, _ := do(t, ts, "POST", "/api/ask", s.Token, `{"question":"count","table":"nope; DROP"}`); code != 200 || strings.Contains(sent[1], "nope") {
		t.Errorf("unknown table: %d", code)
	}
	if code, out := do(t, ts, "POST", "/api/ask", s.Token, `{"question":""}`); code != 400 || out["kind"] != "ask" {
		t.Errorf("empty: %d %v", code, out)
	}
}
