package server

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestExplainAPI(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 2000}); err != nil {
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

	r, err := e.Query(context.Background(), "SELECT strftime(max(time), '%Y-%m-%dT%H:%M:%SZ') FROM alb_logs", 1, "")
	if err != nil || len(r.Rows) != 1 {
		t.Fatal(err)
	}
	newest := r.Rows[0][0].(string)
	to := &newest
	body := `{"last": -1, "sel_from": "2000-01-01T00:00:00Z", "sel_to": "2000-01-01T01:00:00Z"}`
	if code, _ := do(t, ts, "POST", "/api/explain", "", body); code != 403 {
		t.Fatalf("no token: %d", code)
	}
	// Before the logs: nothing of the range to explain.
	code, out := do(t, ts, "POST", "/api/explain", s.Token, body)
	if code != 400 || out["kind"] != "explain_range" || out["error"] != "pick a stretch of time inside the range" {
		t.Fatalf("outside the range: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/explain", s.Token, `{"last": 3600, "sel_from": "`+*to+`", "sel_to": "`+*to+`"}`)
	if code != 400 || out["kind"] != "explain_range" {
		t.Fatalf("an empty stretch: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/explain", s.Token, `{"last": -1, "sel_from": "2000-01-01T00:00:00Z", "sel_to": "2199-01-01T00:00:00Z"}`)
	if code != 400 || out["kind"] != "explain_range" {
		t.Fatalf("the whole range: %d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/explain", s.Token, `{"last": 86400, "sel_from": "`+(*to)[:10]+`T14:05:00Z", "sel_to": "`+(*to)[:10]+`T14:35:00Z"}`)
	if code != 200 || out["result"] == nil || out["selected"] == nil || out["rest"] == nil {
		t.Fatalf("explain: %d %v", code, out)
	}
}
