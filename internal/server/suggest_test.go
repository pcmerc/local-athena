package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestSuggestRoutesAPI(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 1000, Format: "all"}); err != nil {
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

	if code, _ := do(t, ts, "POST", "/api/routes/suggest", "", `{"last": -1}`); code != 403 {
		t.Errorf("no token: %d", code)
	}
	code, out := do(t, ts, "POST", "/api/routes/suggest", s.Token, `{"last": -1}`)
	text, _ := out["text"].(string)
	if code != 200 || !strings.Contains(text, "\n/api/items/{item_id}  ") || !strings.HasPrefix(text, "# Routes drafted by local-athena from alb_logs, ") {
		t.Errorf("%d %v", code, out)
	}
	code, out = do(t, ts, "POST", "/api/routes/suggest", s.Token, `{"last": -1, "table": "waf_logs"}`)
	if msg, _ := out["error"].(string); code != 400 || !strings.Contains(msg, "HTTP logs") {
		t.Errorf("a WAF table: %d %v", code, out)
	}
}
