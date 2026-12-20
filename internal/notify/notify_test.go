package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const secret = "T000/B000/XXXXsecretXXXX"

func TestParse(t *testing.T) {
	env := map[string]string{"HOOK": "https://hooks.slack.com/services/" + secret, "EMPTY": ""}
	getenv := func(k string) string { return env[k] }
	for _, c := range []struct {
		spec, kind, label string
	}{
		{"https://hooks.slack.com/services/" + secret, "slack", "Slack (hooks.slack.com)"},
		{"HTTPS://example.com/hook?token=" + secret, "json", "JSON (example.com)"},
		{"slack:https://chat.example.com/hook", "slack", "Slack (chat.example.com)"},
		{"json:https://hooks.slack.com/services/x", "json", "JSON (hooks.slack.com)"},
		{"env:HOOK", "slack", "Slack (hooks.slack.com)"},
		{"json:env:HOOK", "json", "JSON (hooks.slack.com)"},
		{"https://user:XXXXsecretXXXX@example.com:8443/h", "json", "JSON (example.com)"},
	} {
		tg, err := Parse(c.spec, getenv)
		if err != nil || string(tg.Kind) != c.kind || tg.Label != c.label {
			t.Errorf("%s: %+v %v", c.spec, tg, err)
		}
		if strings.Contains(tg.Label, "XXXXsecretXXXX") {
			t.Errorf("%s: label shows the secret: %s", c.spec, tg.Label)
		}
	}
	for _, spec := range []string{
		"http://hooks.slack.com/services/" + secret, // not https
		"ftp://example.com/" + secret,
		"hooks.slack.com/services/" + secret, // no scheme
		"https:///" + secret,                 // no host
		"env:EMPTY", "env:MISSING", "env:", "env:A-B", "env:$(id)",
		"https://example.com/" + strings.Repeat("a", maxURL),
		"",
	} {
		_, err := Parse(spec, getenv)
		if err == nil {
			t.Errorf("%q: accepted", spec)
			continue
		}
		if strings.Contains(err.Error(), "XXXXsecretXXXX") || strings.Contains(err.Error(), "aaaa") {
			t.Errorf("%q: the error repeats the URL: %v", spec, err)
		}
	}
}

func TestSlackText(t *testing.T) {
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%",
		Text: "Alert 5xx>2%: 5xx 3.4%, over 2% (12 of 350 requests) in alb_logs", Source: "s3://b/<!channel>&`x`"}
	s := slackText(m)
	if !strings.Contains(s, "*Alert 5xx&gt;2%* on alb_logs") || !strings.Contains(s, "5xx 3.4%, over 2%") {
		t.Errorf("firing: %s", s)
	}
	if strings.Contains(s, "<!channel>") || !strings.Contains(s, "&lt;!channel&gt;&amp;") || strings.Count(s, "`") != 2 {
		t.Errorf("not escaped: %s", s)
	}
	m = Message{State: "resolved", Rule: "p95>800ms", Table: "alb_logs", Value: "p95 400 ms", Detail: "300 timed requests", Peak: "p95 1.90 s", Lasted: 12 * time.Minute}
	if s := slackText(m); !strings.Contains(s, "*Resolved p95&gt;800ms* on alb_logs after 12 min") || !strings.Contains(s, "at worst p95 1.90 s") {
		t.Errorf("resolved: %s", s)
	}
}

func TestDigestBody(t *testing.T) {
	m := Message{State: "digest", At: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC), Source: "./logs",
		Lines: []string{"Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET",
			"alb_logs: 1,234 requests · 5xx 0.3%", "  Most 5xx: `/x/<!channel>&` 3"},
		Data: map[string]any{"tables": 1}}
	s := slackText(m)
	want := ":bar_chart: *Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET*\nalb_logs: 1,234 requests · 5xx 0.3%\n• Most 5xx: `/x/&lt;!channel&gt;&amp;` 3\nLogs: `./logs`"
	if s != want {
		t.Errorf("slack:\n%s\nwant\n%s", s, want)
	}
	b, err := m.body(JSON)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v["type"] != "digest" || v["state"] != "digest" || !strings.HasPrefix(v["message"].(string), "Daily digest") ||
		strings.Count(v["message"].(string), "\n") != 2 || v["digest"].(map[string]any)["tables"] != 1.0 {
		t.Errorf("json: %s", b)
	}
	// An alert has no digest field.
	b, _ = Message{State: "firing", Rule: "5xx>2%"}.body(JSON)
	if strings.Contains(string(b), "digest") {
		t.Errorf("alert json: %s", b)
	}
}

// hook is a webhook server that answers with the codes given, then 200.
type hook struct {
	mu     sync.Mutex
	codes  []int
	reply  string // the body sent with the first code
	bodies []map[string]any
	agents []string
	paths  []string
	auths  []string
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	h.bodies = append(h.bodies, v)
	h.agents = append(h.agents, r.UserAgent()+" "+r.Header.Get("Content-Type"))
	h.paths = append(h.paths, r.URL.RequestURI())
	h.auths = append(h.auths, r.Header.Get("Authorization"))
	code := 200
	if len(h.codes) > 0 {
		code, h.codes = h.codes[0], h.codes[1:]
	}
	if code == 302 {
		w.Header().Set("Location", "https://elsewhere.example/")
	}
	w.WriteHeader(code)
	if h.reply != "" {
		_, _ = io.WriteString(w, h.reply)
		h.reply = ""
	}
}

func (h *hook) got() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any(nil), h.bodies...)
}

func target(t *testing.T, srv *httptest.Server, kind string) Target {
	t.Helper()
	tg, err := Parse(kind+":"+srv.URL+"/hook/"+secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func client(srv *httptest.Server) *http.Client {
	c := NewClient()
	c.Transport = srv.Client().Transport
	return c
}

func TestSend(t *testing.T) {
	h := &hook{codes: []int{503, 429}}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	var mu sync.Mutex
	var logs []string
	n := New([]Target{target(t, srv, "json")}, Options{Client: client(srv), UserAgent: "local-athena/test",
		Backoff: []time.Duration{time.Millisecond, time.Millisecond}, Logf: func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, f)
			mu.Unlock()
		}})
	since := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	n.Send(Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%", Text: "Alert …", Since: since, At: since})
	n.Send(Message{State: "resolved", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 0.1%", Peak: "5xx 9.0%", Lasted: 90 * time.Second, At: since.Add(90 * time.Second)})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n.Close(ctx)
	n.Send(Message{State: "firing"}) // after Close: dropped, no panic
	got := h.got()
	// 503 and 429 are retried: 3 tries for the first, 1 for the second.
	if len(got) != 4 || got[2]["state"] != "firing" || got[3]["state"] != "resolved" {
		t.Fatalf("bodies: %v (logs %v)", got, logs)
	}
	if got[2]["since"] != "2026-12-19T09:00:00Z" || got[2]["type"] != "alert" || got[3]["lasted_seconds"] != 90.0 || got[3]["peak"] != "5xx 9.0%" {
		t.Errorf("payload: %v / %v", got[2], got[3])
	}
	if h.agents[0] != "local-athena/test application/json" {
		t.Errorf("headers: %q", h.agents[0])
	}
	if len(logs) != 0 {
		t.Errorf("logs: %v", logs)
	}
}

func TestSendFailures(t *testing.T) {
	h := &hook{codes: []int{302, 404, 500, 500}}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg := target(t, srv, "slack")
	n := &Notifier{opts: Options{Client: client(srv), Backoff: []time.Duration{time.Millisecond}}}
	ctx := context.Background()
	m := Message{State: "firing", Rule: "r", Table: "t"}
	for i, want := range []string{"redirects elsewhere", "was refused", "HTTP 500"} {
		err := n.deliver(ctx, tg, m)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v, want %q", i, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "XXXXsecretXXXX") {
			t.Errorf("%d: the error shows the URL: %v", i, err)
		}
	}
	if got := h.got(); len(got) != 4 || got[0]["text"] == nil || got[0]["unfurl_links"] != false {
		t.Errorf("slack bodies: %v", got)
	}
	// Nothing listening: the error names the host, not the URL.
	srv.Close()
	err := n.deliver(ctx, tg, m)
	if err == nil || strings.Contains(err.Error(), "XXXXsecretXXXX") || !strings.Contains(err.Error(), "could not reach 127.0.0.1") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	var logs []string
	var mu sync.Mutex
	n := New([]Target{target(t, srv, "json")}, Options{Client: client(srv), PerMinute: 3, Logf: func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, f)
		mu.Unlock()
	}})
	for i := 0; i < 6; i++ {
		n.Send(Message{State: "firing", Rule: "r"})
	}
	n.Close(context.Background())
	if got := h.got(); len(got) != 3 {
		t.Errorf("sent %d, want 3", len(got))
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "more than %d a minute") {
		t.Errorf("logs: %v", logs)
	}
}

func TestTest(t *testing.T) {
	h := &hook{codes: []int{500}}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg := target(t, srv, "json")
	// A test doesn't retry: it says at once whether the hook works.
	if err := Test(context.Background(), tg, Message{Text: "test"}, Options{Client: client(srv)}); err == nil {
		t.Error("500 passed")
	}
	if err := Test(context.Background(), tg, Message{Text: "test"}, Options{Client: client(srv)}); err != nil {
		t.Error(err)
	}
	if got := h.got(); len(got) != 2 || got[1]["state"] != "test" {
		t.Errorf("bodies: %v", got)
	}
}
