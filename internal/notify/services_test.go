package notify

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	pdKey = "R0123456789abcdefXXXXsecretXXXX9"
	ogKey = "0f1e2d3c-XXXXsecretXXXX-4b5a-69788796a5b4"
)

func TestParseServices(t *testing.T) {
	env := map[string]string{
		"PD": pdKey, "OG": ogKey,
		EnvSMTPHost: "smtp.example.com", EnvSMTPUser: "alerts@example.com", EnvSMTPPassword: "XXXXsecretXXXX",
	}
	getenv := func(k string) string { return env[k] }
	for _, c := range []struct {
		spec, kind, label, url string
	}{
		{"pagerduty:" + pdKey, "pagerduty", "PagerDuty (events.pagerduty.com)", "https://events.pagerduty.com/v2/enqueue"},
		{"pagerduty:env:PD", "pagerduty", "PagerDuty (events.pagerduty.com)", ""},
		{"PagerDuty-EU:env:PD", "pagerduty", "PagerDuty (events.eu.pagerduty.com)", "https://events.eu.pagerduty.com/v2/enqueue"},
		{"opsgenie:env:OG", "opsgenie", "Opsgenie (api.opsgenie.com)", "https://api.opsgenie.com/v2/alerts"},
		{"opsgenie-eu:" + ogKey, "opsgenie", "Opsgenie (api.eu.opsgenie.com)", "https://api.eu.opsgenie.com/v2/alerts"},
		{"teams:https://prod-01.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=XXXXsecretXXXX", "teams", "Teams (prod-01.westus.logic.azure.com)", ""},
		{"https://default0123.ab.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/XXXXsecretXXXX", "teams", "Teams (default0123.ab.environment.api.powerplatform.com)", ""},
		{"https://contoso.webhook.office.com/webhookb2/XXXXsecretXXXX", "teams", "Teams (contoso.webhook.office.com)", ""},
		{"https://prod-01.westus.logic.azure.com/workflows/x", "json", "JSON (prod-01.westus.logic.azure.com)", ""},
		{"email:ops@example.com", "email", "email to ops@example.com via smtp.example.com", ""},
		{"email:Ops <ops@example.com>, oncall@example.com,b@example.org", "email", "email to ops@example.com and 2 more via smtp.example.com", ""},
	} {
		tg, err := Parse(c.spec, getenv)
		if err != nil || string(tg.Kind) != c.kind || tg.Label != c.label {
			t.Errorf("%s: %+v %v", c.spec, tg, err)
			continue
		}
		if c.url != "" && tg.url.String() != c.url {
			t.Errorf("%s: url %s", c.spec, tg.url)
		}
		if strings.Contains(tg.Label, "XXXXsecretXXXX") {
			t.Errorf("%s: label shows the secret: %s", c.spec, tg.Label)
		}
	}
	tg, _ := Parse("email:ops@example.com", getenv)
	if m := tg.mail; m.port != "587" || m.from.Address != "alerts@example.com" || m.user != "alerts@example.com" {
		t.Errorf("mailer: %+v", m)
	}

	for _, c := range []struct {
		spec string
		env  map[string]string
		want string
	}{
		{"pagerduty:https://events.pagerduty.com/integration/XXXXsecretXXXX/enqueue", nil, "routing key"},
		{"pagerduty:short", nil, "routing key"},
		{"pagerduty:env:NOPE", nil, "is not set"},
		{"opsgenie:XXXXsecretXXXX not a key", nil, "API key"},
		{"email:ops@example.com", map[string]string{}, EnvSMTPHost},
		{"email:", map[string]string{EnvSMTPHost: "smtp.example.com"}, "addresses"},
		{"email:not an address", map[string]string{EnvSMTPHost: "smtp.example.com"}, "addresses"},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com:99999"}, "host name"},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com/x"}, "host name"},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com", EnvSMTPUser: "me"}, EnvSMTPPassword},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com", EnvSMTPPassword: "XXXXsecretXXXX"}, EnvSMTPUser},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com"}, EnvSMTPFrom},
		{"email:a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com", EnvSMTPUser: "me", EnvSMTPPassword: "XXXXsecretXXXX"}, EnvSMTPFrom},
		{"email:" + strings.Repeat("a@example.com,", 21) + "a@example.com", map[string]string{EnvSMTPHost: "smtp.example.com"}, "at most 20"},
	} {
		ge := getenv
		if c.env != nil {
			ge = func(k string) string { return c.env[k] }
		}
		_, err := Parse(c.spec, ge)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.spec, err, c.want)
			continue
		}
		if strings.Contains(err.Error(), "XXXXsecretXXXX") {
			t.Errorf("%q: the error shows the secret: %v", c.spec, err)
		}
	}
	if !Email.TakesDigest() || !Teams.TakesDigest() || PagerDuty.TakesDigest() || Opsgenie.TakesDigest() {
		t.Error("TakesDigest")
	}
}

// serviceTarget is kind's target, sent to srv in place of the service.
func serviceTarget(t *testing.T, srv *httptest.Server, spec string) Target {
	t.Helper()
	tg, err := Parse(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	tg.url.Host = u.Host
	return tg
}

func TestPagerDuty(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg := serviceTarget(t, srv, "pagerduty:"+pdKey)
	n := New([]Target{tg}, Options{Client: client(srv)})
	since := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	fire := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%", Detail: "12 of 350 requests",
		Text: "Alert 5xx>2%: 5xx 3.4%, over 2% (12 of 350 requests) in alb_logs", Since: since, At: since, Source: "s3://b/AWSLogs/"}
	n.Send(fire)
	end := fire
	end.State, end.Value, end.Lasted, end.At = "resolved", "5xx 0.2%", 5*time.Minute, since.Add(5*time.Minute)
	n.Send(end)
	n.Send(Message{State: "digest", Lines: []string{"Daily digest"}})
	n.Close(context.Background())
	got := h.got()
	if len(got) != 2 {
		t.Fatalf("sent %d: %v", len(got), got)
	}
	p := got[0]["payload"].(map[string]any)
	if h.paths[0] != "/v2/enqueue" || got[0]["routing_key"] != pdKey || got[0]["event_action"] != "trigger" ||
		p["summary"] != fire.Text || p["severity"] != "error" || p["source"] != "s3://b/AWSLogs/" ||
		p["timestamp"] != "2026-12-19T09:00:00Z" || p["component"] != "alb_logs" || p["class"] != "5xx>2%" ||
		p["custom_details"].(map[string]any)["value"] != "5xx 3.4%" {
		t.Errorf("trigger: %v", got[0])
	}
	if got[1]["event_action"] != "resolve" || got[1]["dedup_key"] != got[0]["dedup_key"] ||
		!strings.HasPrefix(got[1]["dedup_key"].(string), "local-athena-") || got[1]["payload"] != nil {
		t.Errorf("resolve: %v", got[1])
	}
	// The same rule on other logs is another incident.
	other := fire
	other.Source = "./other"
	if alertKey(other) == alertKey(fire) {
		t.Error("dedup key ignores the logs")
	}

	// The test is a change event: it pages no one.
	if err := Test(context.Background(), tg, Message{Text: "test"}, Options{Client: client(srv)}); err != nil {
		t.Fatal(err)
	}
	got = h.got()
	if h.paths[2] != "/v2/change/enqueue" || got[2]["event_action"] != nil || got[2]["routing_key"] != pdKey ||
		got[2]["payload"].(map[string]any)["source"] != "local-athena" {
		t.Errorf("test: %s %v", h.paths[2], got[2])
	}

	// A refusal says why, without the key.
	h.codes = []int{400}
	h.reply = `{"status":"invalid event","message":"Event object is invalid","errors":["Length of 'routing_key' is incorrect (` + pdKey + `)"]}`
	err := Test(context.Background(), tg, Message{}, Options{Client: client(srv)})
	if err == nil || !strings.Contains(err.Error(), "check the routing key") || !strings.Contains(err.Error(), "Length of 'routing_key' is incorrect") ||
		strings.Contains(err.Error(), "XXXXsecretXXXX") {
		t.Errorf("400: %v", err)
	}
}

func TestOpsgenie(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg := serviceTarget(t, srv, "opsgenie:"+ogKey)
	n := New([]Target{tg}, Options{Client: client(srv)})
	since := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	fire := Message{State: "firing", Rule: "p95>800ms", Table: "alb_logs", Value: "p95 1.20 s", Detail: "300 timed requests",
		Text: "Alert p95>800ms: p95 1.20 s, over 800 ms (300 timed requests) in alb_logs", Since: since, At: since}
	n.Send(fire)
	end := fire
	end.State, end.Value, end.Peak, end.Lasted = "resolved", "p95 400 ms", "p95 1.90 s", 12*time.Minute
	n.Send(end)
	n.Send(Message{State: "digest", Lines: []string{"Daily digest"}})
	n.Close(context.Background())
	got := h.got()
	if len(got) != 2 {
		t.Fatalf("sent %d: %v", len(got), got)
	}
	alias := got[0]["alias"].(string)
	if h.paths[0] != "/v2/alerts" || h.auths[0] != "GenieKey "+ogKey || got[0]["message"] != "p95>800ms on alb_logs: p95 1.20 s" ||
		got[0]["priority"] != "P3" || got[0]["entity"] != "alb_logs" || !strings.Contains(got[0]["description"].(string), "over 800 ms") ||
		got[0]["details"].(map[string]any)["since"] != "2026-12-19T09:00:00Z" || !strings.HasPrefix(alias, "local-athena-") {
		t.Errorf("create: %s %s %v", h.paths[0], h.auths[0], got[0])
	}
	if h.paths[1] != "/v2/alerts/"+alias+"/close?identifierType=alias" || h.auths[1] != "GenieKey "+ogKey ||
		!strings.Contains(got[1]["note"].(string), "Resolved p95>800ms on alb_logs after 12 min") ||
		!strings.Contains(got[1]["note"].(string), "at worst p95 1.90 s") {
		t.Errorf("close: %s %v", h.paths[1], got[1])
	}

	// The test opens a P5 alert and closes it; an alert already gone is
	// nothing to close.
	settle = 0
	defer func() { settle = 3 * time.Second }()
	h.codes = []int{202, 404}
	if err := Test(context.Background(), tg, Message{}, Options{Client: client(srv)}); err != nil {
		t.Fatal(err)
	}
	got = h.got()
	if len(got) != 4 || got[2]["priority"] != "P5" || !strings.HasPrefix(h.paths[3], "/v2/alerts/"+got[2]["alias"].(string)+"/close") {
		t.Errorf("test: %v %v", h.paths, got)
	}

	h.codes = []int{401}
	h.reply = `{"message":"Key format is not valid!","took":0.0,"requestId":"x"}`
	err := Test(context.Background(), tg, Message{}, Options{Client: client(srv)})
	if err == nil || !strings.Contains(err.Error(), "Opsgenie refused the key") || !strings.Contains(err.Error(), "Key format is not valid!") {
		t.Errorf("401: %v", err)
	}
}

func TestTeams(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg := target(t, srv, "teams")
	m := Message{State: "digest", Source: "./logs",
		Lines: []string{"Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET",
			"alb_logs: 1,234 requests · 5xx 0.3%", "  Most 5xx: `/x/[click](https://evil.example/)**` 3"}}
	if err := New([]Target{tg}, Options{Client: client(srv)}).deliver(context.Background(), tg, m); err != nil {
		t.Fatal(err)
	}
	got := h.got()
	if len(got) != 1 || got[0]["type"] != "message" {
		t.Fatalf("got %v", got)
	}
	att := got[0]["attachments"].([]any)[0].(map[string]any)
	card := att["content"].(map[string]any)
	if att["contentType"] != "application/vnd.microsoft.card.adaptive" || card["type"] != "AdaptiveCard" || card["version"] != "1.4" {
		t.Errorf("card: %v", att)
	}
	b, _ := json.Marshal(card["body"])
	var blocks []struct {
		Type    string
		Inlines []map[string]string
	}
	if err := json.Unmarshal(b, &blocks); err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 4 || blocks[0].Inlines[0]["text"] != m.Lines[0] || blocks[0].Inlines[0]["weight"] != "bolder" {
		t.Fatalf("blocks: %s", b)
	}
	// No TextBlock (whose Markdown would make the path a link): the path is
	// a monospace TextRun, as written.
	for _, bl := range blocks {
		if bl.Type != "RichTextBlock" {
			t.Errorf("block %s", bl.Type)
		}
	}
	runs := blocks[2].Inlines
	if len(runs) != 3 || runs[0]["text"] != "• Most 5xx: " || runs[1]["text"] != "/x/[click](https://evil.example/)**" ||
		runs[1]["fontType"] != "monospace" || runs[2]["text"] != " 3" {
		t.Errorf("runs: %v", runs)
	}
	if l := blocks[3].Inlines; l[0]["text"] != "Logs: " || l[1]["text"] != "./logs" {
		t.Errorf("logs: %v", l)
	}
	fire := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2%: 5xx 3.4%, over 2%"}
	b, _ = teamsBody(fire)
	if !strings.Contains(string(b), `"color":"attention"`) || !strings.Contains(string(b), `"text":"Alert 5xx\u003e2% on alb_logs"`) {
		t.Errorf("firing: %s", b)
	}
}

func TestServerSays(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"message":"Bad","errors":["one","two"]}`, "Bad; one; two"},
		{`{"message":"Request body is not processable.","errors":{"message":"Message can not be empty.","alias":"too long"}}`,
			"Request body is not processable.; Message can not be empty."},
		{`{"error":{"code":"InvalidRequestContent","message":"The input body for trigger 'manual' of type 'Request' must be of type JSON"}}`,
			"The input body for trigger 'manual' of type 'Request' must be of type JSON"},
		{"invalid_payload", "invalid_payload"},
		{"bad\x1b[31m red\x07\n  line", "bad[31m red line"},
		{"leaks XXXXsecretXXXX here", "leaks … here"},
		{strings.Repeat("x", 400), ""},
	} {
		if got := serverSays([]byte(c.in), "XXXXsecretXXXX", "", "short"); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}
