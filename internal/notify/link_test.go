package notify

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSplit(t *testing.T) {
	for in, want := range map[string][]string{
		"":                       nil,
		" , ":                    nil,
		"https://example.com/h":  {"https://example.com/h"},
		"env:HOOK":               {"env:HOOK"},
		"slack:https://a/x":      {"slack:https://a/x"},
		"https://a/x,https://b/": {"https://a/x", "https://b/"},
		"https://a/x,\n\tteams:https://b/y, pagerduty-eu:env:PD\n": {"https://a/x", "teams:https://b/y", "pagerduty-eu:env:PD"},
		"email:Ops <a@example.com>, b@example.com Opsgenie:env:K":  {"email:Ops <a@example.com>, b@example.com", "Opsgenie:env:K"},
		"json:https://a/?to=https://b/,c":                          {"json:https://a/?to=https://b/,c"},
	} {
		if got := Split(in); !slices.Equal(got, want) {
			t.Errorf("Split(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLink(t *testing.T) {
	const link = "https://athena.example.com:8643/#dashboard&table=alb_logs&path=/a/%7Bid%7D"
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2%: 5xx 3.4%, over 2%", Source: "./logs", Link: link}

	if s := slackText(m); !strings.HasSuffix(s, "\n<https://athena.example.com:8643/#dashboard&amp;table=alb_logs&amp;path=/a/%7Bid%7D|Open the dashboard>") {
		t.Errorf("slack: %s", s)
	}
	if s := discordText(m); !strings.HasSuffix(s, "\n[Open the dashboard](<"+link+">)") {
		t.Errorf("discord: %s", s)
	}
	// A long message is cut before the link, not in it.
	long := m
	long.State = "digest"
	for range 200 {
		long.Lines = append(long.Lines, strings.Repeat("x", 80))
	}
	if s := discordText(long); len([]rune(s)) > discordMax || !strings.HasSuffix(s, "more lines\n[Open the dashboard](<"+link+">)") {
		t.Errorf("discord, long: %d: %s", len([]rune(s)), s[max(0, len(s)-200):])
	}
	if _, rest := m.plainText(true, true); rest[len(rest)-1] != "Dashboard: "+link {
		t.Errorf("mail: %q", rest)
	}
	field := func(b []byte, err error, path ...any) any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		for _, p := range path {
			switch p := p.(type) {
			case string:
				v = v.(map[string]any)[p]
			case int:
				v = v.([]any)[p]
			}
		}
		return v
	}
	b, err := m.body(JSON)
	if got := field(b, err, "link"); got != link {
		t.Errorf("json: %v", got)
	}
	b, err = teamsBody(m)
	if got := field(b, err, "attachments", 0, "content", "actions", 0).(map[string]any); got["type"] != "Action.OpenUrl" || got["url"] != link {
		t.Errorf("teams: %v", got)
	}
	service := func(spec string) Target {
		t.Helper()
		tg, err := Parse(spec, nil)
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	rs, err := service("pagerduty:" + strings.Repeat("a", 32)).pagerDuty(m)
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	if got := field(rs[0].body, nil, "links", 0, "href"); got != link {
		t.Errorf("pagerduty: %v", got)
	}
	if rs, err = service("opsgenie:12345678-1234-1234-1234-123456789012").opsgenie(m); err != nil || len(rs) == 0 {
		t.Fatal(rs, err)
	}
	if got := field(rs[0].body, nil, "description").(string); !strings.Contains(got, "Dashboard: "+link) {
		t.Errorf("opsgenie: %v", got)
	}

	// Without one, none of them says anything of it.
	m.Link = ""
	for _, k := range []Kind{Slack, Discord, Teams, JSON} {
		if b, err := m.body(k); err != nil || strings.Contains(strings.ToLower(string(b)), "dashboard") || strings.Contains(string(b), `"link"`) {
			t.Errorf("%s: %s, %v", k, b, err)
		}
	}
}
