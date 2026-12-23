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
	if _, rest := m.plainText(true, m.links()); rest[len(rest)-1] != "Dashboard: "+link {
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

// A kept report that opens in the web UI is linked to, next to the
// dashboard, rather than named; several are told apart by their tables.
func TestReportLinks(t *testing.T) {
	const base = "https://athena.example.com:8643/"
	kept := func(table string) Kept {
		return Kept{Path: "/reports/incident-" + table + ".html", Link: base + "#report=incident-" + table + ".html", Table: table}
	}
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2%: 5xx 3.4%", Link: base + "#dashboard", Saved: []Kept{kept("alb_logs")}}
	const link = base + "#report=incident-alb_logs.html"

	if s := slackText(m); !strings.HasSuffix(s, "\n<"+base+"#dashboard|Open the dashboard> · <"+link+"|Open the report>") || strings.Contains(s, "/reports/") {
		t.Errorf("slack: %s", s)
	}
	if s := discordText(m); !strings.HasSuffix(s, "\n[Open the dashboard](<"+base+"#dashboard>) · [Open the report](<"+link+">)") || strings.Contains(s, "/reports/") {
		t.Errorf("discord: %s", s)
	}
	_, rest := m.plainText(true, m.links())
	if n := len(rest); n < 2 || rest[n-2] != "Dashboard: "+base+"#dashboard" || rest[n-1] != "Report: "+link {
		t.Errorf("mail: %q", rest)
	}
	var p struct {
		Reports []string
		Links   []string `json:"report_links"`
	}
	js, err := m.body(JSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(js, &p); err != nil || !slices.Equal(p.Reports, []string{"/reports/incident-alb_logs.html"}) || !slices.Equal(p.Links, []string{link}) {
		t.Errorf("json: %v %s", err, js)
	}
	type button struct{ Title, URL string }
	card := func(m Message) (buttons []button, text string) {
		t.Helper()
		b, err := teamsBody(m)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Attachments []struct{ Content struct{ Actions []button } }
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v.Attachments[0].Content.Actions, string(b)
	}
	if got, _ := card(m); !slices.Equal(got, []button{{"Open the dashboard", base + "#dashboard"}, {"Open the report", link}}) {
		t.Errorf("teams: %v", got)
	}

	// A digest's: more than Teams has buttons for, or Discord room.
	m.State, m.Lines, m.Saved = "digest", []string{"Daily digest"}, nil
	for i := range 40 {
		m.Saved = append(m.Saved, kept("t"+strings.Repeat("x", i)))
	}
	if s := slackText(m); !strings.Contains(s, "|Report on t> · <") || !strings.HasSuffix(s, "|Report on t"+strings.Repeat("x", 39)+">") {
		t.Errorf("slack, many: %s", s)
	}
	if got, text := card(m); len(got) != maxTeamsButtons || got[1].Title != "Report on t" || got[5].Title != "Report on txxxx" ||
		!strings.Contains(text, "Report on txxxxx: "+base+"#report=incident-txxxxx.html") || strings.Contains(text, "Report on txxxx: ") {
		t.Errorf("teams, many: %v %s", got, text)
	}
	if s := discordText(m); len([]rune(s)) > discordMax || !strings.HasSuffix(s, "more links") || strings.Count(s, "](<") < 5 {
		t.Errorf("discord, many: %d: %s", len([]rune(s)), s)
	}

	// A table's name is text, whatever is in it.
	m.Saved = []Kept{kept("a"), {Path: "/r", Link: link, Table: "b|c>](x)<!here>"}}
	if s := slackText(m); !strings.HasSuffix(s, "<"+link+"|Report on b-c&gt;](x)&lt;!here&gt;>") {
		t.Errorf("slack, a name: %s", s)
	}
	if s := discordText(m); strings.Contains(s, "c>](x)") {
		t.Errorf("discord, a name: %s", s)
	}
}
