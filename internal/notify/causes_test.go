package notify

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// What is behind an alert reaches every destination, and a logged message
// in it stays text there.
func TestCauses(t *testing.T) {
	evil := "<!channel> **x** [click](https://evil.example/) @everyone & <script>"
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%", Text: "Alert 5xx>2%: 5xx 3.4%, over 2% in alb_logs", Source: "./logs",
		Causes: []string{"40 of the 59 requests with a 5xx: `" + evil + "`, logged by `orders`", "`10.0.3.74:8080` has been failing its health checks since 14:05 UTC"}}

	if s := slackText(m); !strings.Contains(s, "\n• 40 of the 59 requests with a 5xx: `&lt;!channel&gt; **x** [click](https://evil.example/) @everyone &amp; &lt;script&gt;`, logged by `orders`\n• `10.0.3.74:8080` has been") {
		t.Errorf("slack: %s", s)
	}
	if s := discordText(m); !strings.Contains(s, "\n• 40 of the 59 requests with a 5xx: `"+evil+"`, logged by `orders`\n") {
		t.Errorf("discord: %s", s)
	}
	b, err := teamsBody(m)
	if err != nil {
		t.Fatal(err)
	}
	if run, _ := json.Marshal(map[string]any{"type": "TextRun", "text": evil, "fontType": "monospace"}); !strings.Contains(string(b), string(run)) {
		t.Errorf("teams: no %s in %s", run, b)
	}
	// Mail and Opsgenie send the plain lines.
	if _, rest := m.plain(); !slices.Contains(rest, "• "+m.Causes[0]) || !slices.Contains(rest, "• "+m.Causes[1]) {
		t.Errorf("plain: %q", rest)
	}
	if d := m.details(); d["causes"] != strings.Join(m.Causes, "\n") {
		t.Errorf("details: %v", d)
	}
	if b, err = m.body(JSON); err != nil {
		t.Fatal(err)
	}
	var p struct{ Causes []string }
	if err := json.Unmarshal(b, &p); err != nil || !slices.Equal(p.Causes, m.Causes) {
		t.Errorf("json: %v %s", err, b)
	}

	// The end of one says them when its start couldn't.
	m.State, m.Lasted = "resolved", 5*time.Minute
	if s := slackText(m); !strings.Contains(s, "\n• 40 of the 59") {
		t.Errorf("resolved: %s", s)
	}
	// Without any, nothing changes.
	m.Causes = nil
	if b, _ := m.body(JSON); strings.Contains(string(b), "causes") {
		t.Errorf("none: %s", b)
	}
	if _, ok := m.details()["causes"]; ok {
		t.Error("none, in the details")
	}
}
