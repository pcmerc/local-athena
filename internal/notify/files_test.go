package notify

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMailFiles(t *testing.T) {
	tg := mailTarget(t, "ops@example.com", nil)
	text := "<!DOCTYPE html>\n<p>caf\u00e9 .\n.\n--=_" + strings.Repeat("x", 500)
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%", Text: "Alert 5xx>2%: 5xx 3.4% in alb_logs", Since: time.Now(),
		Files: []File{{Name: "incident-1.html", Type: "text/html", Text: text}, {Name: "a\"b\r\nX-Evil: 1/../é.md", Type: "text/markdown", Text: "# Two"}},
		Saved: []Kept{{Path: "/reports/incident-1.html"}}}
	raw := m.mail(tg.mail.from, tg.mail.to)
	for l := range bytes.SplitSeq(raw, []byte("\r\n")) {
		if len(l) > 998 {
			t.Fatalf("a line of %d", len(l))
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("X-Evil") != "" || msg.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Errorf("headers: %v", msg.Header)
	}
	typ, p, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/mixed" {
		t.Fatalf("%s %v", typ, err)
	}
	type part struct{ typ, name, text string }
	var got []part
	for r := multipart.NewReader(msg.Body, p["boundary"]); ; {
		pt, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		var body io.Reader = base64.NewDecoder(base64.StdEncoding, pt)
		if pt.Header.Get("Content-Transfer-Encoding") == "quoted-printable" {
			body = quotedprintable.NewReader(pt)
		}
		b, err := io.ReadAll(body)
		if err != nil {
			t.Fatal(err)
		}
		typ, _, _ := mime.ParseMediaType(pt.Header.Get("Content-Type"))
		got = append(got, part{typ, pt.FileName(), string(b)})
	}
	if len(got) != 3 || got[0].typ != "text/plain" || got[0].name != "" ||
		!strings.Contains(got[0].text, "\nAttached: `incident-1.html`") || !strings.Contains(got[0].text, "\nReport: `/reports/incident-1.html`") ||
		got[1] != (part{"text/html", "incident-1.html", text}) || got[2] != (part{"text/markdown", "a-b--X-Evil--1-..--.md", "# Two"}) {
		t.Errorf("parts: %q", got)
	}

	// Without files it is the plain message it was.
	m.Files, m.Saved = nil, nil
	msg, err = mail.ReadMessage(bytes.NewReader(m.mail(tg.mail.from, tg.mail.to)))
	if err != nil || msg.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("no files: %v %v", err, msg.Header)
	}
}

// The messages that can't carry a file name the one that was kept, and only
// that; a page to PagerDuty or Opsgenie doesn't.
func TestSavedFiles(t *testing.T) {
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2%", Files: []File{{Name: "attached.html"}}, Saved: []Kept{{Path: "/reports/<a>`b.html"}}}
	teams, err := teamsBody(m)
	if err != nil {
		t.Fatal(err)
	}
	js, err := m.body(JSON)
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Reports []string }
	if err := json.Unmarshal(js, &p); err != nil || !slices.Equal(p.Reports, []string{m.Saved[0].Path}) || strings.Contains(string(js), "report_links") {
		t.Errorf("json: %v %s", err, js)
	}
	if s := slackText(m); !strings.Contains(s, "\nReport: `/reports/&lt;a&gt;'b.html`") {
		t.Errorf("slack: %s", s)
	}
	if s := discordText(m); !strings.Contains(s, "\nReport: `/reports/<a>'b.html`") {
		t.Errorf("discord: %s", s)
	}
	if want, _ := json.Marshal("/reports/<a>'b.html"); !strings.Contains(string(teams), string(want)) {
		t.Errorf("teams: %s", teams)
	}
	for name, s := range map[string]string{"slack": slackText(m), "discord": discordText(m), "teams": string(teams), "json": string(js)} {
		if strings.Contains(s, "attached.html") {
			t.Errorf("%s names a file it doesn't have: %s", name, s)
		}
	}
	m.Saved, m.NoFile = nil, "it took too long"
	if s := slackText(m); !strings.Contains(s, "\nNo report: it took too long") {
		t.Errorf("none: %s", s)
	}
	if js, _ = m.body(JSON); strings.Contains(string(js), "reports") {
		t.Errorf("none: %s", js)
	}
}

// A server that won't take the report still gets the alert.
func TestMailFilesRefused(t *testing.T) {
	s := newSMTP(t)
	s.max = 10_000
	var logged []string
	n := New([]Target{mailTarget(t, "ops@example.com", nil)}, Options{Dial: s.dial, RootCAs: s.roots, Backoff: []time.Duration{time.Millisecond},
		Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }})
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2% in alb_logs", Saved: []Kept{{Path: "/reports/big.html"}},
		Files: []File{{Name: "big.html", Type: "text/html", Text: strings.Repeat("x", 20_000)}}}
	n.Send(m)
	n.Close(t.Context())
	got := s.got()
	if len(got) != 2 || got[0].data != "" || !strings.Contains(got[1].data, "\nNo report: the mail server didn't take the mail with it attached") ||
		!strings.Contains(got[1].data, "/reports/big.html") || strings.Contains(got[1].data, "Attached") {
		t.Errorf("%d tries: %+v", len(got), got)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "left out") || !strings.Contains(logged[0], "552") {
		t.Errorf("logged %q", logged)
	}

	// One it wouldn't take at all isn't tried again without.
	s.max, s.rcpt, logged = 0, []int{550, 550}, nil
	n = New([]Target{mailTarget(t, "ops@example.com", nil)}, Options{Dial: s.dial, RootCAs: s.roots, Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }})
	n.Send(m)
	n.Close(t.Context())
	if got := s.got(); len(got) != 3 || len(logged) != 1 || !strings.Contains(logged[0], "alert not sent") {
		t.Errorf("%d tries, %q", len(got), logged)
	}
}
