package server

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/abusemail"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/notify"
)

// attackLog adds a log to a folder in which 3.88.14.201 looks for a way in.
func attackLog(o *engine.Options) {
	o.EventsPath = filepath.Join(filepath.Dir(o.Source), "abuse-events.json")
	f, err := os.Create(filepath.Join(o.Source, "attack.log.gz"))
	if err != nil {
		panic(err)
	}
	gz := gzip.NewWriter(f)
	at := time.Now().UTC().Add(-time.Hour)
	for i, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/files/Zelda_Quimby.bak"} {
		fmt.Fprintf(gz, "https %s app/lb-a/1 3.88.14.201:4100%d 10.0.0.1:80 0.001 0.010 0.000 404 404 10 100 \"GET https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
			at.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05.000000Z"), i, p)
	}
	if err := gz.Close(); err != nil {
		panic(err)
	}
	f.Close()
}

// mailbox is a mail server on this machine that keeps what it gets; once
// broken, it hangs up when it has a mail.
type mailbox struct {
	mu     sync.Mutex
	to     []string
	mails  []string
	broken bool
}

func newMailbox(t *testing.T) (*mailbox, *notify.Mailer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	m := &mailbox{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	env := map[string]string{notify.EnvSMTPHost: ln.Addr().String(), notify.EnvSMTPFrom: "alerts@example.com"}
	mailer, err := notify.NewMailer(func(k string) string { return env[k] }, notify.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return m, mailer
}

func (m *mailbox) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(s string) { fmt.Fprint(c, s+"\r\n") }
	say("220 hello")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch f := strings.ToUpper(strings.Fields(line + " x")[0]); f {
		case "RCPT":
			m.mu.Lock()
			m.to = append(m.to, strings.TrimSpace(line))
			m.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			broken := m.broken
			m.mails = append(m.mails, b.String())
			m.mu.Unlock()
			if broken {
				return
			}
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (m *mailbox) got() (to, mails []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.to...), append([]string(nil), m.mails...)
}

func body(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestAbuseReport(t *testing.T) {
	s, ts := setupWith(t, attackLog)
	draft := func(req string) (int, map[string]any) {
		t.Helper()
		return do(t, ts, "POST", "/api/abuse/draft", s.Token, req)
	}

	// Without whois, a mail server or a contact there is a draft all the same.
	code, out := draft(`{"client":"3.88.14.201"}`)
	if code != 200 || out["can_send"] != false || fmt.Sprint(out["to"]) != "[]" || !strings.Contains(fmt.Sprint(out["no_contact"]), "--whois off") || out["unsigned"] != abusemail.Unsigned || out["can_note"] != true {
		t.Fatalf("draft: %d %v", code, out)
	}
	text := out["text"].(string)
	if !strings.Contains(text, "GET /.env\n") || !strings.Contains(text, "41000  GET") || strings.Contains(text, "Quimby") || strings.Contains(text, "shop.example.com") {
		t.Errorf("text:\n%s", text)
	}
	if _, out := draft(`{"client":"3.88.14.201","sites":true}`); !strings.Contains(out["text"].(string), "shop.example.com") {
		t.Errorf("the site isn't named:\n%s", out["text"])
	}
	for req, kind := range map[string]string{`{"client":"192.0.2.77"}`: "no_abuse", `{"client":"x"}`: "sql", `{}`: "sql"} {
		if code, out := draft(req); code < 400 || out["kind"] != kind {
			t.Errorf("%s: %d %v", req, code, out)
		}
	}
	if code, out := do(t, ts, "POST", "/api/abuse/send", s.Token, `{}`); code != 409 || out["kind"] != "no_mail" {
		t.Errorf("no mail server: %d %v", code, out)
	}

	var hits atomic.Int64
	s.Whois = fakeRegistry(t, &hits)
	box, mailer := newMailbox(t)
	s.Mailer = mailer
	code, out = draft(`{"client":"3.88.14.201"}`)
	if code != 200 || out["can_send"] != true || fmt.Sprint(out["to"]) != "[abuse@amazonaws.com]" || out["from"] != "alerts@example.com" || !strings.Contains(out["text"].(string), "network AT-88-Z") {
		t.Fatalf("draft: %d %v", code, out)
	}
	letter := map[string]any{"client": "3.88.14.201", "to": "abuse@amazonaws.com", "subject": out["subject"], "text": out["text"]}
	send := func(change map[string]any) (int, map[string]any) {
		t.Helper()
		l := map[string]any{}
		for k, v := range letter {
			l[k] = v
		}
		for k, v := range change {
			l[k] = v
		}
		return do(t, ts, "POST", "/api/abuse/send", s.Token, body(l))
	}
	if code, out := send(nil); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "who you are") {
		t.Errorf("unsigned: %d %v", code, out)
	}

	contact, err := abusemail.Contact("Example Security <security@example.com>")
	if err != nil {
		t.Fatal(err)
	}
	s.AbuseContact = contact
	_, out = draft(`{"client":"3.88.14.201"}`)
	letter["text"] = out["text"]
	if out["unsigned"] != nil || out["copy_to"] != "security@example.com" {
		t.Errorf("signed: %v", out)
	}
	// It goes to nobody but the registry's contact, and not without what it
	// is about.
	for _, c := range []struct {
		change map[string]any
		code   int
	}{
		{map[string]any{"to": "victim@example.com"}, 403},
		{map[string]any{"to": "abuse@amazonaws.com\r\nBcc: victim@example.com"}, 403},
		{map[string]any{"to": ""}, 403},
		{map[string]any{"client": "10.0.0.1"}, 400},
		{map[string]any{"client": "5.5.5.5"}, 502},
		{map[string]any{"text": "Buy this."}, 400},
		{map[string]any{"text": " \n"}, 400},
		{map[string]any{"subject": " "}, 400},
		{map[string]any{"subject": strings.Repeat("x", maxAbuseSubject+1)}, 400},
		{map[string]any{"text": "3.88.14.201 " + strings.Repeat("x", maxAbuseText)}, 400},
	} {
		if code, out := send(c.change); code != c.code {
			t.Errorf("%.80v: %d %v, want %d", c.change, code, out, c.code)
		}
	}
	if to, _ := box.got(); len(to) != 0 {
		t.Fatalf("sent to %v", to)
	}

	code, out = send(map[string]any{"subject": "Abuse\r\nBcc: victim@example.com", "text": letter["text"].(string) + "And this, ünd das.\u202e\x00\n.\nQUIT\n"})
	if code != 200 || out["sent"] != true || out["noted"] != true {
		t.Fatalf("send: %d %v", code, out)
	}
	to, mails := box.got()
	if fmt.Sprint(to) != "[RCPT TO:<abuse@amazonaws.com> RCPT TO:<security@example.com>]" || len(mails) != 1 {
		t.Fatalf("to %v, %d mails", to, len(mails))
	}
	m, err := mail.ReadMessage(strings.NewReader(mails[0]))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if subject != "Abuse Bcc: victim@example.com" || m.Header.Get("Bcc") != "" || m.Header.Get("From") != "<alerts@example.com>" || m.Header.Get("To") != "<abuse@amazonaws.com>" ||
		m.Header.Get("Reply-To") != `"Example Security" <security@example.com>` || !strings.HasPrefix(m.Header.Get("Content-Type"), "text/plain") || strings.Contains(mails[0], "local-athena") {
		t.Errorf("headers: %v", m.Header)
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	got := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.HasPrefix(got, "Hello,\n") || !strings.Contains(got, "Regards,\nExample Security\nsecurity@example.com\nAnd this, ünd das.\n") || strings.Contains(got, "\u202e") || strings.Contains(got, "Quimby") {
		t.Errorf("text:\n%s", got)
	}
	// It is noted, and the next draft says so.
	if _, out = draft(`{"client":"3.88.14.201"}`); !strings.Contains(fmt.Sprint(out["reported"]), "Abuse report on 3.88.14.201 sent to abuse@amazonaws.com") {
		t.Errorf("reported: %v", out["reported"])
	}

	// A server that hangs up may have sent it.
	box.mu.Lock()
	box.broken = true
	box.mu.Unlock()
	if code, out := send(nil); code != 502 || !strings.Contains(fmt.Sprint(out["error"]), "may have been sent") {
		t.Errorf("broken off: %d %v", code, out)
	}
	if _, mails := box.got(); len(mails) != 2 {
		t.Errorf("tried %d times", len(mails)-1)
	}
	for range maxAbuseSends - 2 {
		s.abuseMail.sent = append(s.abuseMail.sent, time.Now())
	}
	if code, out := send(nil); code != 429 || out["kind"] != "busy" {
		t.Errorf("too many: %d %v", code, out)
	}
}

func TestAbuseFile(t *testing.T) {
	s, ts := setup(t)
	s.AbuseContact = &mail.Address{Name: "Example Security", Address: "security@example.com"}
	code, out := do(t, ts, "POST", "/api/abuse/file", s.Token, body(map[string]any{"client": "2001:db8::1/../x", "to": "abuse@example.net", "subject": "Abuse", "text": "Hello,\n\nit was 2001:db8::1.\n"}))
	if code != 200 || out["name"] != "abuse-report-2001db81..x.eml" {
		t.Fatalf("%d %v", code, out)
	}
	m, err := mail.ReadMessage(strings.NewReader(out["mail"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("X-Unsent") != "1" || m.Header.Get("From") != "" || m.Header.Get("To") != "<abuse@example.net>" || m.Header.Get("Reply-To") == "" {
		t.Errorf("headers: %v", m.Header)
	}
	if code, _ := do(t, ts, "POST", "/api/abuse/file", s.Token, body(map[string]any{"to": "x\r\nBcc: y@example.com", "subject": "Abuse", "text": "x"})); code != 400 {
		t.Errorf("a bad address: %d", code)
	}
	if code, out := do(t, ts, "POST", "/api/abuse/file", s.Token, body(map[string]any{"subject": "Abuse", "text": "x"})); code != 200 || strings.Contains(out["mail"].(string), "\r\nTo:") {
		t.Errorf("no address: %d %v", code, out)
	}
}

func TestTeamAbuse(t *testing.T) {
	f := newTeamFixture(t, attackLog)
	var hits atomic.Int64
	f.s.Whois = fakeRegistry(t, &hits)
	_, f.s.Mailer = newMailbox(t)
	const req = `{"client":"3.88.14.201"}`
	// alice has every right, and still can't send in the owner's name.
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/draft", f.alice, req); code != 200 || out["can_send"] != false || out["from"] != nil || out["can_note"] != true {
		t.Errorf("alice: %d %v", code, out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/send", f.alice, req); code != 403 {
		t.Errorf("alice sends: %d %v", code, out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/note", f.alice, `{"client":"3.88.14.201","to":"abuse@amazonaws.com"}`); code != 200 || out["author"] != "alice" || out["reported"] != "3.88.14.201" {
		t.Errorf("alice notes: %d %v", code, out)
	}
	for _, body := range []string{`{"client":"x"}`, `{"client":"3.88.14.201","to":"x"}`} {
		if code, _ := f.do(t, f.teamURL, "POST", "/api/abuse/note", f.alice, body); code != 400 {
			t.Errorf("%s: %d", body, code)
		}
	}
	for path, toks := range map[string][]string{"draft": {f.bob, f.carol}, "file": {f.bob, f.carol}, "send": {f.bob, f.carol}, "note": {f.bob}} {
		for _, tok := range toks {
			if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/"+path, tok, req); code != 403 || out["kind"] != "forbidden" {
				t.Errorf("%s without the right: %d %v", path, code, out)
			}
		}
	}
}
