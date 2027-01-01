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
	"github.com/pcmerc/local-athena/internal/whois"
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

// networkAttackLog has two more of the same network that look for a way in, a
// person in it who gets a password wrong, and another network's 3.96.0.9.
func networkAttackLog(o *engine.Options) {
	attackLog(o)
	f, err := os.Create(filepath.Join(o.Source, "attack2.log.gz"))
	if err != nil {
		panic(err)
	}
	gz := gzip.NewWriter(f)
	at := time.Now().UTC().Add(-50 * time.Minute)
	n := 0
	add := func(client, verb, path string, status int) {
		n++
		fmt.Fprintf(gz, "https %s app/lb-a/1 %s:4100%d 10.0.0.1:80 0.001 0.010 0.000 %d %d 10 100 \"%s https://shop.example.com:443%s HTTP/1.1\" \"curl/8\" - - arn:tg\n",
			at.Add(time.Duration(n)*time.Second).Format("2006-01-02T15:04:05.000000Z"), client, n%10, status, status, verb, path)
	}
	for _, p := range []string{"/.env", "/.git/config", "/patients/Zelda_Quimby/.env"} {
		add("3.88.14.202", "GET", p, 404)
		add("3.90.1.1", "GET", p, 404)
		add("3.96.0.9", "GET", p, 404)
	}
	add("3.88.14.203", "POST", "/login", 401)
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
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/sent", f.alice, `{}`); code != 200 || !strings.Contains(fmt.Sprint(out["reports"]), "by:alice") {
		t.Errorf("alice lists: %d %v", code, out)
	}
	if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/blocklist", f.alice, `{}`); code != 200 || out["files"] == nil {
		t.Errorf("alice blocks: %d %v", code, out)
	}
	for _, body := range []string{`{"client":"x"}`, `{"client":"3.88.14.201","to":"x"}`} {
		if code, _ := f.do(t, f.teamURL, "POST", "/api/abuse/note", f.alice, body); code != 400 {
			t.Errorf("%s: %d", body, code)
		}
	}
	for path, toks := range map[string][]string{"near": {f.bob, f.carol}, "sent": {f.bob, f.carol}, "blocklist": {f.bob, f.carol}, "draft": {f.bob, f.carol}, "file": {f.bob, f.carol}, "send": {f.bob, f.carol}, "note": {f.bob}} {
		for _, tok := range toks {
			if code, out := f.do(t, f.teamURL, "POST", "/api/abuse/"+path, tok, req); code != 403 || out["kind"] != "forbidden" {
				t.Errorf("%s without the right: %d %v", path, code, out)
			}
		}
	}
}

func TestAbuseNetwork(t *testing.T) {
	s, ts := setupWith(t, networkAttackLog)
	post := func(path string, req any) (int, map[string]any) {
		t.Helper()
		b, ok := req.(string)
		if !ok {
			b = body(req)
		}
		return do(t, ts, "POST", "/api/abuse/"+path, s.Token, b)
	}
	near := func(req string) string {
		t.Helper()
		code, out := post("near", req)
		if code != 200 {
			t.Fatalf("near: %d %v", code, out)
		}
		var got []string
		for _, x := range out["near"].([]any) {
			m := x.(map[string]any)
			got = append(got, fmt.Sprint(m["client"], " ", m["what"]))
		}
		return fmt.Sprint(out["networks"], " ", out["holder"], " ", out["total"], " ", out["most"], " ", strings.Join(got, ", "))
	}
	// Without a registry to ask, a network is a /24.
	if got, want := near(`{"client":"3.88.14.201"}`), "[3.88.14.0/24] false 1 19 3.88.14.202 3 probes"; got != want {
		t.Errorf("near: %s, want %s", got, want)
	}
	var hits atomic.Int64
	s.Whois = fakeRegistry(t, &hits)
	if got, want := near(`{"client":"3.88.14.201"}`), "[3.80.0.0/12] true 2 19 3.88.14.202 3 probes, 3.90.1.1 3 probes"; got != want {
		t.Errorf("near: %s, want %s", got, want)
	}
	if got, want := near(`{"client":"3.88.14.201","network":"3.88.14.0/24"}`), "[3.88.14.0/24] true 1 19 3.88.14.202 3 probes"; got != want {
		t.Errorf("near: %s, want %s", got, want)
	}
	if got, want := near(`{"client":"3.88.14.201","network":"3.0.0.0/8"}`), "[3.80.0.0/12] true 2 19 3.88.14.202 3 probes, 3.90.1.1 3 probes"; got != want {
		t.Errorf("near: %s, want %s", got, want)
	}
	for _, bad := range []string{`{}`, `{"client":"x"}`, `{"client":"3.88.14.201","network":"x"}`, `{"client":"3.88.14.201","network":"3.88.15.0/24"}`} {
		if code, _ := post("near", bad); code != 400 {
			t.Errorf("near %s: %d", bad, code)
		}
	}

	s.AbuseContact = &mail.Address{Name: "Example Security", Address: "security@example.com"}
	box, mailer := newMailbox(t)
	s.Mailer = mailer
	code, out := post("draft", `{"client":"3.88.14.201","also":["3.88.14.202","3.90.1.1","3.88.14.203"]}`)
	text := fmt.Sprint(out["text"])
	if code != 200 || out["client"] != "3.88.14.201" || fmt.Sprint(out["also"]) != "[3.88.14.202 3.90.1.1]" || !strings.Contains(fmt.Sprint(out["notes"]), "3.88.14.203") ||
		!strings.Contains(text, "3 addresses in your network AT-88-Z (3.80.0.0/12)") || !strings.Contains(fmt.Sprint(out["subject"]), "from 3 addresses in 3.80.0.0/12") ||
		strings.Contains(text, "Quimby") || strings.Contains(text, "3.88.14.203") || strings.Contains(text, "shop.example.com") {
		t.Fatalf("draft: %d %v\n%s", code, out, text)
	}
	// Not an address of another network, and not too many.
	many := []string{}
	for i := range engine.MaxAbuseClients {
		many = append(many, fmt.Sprintf("3.88.14.%d", i))
	}
	for _, also := range [][]string{{"3.96.0.9"}, {"3.88.14.202", "x"}, {"10.0.0.1"}, many} {
		if code, out := post("draft", map[string]any{"client": "3.88.14.201", "also": also}); code != 400 && code != 500 {
			t.Errorf("also %v: %d %v", also, code, out)
		}
	}

	letter := map[string]any{"client": "3.88.14.201", "also": []string{"3.88.14.202", "3.90.1.1"}, "to": "abuse@amazonaws.com", "subject": out["subject"], "text": text}
	send := func(k string, v any) (int, map[string]any) {
		t.Helper()
		l := map[string]any{}
		for k, v := range letter {
			l[k] = v
		}
		if k != "" {
			l[k] = v
		}
		return post("send", l)
	}
	for _, c := range []struct {
		key  string
		v    any
		code int
	}{
		{"also", []string{"3.88.14.202", "3.96.0.9"}, 403},
		{"also", []string{"3.88.14.202", "3.90.1.10"}, 400},
		{"also", []string{"nobody"}, 400},
		{"also", many, 400},
		{"text", strings.ReplaceAll(text, "3.90.1.1", "3.90.1.12"), 400},
		{"to", "victim@example.com", 403},
	} {
		if code, out := send(c.key, c.v); code != c.code {
			t.Errorf("%s %.60v: %d %v, want %d", c.key, c.v, code, out, c.code)
		}
	}
	if to, _ := box.got(); len(to) != 0 {
		t.Fatalf("sent to %v", to)
	}
	if code, out := send("", nil); code != 200 || out["noted"] != true {
		t.Fatalf("send: %d %v", code, out)
	}
	if _, mails := box.got(); len(mails) != 1 {
		t.Errorf("%d mails", len(mails))
	}
	// The next draft on any of them says so.
	for _, c := range []string{"3.88.14.201", "3.90.1.1"} {
		if _, out := post("draft", `{"client":"`+c+`"}`); strings.Count(fmt.Sprint(out["reported"]), "Abuse report on 3.88.14.201 and 2 more sent to abuse@amazonaws.com") != 1 {
			t.Errorf("reported %s: %v", c, out["reported"])
		}
	}
	if _, out := post("draft", `{"client":"3.88.14.201","also":["3.88.14.202"]}`); len(out["reported"].([]any)) != 1 {
		t.Errorf("reported: %v", out["reported"])
	}

	// An earlier report, noted by hand: both are listed, with what each did
	// since.
	if _, err := s.Engine.AddEvent(engine.EventInput{Time: time.Now().Add(-55 * time.Minute), Label: "Told them", Reported: "3.88.14.201 3.88.14.202", ReportedTo: "abuse@amazonaws.com"}); err != nil {
		t.Fatal(err)
	}
	code, out = post("sent", `{}`)
	list, _ := out["reports"].([]any)
	if code != 200 || len(list) != 2 || out["through"] == nil {
		t.Fatalf("sent: %d %v", code, out)
	}
	now, before := list[0].(map[string]any), list[1].(map[string]any)
	if now["to"] != "abuse@amazonaws.com" || len(now["clients"].([]any)) != 3 || !strings.Contains(fmt.Sprint(now["clients"]), "state:unknown") {
		t.Errorf("the newest: %v", now)
	}
	since := fmt.Sprint(before["clients"])
	if !strings.Contains(since, "client:3.88.14.201 state:quiet") || !strings.Contains(since, "client:3.88.14.202") || !strings.Contains(since, "state:back what:3 probes") {
		t.Errorf("the one before: %v", before)
	}
	// The one that came back, as files to block it with.
	code, out = post("blocklist", `{}`)
	files := fmt.Sprint(out["files"])
	if code != 200 || fmt.Sprint(out["ipv4"], out["suspects"]) != "[3.88.14.202/32] 1" || !strings.Contains(files, "local-athena-reported.csv") || !strings.Contains(files, "local-athena-blocklist.sh") || strings.Contains(files, "Quimby") {
		t.Errorf("blocklist: %d %v", code, out)
	}
	code, out = post("blocklist", `{"for":"traefik"}`)
	if files = fmt.Sprint(out["files"]); code != 200 || !strings.Contains(files, "ClientIP(`3.88.14.202`)") || strings.Contains(files, "local-athena-blocklist.sh") || strings.Contains(files, "Quimby") {
		t.Errorf("blocklist for Traefik: %d %v", code, out)
	}
	if hits.Load() != 1 {
		t.Errorf("%d lookups: the others of a network aren't asked about", hits.Load())
	}
}

func TestAbuseNets(t *testing.T) {
	for _, c := range []struct{ cidr, rng, want string }{
		{"203.0.113.0/24, 198.51.100.0/25", "203.0.113.0 - 203.0.113.255", "[203.0.113.0/24 198.51.100.0/25]"},
		{"", "203.0.113.0 - 203.0.113.255", "[203.0.113.0/24]"},
		{"", "3.80.0.0 - 3.95.255.255", "[3.80.0.0/12]"},
		{"", "203.0.113.4 - 203.0.113.11", "[203.0.113.4/30 203.0.113.8/30]"},
		{"", "203.0.113.9 - 203.0.113.9", "[203.0.113.9/32]"},
		{"", "2001:db8:: - 2001:db8:0:ffff:ffff:ffff:ffff:ffff", "[2001:db8::/48]"},
		{"", "255.255.255.0 - 255.255.255.255", "[255.255.255.0/24]"},
		{"0.0.0.0/0", "0.0.0.0 - 255.255.255.255", "[]"},
		{"::/0", "", "[]"},
		{"x", "3.80.0.0", "[]"},
		{"", "3.95.0.0 - 3.80.0.0", "[]"},
		{"", "3.80.0.0 - 2001:db8::", "[]"},
	} {
		if got := fmt.Sprint(AbuseNets(&whois.Result{CIDR: c.cidr, Range: c.rng})); got != c.want {
			t.Errorf("%q, %q: %s, want %s", c.cidr, c.rng, got, c.want)
		}
	}
}

func TestNames(t *testing.T) {
	for _, c := range []struct {
		text, addr string
		want       bool
	}{
		{"it was 10.0.0.1.", "10.0.0.1", true}, {"10.0.0.1", "10.0.0.1", true}, {"10.0.0.1:443", "10.0.0.1", true}, {"10.0.0.12", "10.0.0.1", false}, {"110.0.0.1", "10.0.0.1", false},
		{"5.10.0.0.1", "10.0.0.1", false}, {"10.0.0.1.2", "10.0.0.1", false}, {"10.0.0.12 and 10.0.0.1, both", "10.0.0.1", true}, {"", "10.0.0.1", false},
		{"2001:db8::1:5", "2001:db8::1", false}, {"2001:db8::1: it", "2001:db8::1", true}, {"2001:db8::10", "2001:db8::1", false}, {"(2001:db8::1)", "2001:db8::1", true},
	} {
		if got := names(c.text, c.addr); got != c.want {
			t.Errorf("%q in %q: %v", c.addr, c.text, got)
		}
	}
}
