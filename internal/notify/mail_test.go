package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// smtpServer is a mail server for the tests: STARTTLS (or TLS from the
// start), AUTH PLAIN, and the replies it is given.
type smtpServer struct {
	ln       net.Listener
	cfg      *tls.Config
	roots    *x509.CertPool
	starttls bool
	implicit bool
	pass     string
	rcpt     []int // RCPT replies, then 250
	max      int   // refuse a mail over this many bytes, if set
	mu       sync.Mutex
	sessions []*session
	dialed   []string
}

type session struct {
	tls        bool
	auth, from string
	to         []string
	data       string
}

func newSMTP(t *testing.T) *smtpServer {
	t.Helper()
	h := httptest.NewUnstartedServer(nil)
	h.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	cfg := &tls.Config{Certificates: h.TLS.Certificates}
	h.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpServer{ln: ln, cfg: cfg, roots: roots, starttls: true, pass: "pw-XXXXsecretXXXX"}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) dial(_ context.Context, _, addr string) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, addr)
	s.mu.Unlock()
	return net.Dial("tcp", s.ln.Addr().String())
}

func (s *smtpServer) got() []*session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*session(nil), s.sessions...)
}

func (s *smtpServer) serve(c net.Conn) {
	defer func() { c.Close() }()
	ss := &session{}
	s.mu.Lock()
	s.sessions = append(s.sessions, ss)
	s.mu.Unlock()
	if s.implicit {
		tc := tls.Server(c, s.cfg)
		if tc.Handshake() != nil {
			return
		}
		c, ss.tls = tc, true
	}
	tp := textproto.NewConn(c)
	_ = tp.PrintfLine("220 smtp.example.com ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		s.mu.Lock()
		switch strings.ToUpper(f[0]) {
		case "EHLO":
			ext := []string{"smtp.example.com"}
			if s.starttls && !ss.tls {
				ext = append(ext, "STARTTLS")
			}
			ext = append(ext, "AUTH PLAIN")
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				_ = tp.PrintfLine("250%s%s", sep, e)
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, s.cfg)
			s.mu.Unlock()
			if tc.Handshake() != nil {
				return
			}
			s.mu.Lock()
			c, ss.tls = tc, true
			tp = textproto.NewConn(tc)
		case "AUTH":
			b, _ := base64.StdEncoding.DecodeString(f[len(f)-1])
			ss.auth = string(b)
			if strings.HasSuffix(ss.auth, "\x00"+s.pass) {
				_ = tp.PrintfLine("235 2.7.0 ok")
			} else {
				_ = tp.PrintfLine("535 5.7.8 Authentication credentials invalid")
			}
		case "MAIL":
			ss.from = line
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			code := 250
			if len(s.rcpt) > 0 {
				code, s.rcpt = s.rcpt[0], s.rcpt[1:]
			}
			ss.to = append(ss.to, line)
			_ = tp.PrintfLine("%d rcpt", code)
		case "DATA":
			_ = tp.PrintfLine("354 go on")
			s.mu.Unlock()
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.max > 0 && len(b) > s.max {
				_ = tp.PrintfLine("552 5.3.4 Message size exceeds fixed limit")
				break
			}
			ss.data = string(b)
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			s.mu.Unlock()
			return
		default:
			_ = tp.PrintfLine("250 ok")
		}
		s.mu.Unlock()
	}
}

func mailTarget(t *testing.T, to string, env map[string]string) Target {
	t.Helper()
	base := map[string]string{EnvSMTPHost: "smtp.example.com", EnvSMTPUser: "alerts@example.com", EnvSMTPPassword: "pw-XXXXsecretXXXX"}
	for k, v := range env {
		base[k] = v
	}
	tg, err := Parse("email:"+to, func(k string) string { return base[k] })
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

// readMail splits a message into its headers and its decoded body.
func readMail(t *testing.T, data string) (*mail.Message, string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	b, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil {
		t.Fatal(err)
	}
	return msg, string(b)
}

func TestEmail(t *testing.T) {
	s := newSMTP(t)
	tg := mailTarget(t, "Ops <ops@example.com>, oncall@example.com", nil)
	opts := Options{Dial: s.dial, RootCAs: s.roots}
	n := New([]Target{tg}, opts)
	since := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	fire := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 3.4%", Detail: "12 of 350 requests",
		Text: "Alert 5xx>2%: 5xx 3.4%, over 2% (12 of 350 requests) in alb_logs", Since: since, At: since, Source: "s3://b/AWSLogs/"}
	n.Send(fire)
	end := fire
	end.State, end.Value, end.Detail, end.Peak, end.Lasted, end.At = "resolved", "5xx 0.2%", "1 of 400 requests", "5xx 9.0%", 5*time.Minute, since.Add(5*time.Minute)
	n.Send(end)
	n.Close(context.Background())
	got := s.got()
	if len(got) != 2 {
		t.Fatalf("%d sessions", len(got))
	}
	if s.dialed[0] != "smtp.example.com:587" {
		t.Errorf("dialed %v", s.dialed)
	}
	g := got[0]
	if !g.tls || g.auth != "\x00alerts@example.com\x00pw-XXXXsecretXXXX" || !strings.HasPrefix(g.from, "MAIL FROM:<alerts@example.com>") ||
		len(g.to) != 2 || g.to[0] != "RCPT TO:<ops@example.com>" || g.to[1] != "RCPT TO:<oncall@example.com>" {
		t.Errorf("session: %+v", g)
	}
	msg, body := readMail(t, g.data)
	hd := msg.Header
	if hd.Get("Subject") != "[local-athena] Alert 5xx>2% on alb_logs: 5xx 3.4%" || hd.Get("From") != "<alerts@example.com>" ||
		hd.Get("To") != `"Ops" <ops@example.com>, <oncall@example.com>` || hd.Get("Auto-Submitted") != "auto-generated" ||
		hd.Get("Content-Type") != "text/plain; charset=utf-8" || hd.Get("Date") != "Sat, 19 Dec 2026 09:00:00 +0000" {
		t.Errorf("headers: %v", hd)
	}
	want := "Alert 5xx>2% on alb_logs\n\n5xx 3.4%, over 2% (12 of 350 requests) in alb_logs\nSince 2026-12-19 09:00:00 UTC\nLogs: `s3://b/AWSLogs/`\n"
	if !strings.HasPrefix(body, want) {
		t.Errorf("body:\n%s\nwant\n%s", body, want)
	}
	msg2, body2 := readMail(t, got[1].data)
	if msg2.Header.Get("In-Reply-To") != hd.Get("Message-ID") || msg2.Header.Get("References") != hd.Get("Message-ID") ||
		msg2.Header.Get("Message-ID") == hd.Get("Message-ID") || !strings.HasPrefix(hd.Get("Message-ID"), "<") {
		t.Errorf("thread: %v / %v", hd, msg2.Header)
	}
	if msg2.Header.Get("Subject") != "[local-athena] Resolved 5xx>2% on alb_logs after 5 min" ||
		!strings.Contains(body2, "Now 5xx 0.2% (1 of 400 requests); at worst 5xx 9.0%") {
		t.Errorf("resolved: %v\n%s", msg2.Header, body2)
	}
}

func TestEmailTLS(t *testing.T) {
	ctx := context.Background()
	m := Message{State: "test"}

	// TLS from the start on 465.
	s := newSMTP(t)
	s.implicit, s.starttls = true, false
	tg := mailTarget(t, "ops@example.com", map[string]string{EnvSMTPHost: "smtp.example.com:465"})
	if err := Test(ctx, tg, m, Options{Dial: s.dial, RootCAs: s.roots}); err != nil {
		t.Fatal(err)
	}
	if g := s.got(); len(g) != 1 || !g[0].tls || g[0].data == "" {
		t.Errorf("465: %+v", g)
	}
	msg, body := readMail(t, s.got()[0].data)
	if msg.Header.Get("Subject") != "[local-athena] Test: alerts will be sent here" || !strings.Contains(body, "This is a test of --notify") {
		t.Errorf("test mail: %v\n%s", msg.Header, body)
	}

	// No STARTTLS: nothing is sent, the password least of all.
	s = newSMTP(t)
	s.starttls = false
	tg = mailTarget(t, "ops@example.com", nil)
	err := Test(ctx, tg, m, Options{Dial: s.dial, RootCAs: s.roots})
	if err == nil || !strings.Contains(err.Error(), "doesn't offer STARTTLS") {
		t.Errorf("no STARTTLS: %v", err)
	}
	if g := s.got(); g[0].auth != "" || g[0].from != "" {
		t.Errorf("sent without TLS: %+v", g[0])
	}

	// A certificate the system doesn't trust.
	s = newSMTP(t)
	err = Test(ctx, tg, m, Options{Dial: s.dial})
	if err == nil || !strings.Contains(err.Error(), "certificate isn't trusted") {
		t.Errorf("untrusted: %v", err)
	}
	if g := s.got(); g[0].auth != "" {
		t.Errorf("signed in over an untrusted connection: %+v", g[0])
	}

	// On this machine, plain SMTP is fine.
	s = newSMTP(t)
	s.starttls = false
	tg = mailTarget(t, "ops@example.com", map[string]string{EnvSMTPHost: "127.0.0.1:25"})
	if err := Test(ctx, tg, m, Options{Dial: s.dial}); err != nil {
		t.Fatal(err)
	}
	if g := s.got(); g[0].tls || g[0].auth == "" || g[0].data == "" {
		t.Errorf("loopback: %+v", g[0])
	}
}

func TestEmailFailures(t *testing.T) {
	ctx := context.Background()
	s := newSMTP(t)
	tg := mailTarget(t, "ops@example.com", map[string]string{EnvSMTPPassword: "wrong-XXXXsecretXXXX"})
	err := Test(ctx, tg, Message{}, Options{Dial: s.dial, RootCAs: s.roots})
	if err == nil || !strings.Contains(err.Error(), "smtp.example.com refused the user name or password (535") ||
		strings.Contains(err.Error(), "XXXXsecretXXXX") {
		t.Errorf("535: %v", err)
	}

	// A 4xx is tried again; a 5xx isn't.
	s = newSMTP(t)
	s.rcpt = []int{450, 250}
	tg = mailTarget(t, "ops@example.com", nil)
	n := &Notifier{opts: Options{Dial: s.dial, RootCAs: s.roots, Backoff: []time.Duration{time.Millisecond}}}
	if err := n.deliver(ctx, tg, Message{State: "firing", Rule: "r", Table: "t"}); err != nil {
		t.Fatal(err)
	}
	if g := s.got(); len(g) != 2 || g[1].data == "" {
		t.Errorf("retry: %d sessions", len(g))
	}
	s.rcpt = []int{550}
	err = n.deliver(ctx, tg, Message{State: "firing", Rule: "r", Table: "t"})
	if err == nil || !strings.Contains(err.Error(), "refused the mail: 550 rcpt") || len(s.got()) != 3 {
		t.Errorf("550: %v, %d sessions", err, len(s.got()))
	}

	// Nothing listening.
	n.opts.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: io.ErrUnexpectedEOF}
	}
	n.opts.Backoff = []time.Duration{}
	if err := n.deliver(ctx, tg, Message{State: "firing"}); err == nil || !strings.Contains(err.Error(), "could not reach smtp.example.com") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestMailHeaders(t *testing.T) {
	m := Message{State: "firing", Rule: "x\r\nBcc: evil@example.com", Table: "t\nX-Evil: 1", Value: "5xx 3%"}
	from, _ := mail.ParseAddress("a@example.com")
	to, _ := mail.ParseAddressList("b@example.com")
	raw := string(m.mail(from, to))
	head := raw[:strings.Index(raw, "\r\n\r\n")]
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(l, "Bcc:") || strings.HasPrefix(l, "X-Evil:") {
			t.Errorf("header injected: %q", l)
		}
	}
	msg, _ := readMail(t, raw)
	if s := msg.Header.Get("Subject"); s != "[local-athena] Alert x Bcc: evil@example.com on t X-Evil: 1: 5xx 3%" {
		t.Errorf("subject: %q", s)
	}
	// A subject outside ASCII is encoded.
	m = Message{State: "digest", Lines: []string{"Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET · ü"}}
	raw = string(m.mail(from, to))
	if !strings.Contains(raw, "Subject: =?utf-8?q?") {
		t.Errorf("subject not encoded: %s", raw)
	}
}
