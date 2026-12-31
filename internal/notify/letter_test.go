package notify

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestLetter(t *testing.T) {
	env := map[string]string{EnvSMTPHost: "smtp.example.com", EnvSMTPUser: "alerts@example.com", EnvSMTPPassword: "pw-XXXXsecretXXXX"}
	mailer := func(s *smtpServer) *Mailer {
		t.Helper()
		m, err := NewMailer(func(k string) string { return env[k] }, Options{Dial: s.dial, RootCAs: s.roots})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	us := &mail.Address{Name: "Example Security", Address: "security@example.com"}
	l := Letter{To: &mail.Address{Address: "abuse@example.net"}, ReplyTo: us, At: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC),
		Subject: "Abuse report\r\nBcc: everyone@example.org", Text: "Hello,\n.\nQUIT\nit was = you\n"}

	s := newSMTP(t)
	m := mailer(s)
	if m.Host() != "smtp.example.com" || m.From().Address != "alerts@example.com" {
		t.Errorf("%s, from %s", m.Host(), m.From())
	}
	if err := m.Send(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	got := s.got()
	if len(got) != 1 || !got[0].tls || len(got[0].to) != 2 || got[0].to[0] != "RCPT TO:<abuse@example.net>" || got[0].to[1] != "RCPT TO:<security@example.com>" {
		t.Fatalf("sent: %+v", got)
	}
	msg, body := readMail(t, got[0].data)
	hd := msg.Header
	// The copy isn't named, a line break in the subject starts no header, and
	// a lone dot doesn't end the mail.
	if hd.Get("To") != "<abuse@example.net>" || hd.Get("Reply-To") != `"Example Security" <security@example.com>` || hd.Get("Bcc") != "" ||
		hd.Get("From") != "<alerts@example.com>" || !strings.HasPrefix(hd.Get("Subject"), "Abuse report") || hd.Get("X-Unsent") != "" || hd.Get("Auto-Submitted") != "" {
		t.Errorf("headers: %v", hd)
	}
	if strings.TrimRight(body, "\r\n") != strings.TrimRight(l.Text, "\n") {
		t.Errorf("body: %q", body)
	}
	if strings.Contains(got[0].data, "local-athena") {
		t.Errorf("names the program:\n%s", got[0].data)
	}

	// A draft has no sender yet, and nobody to go to when nobody is known.
	d := l
	d.To = nil
	msg, _ = readMail(t, string(d.Bytes(nil)))
	if hd := msg.Header; hd.Get("X-Unsent") != "1" || hd.Get("From") != "" || hd.Get("To") != "" || hd.Get("Reply-To") == "" || hd.Get("Bcc") != "" {
		t.Errorf("draft: %v", hd)
	}
	if err := m.Send(context.Background(), d); err == nil {
		t.Error("sent to nobody")
	}

	// Refused, or never handed over: it wasn't sent, and it isn't tried again.
	s = newSMTP(t)
	s.rcpt = []int{550}
	if err := mailer(s).Send(context.Background(), l); err == nil || errors.Is(err, ErrMaybeSent) || len(s.got()) != 1 || s.got()[0].data != "" {
		t.Errorf("refused: %v, %d sessions", err, len(s.got()))
	}
	s = newSMTP(t)
	s.starttls = false
	if err := mailer(s).Send(context.Background(), l); err == nil || errors.Is(err, ErrMaybeSent) || s.got()[0].auth != "" || s.got()[0].data != "" {
		t.Errorf("without TLS: %v, %+v", err, s.got()[0])
	}

	// No mail server is no error; half of one is.
	if m, err := NewMailer(func(string) string { return "" }, Options{}); m != nil || err != nil {
		t.Errorf("none set: %v, %v", m, err)
	}
	if _, err := NewMailer(func(k string) string {
		return map[string]string{EnvSMTPHost: "smtp.example.com"}[k]
	}, Options{}); err == nil || !strings.Contains(err.Error(), EnvSMTPFrom) {
		t.Errorf("no sender: %v", err)
	}
}
