package notify

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"time"
)

// A Letter is a mail that a person sends, having read it: a report on an
// address to the network it is in. Unlike an alert, it says nothing of the
// program that wrote it, and answers go to whoever sends it.
type Letter struct {
	To      *mail.Address
	ReplyTo *mail.Address // nil: answers go to who it is from
	Subject string
	Text    string // plain text, its lines ending in \n
	At      time.Time
}

// Bytes is the mail as it is sent. As a draft, with from nil, it has no
// sender: the mail program it is opened in fills that in.
func (l Letter) Bytes(from *mail.Address) []byte {
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	if from != nil {
		h("From", from.String())
	} else {
		h("X-Unsent", "1") // Outlook opens it for editing
	}
	if l.To != nil {
		h("To", l.To.String())
	}
	if l.ReplyTo != nil && (from == nil || !strings.EqualFold(from.Address, l.ReplyTo.Address)) {
		h("Reply-To", l.ReplyTo.String())
	}
	h("Subject", mime.QEncoding.Encode("utf-8", cut(oneLine(l.Subject), 200)))
	h("Date", l.At.Format(time.RFC1123Z))
	if from != nil {
		_, domain, _ := strings.Cut(from.Address, "@")
		if !hostLike(domain) {
			domain = "localhost"
		}
		h("Message-ID", "<"+randomKey()+randomKey()+"@"+domain+">")
	}
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	_, _ = q.Write([]byte(l.Text))
	_ = q.Close()
	return b.Bytes()
}

// dialer connects to a mail server.
type dialer = func(ctx context.Context, network, addr string) (net.Conn, error)

// ErrMaybeSent is for a letter whose server broke off after it was handed
// over: it may be on its way all the same.
var ErrMaybeSent = errors.New("the mail may have been sent all the same: look for the copy you get before you send it again")

// A Mailer sends letters through the mail server that alerts go through.
type Mailer struct {
	m     *mailer
	dial  dialer
	roots *x509.CertPool
}

// NewMailer is the mail server set in the environment, and nil if none is.
// Of o, only Dial and RootCAs count.
func NewMailer(getenv func(string) string, o Options) (*Mailer, error) {
	if strings.TrimSpace(getenv(EnvSMTPHost)) == "" {
		return nil, nil
	}
	m, err := mailServer(getenv)
	if err != nil {
		return nil, err
	}
	return &Mailer{m: m, dial: o.Dial, roots: o.RootCAs}, nil
}

// From is who the mail is from.
func (m *Mailer) From() *mail.Address { a := *m.m.from; return &a }

// Host is the mail server's name.
func (m *Mailer) Host() string { return m.m.host }

// Send sends l once, and a copy of it to whoever answers go to. It isn't
// tried again, as the server may have taken it before the connection broke:
// that is for the person who sends it to decide.
func (m *Mailer) Send(ctx context.Context, l Letter) error {
	if l.To == nil {
		return errors.New("the mail has no address to go to")
	}
	mc := *m.m
	mc.to = []*mail.Address{l.To}
	copyTo := l.ReplyTo
	if copyTo == nil {
		copyTo = mc.from
	}
	if !strings.EqualFold(copyTo.Address, l.To.Address) {
		mc.to = append(mc.to, copyTo)
	}
	err := mc.send(ctx, m.dial, m.roots, l.Bytes(mc.from))
	inner := err
	if broke, ok := err.(errRetry); ok {
		inner = broke.err
	}
	var body errBody
	var said errSaid
	if !errors.As(inner, &body) || errors.As(body.error, &said) {
		return err // it was never handed over, or the server said no
	}
	if ctx.Err() != nil {
		return ErrMaybeSent
	}
	return fmt.Errorf("%w; %w", err, ErrMaybeSent)
}
