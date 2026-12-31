package notify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// The mail server is set in the environment, the password with it: the
// command line names only who the mail goes to.
const (
	EnvSMTPHost     = "LOCAL_ATHENA_SMTP_HOST"
	EnvSMTPUser     = "LOCAL_ATHENA_SMTP_USER"
	EnvSMTPPassword = "LOCAL_ATHENA_SMTP_PASSWORD"
	EnvSMTPFrom     = "LOCAL_ATHENA_SMTP_FROM"
)

const maxRecipients = 20

// A mailer sends mail through one SMTP server, over TLS: from the start on
// port 465, and otherwise after STARTTLS, which it insists on. Only a
// server on this machine may go without, as nothing then leaves it.
type mailer struct {
	host, port string
	user, pass string
	from       *mail.Address
	to         []*mail.Address
}

func parseEmail(spec, from string, getenv func(string) string) (Target, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if len(spec) > maxURL {
		return Target{}, fmt.Errorf("--notify email%s: the list of addresses is longer than %d characters", from, maxURL)
	}
	to, err := mail.ParseAddressList(spec)
	if err != nil || len(to) == 0 {
		return Target{}, fmt.Errorf("--notify email%s: give the addresses to send to, separated by commas: email:ops@example.com", from)
	}
	if len(to) > maxRecipients {
		return Target{}, fmt.Errorf("--notify email%s: at most %d addresses (a mailing list can take the rest)", from, maxRecipients)
	}
	if strings.TrimSpace(getenv(EnvSMTPHost)) == "" {
		return Target{}, fmt.Errorf("--notify email: set %s to your mail server, as smtp.example.com:587, and %s, %s and %s to sign in and send as",
			EnvSMTPHost, EnvSMTPUser, EnvSMTPPassword, EnvSMTPFrom)
	}
	m, err := mailServer(getenv)
	if err != nil {
		return Target{}, fmt.Errorf("--notify email: %w", err)
	}
	m.to = to
	label := "email to " + to[0].Address
	if len(to) > 1 {
		label += fmt.Sprintf(" and %d more", len(to)-1)
	}
	return Target{Kind: Email, mail: m, Label: label + " via " + m.host}, nil
}

// mailServer is the one set in the environment, and who its mail is from.
func mailServer(getenv func(string) string) (*mailer, error) {
	server := strings.TrimSpace(getenv(EnvSMTPHost))
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		host, port = server, "587"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || !hostLike(host) {
		return nil, fmt.Errorf("%s must be the mail server's host name, with :port if it isn't 587 (465 for TLS from the start)", EnvSMTPHost)
	}
	m := &mailer{host: host, port: port, user: strings.TrimSpace(getenv(EnvSMTPUser)), pass: getenv(EnvSMTPPassword)}
	switch {
	case m.user != "" && m.pass == "":
		return nil, fmt.Errorf("%s is set, so set %s too", EnvSMTPUser, EnvSMTPPassword)
	case m.user == "" && m.pass != "":
		return nil, fmt.Errorf("%s is set, so set %s too", EnvSMTPPassword, EnvSMTPUser)
	}
	sender := strings.TrimSpace(getenv(EnvSMTPFrom))
	if sender == "" {
		sender = m.user
	}
	if m.from, err = mail.ParseAddress(sender); err != nil {
		return nil, fmt.Errorf("set %s to the address the mail comes from", EnvSMTPFrom)
	}
	return m, nil
}

// hostLike is whether s is a host name or an IP address.
func hostLike(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// oneLine keeps a header's value on its line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// subject is the mail's subject line.
func (m Message) subject() string {
	head, _ := m.plain()
	switch m.State {
	case "firing":
		if m.Value != "" {
			head += ": " + m.Value
		}
	case "test":
		head = "Test: alerts will be sent here"
	}
	return cut(oneLine("[local-athena] "+head), 200)
}

// messageID is the same for an alert's start and its end, so that the end
// can say which mail it answers and mail programs put them together.
func (m Message) messageID() string {
	if m.State != "firing" && m.State != "resolved" {
		return "<" + randomKey() + randomKey() + "@local-athena>"
	}
	h := sha256.Sum256([]byte(alertKey(m) + "\x00" + m.Since.UTC().Format(time.RFC3339Nano)))
	return "<" + hex.EncodeToString(h[:16]) + "@local-athena>"
}

// mail is m as a plain-text message (no HTML, so nothing in it runs or
// links anywhere by itself), with its files attached.
func (m Message) mail(from *mail.Address, to []*mail.Address) []byte {
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from.String())
	var tos []string
	for _, a := range to {
		tos = append(tos, a.String())
	}
	h("To", strings.Join(tos, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", m.subject()))
	at := m.At
	if at.IsZero() {
		at = time.Now()
	}
	h("Date", at.Format(time.RFC1123Z))
	id := m.messageID()
	if m.State == "resolved" && !m.Since.IsZero() {
		h("In-Reply-To", id)
		h("References", id)
		id = "<" + randomKey() + randomKey() + "@local-athena>"
	}
	h("Message-ID", id)
	h("MIME-Version", "1.0")
	// Sent by a program: out-of-office replies should leave it be.
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")
	boundary := ""
	if len(m.Files) > 0 {
		// Nothing in the parts can end them: the text is quoted-printable,
		// in which = is written =3D, and the files are base64.
		boundary = "=_" + randomKey() + randomKey()
		h("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
		b.WriteString("\r\n--" + boundary + "\r\n")
	}
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	head, rest := m.plainText(true, m.links())
	q := quotedprintable.NewWriter(&b)
	fmt.Fprintf(q, "%s\n\n", head)
	for _, l := range rest {
		fmt.Fprintf(q, "%s\n", l)
	}
	fmt.Fprint(q, "\n-- \nSent by local-athena (--notify).\n")
	_ = q.Close()
	for _, f := range m.Files {
		name := fileName(f.Name)
		b.WriteString("\r\n--" + boundary + "\r\n")
		h("Content-Type", mime.FormatMediaType(f.Type, map[string]string{"charset": "utf-8", "name": name}))
		h("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		h("Content-Transfer-Encoding", "base64")
		b.WriteString("\r\n")
		for s := base64.StdEncoding.EncodeToString([]byte(f.Text)); s != ""; {
			n := min(len(s), 76)
			b.WriteString(s[:n] + "\r\n")
			s = s[n:]
		}
	}
	if boundary != "" {
		b.WriteString("\r\n--" + boundary + "--\r\n")
	}
	return b.Bytes()
}

// fileName keeps of an attachment's name what any system can save it as.
func fileName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' {
			return r
		}
		return '-'
	}, s)
}

const (
	mailTimeout        = 30 * time.Second
	mailBytesPerSecond = 100 << 10
)

// sendMail delivers m to t's addresses.
func (n *Notifier) sendMail(ctx context.Context, t Target, m Message) error {
	return t.mail.send(ctx, n.opts.Dial, n.opts.RootCAs, m.mail(t.mail.from, t.mail.to))
}

// send hands body to the mail server, for mc's addresses. Its errors name
// the server and what it said, never the password.
func (mc *mailer) send(ctx context.Context, dial dialer, roots *x509.CertPool, body []byte) error {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(mc.host, mc.port))
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("stopped before it could be sent")
		}
		return errRetry{err: fmt.Errorf("could not reach %s: %v", mc.host, plainErr(err))}
	}
	defer conn.Close()
	// A mail with files gets the time a slow line takes for them.
	_ = conn.SetDeadline(time.Now().Add(mailTimeout + time.Duration(len(body)/mailBytesPerSecond)*time.Second))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	cfg := &tls.Config{ServerName: mc.host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	if mc.port == "465" {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return mailErr(ctx, mc.host, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, mc.host)
	if err != nil {
		return mailErr(ctx, mc.host, err)
	}
	defer c.Close()
	if mc.port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok && !loopback(mc.host) {
			if err := c.StartTLS(cfg); err != nil {
				return mailErr(ctx, mc.host, err)
			}
		} else if !loopback(mc.host) {
			return fmt.Errorf("%s doesn't offer STARTTLS, and local-athena sends mail only over TLS (port 465 is TLS from the start)", mc.host)
		}
	}
	if mc.user != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return fmt.Errorf("%s offers no sign-in (AUTH), so %s and %s can't be used there", mc.host, EnvSMTPUser, EnvSMTPPassword)
		}
		if err := c.Auth(smtp.PlainAuth("", mc.user, mc.pass, mc.host)); err != nil {
			return mailErr(ctx, mc.host, err)
		}
	}
	if err := c.Mail(mc.from.Address); err != nil {
		return mailErr(ctx, mc.host, err)
	}
	for _, a := range mc.to {
		if err := c.Rcpt(a.Address); err != nil {
			return mailErr(ctx, mc.host, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return bodyErr(mailErr(ctx, mc.host, err))
	}
	if _, err := w.Write(body); err != nil {
		return bodyErr(mailErr(ctx, mc.host, err))
	}
	if err := w.Close(); err != nil {
		return bodyErr(mailErr(ctx, mc.host, err))
	}
	_ = c.Quit()
	return nil
}

// deliverMail sends m, and without its files if the server takes everything
// but them: too much for it, or a kind of file it doesn't let through. The
// alert counts for more than its report.
func (n *Notifier) deliverMail(ctx context.Context, t Target, m Message) error {
	err := n.retry(ctx, func() error { return n.sendMail(ctx, t, m) })
	var body errBody
	if len(m.Files) == 0 || !errors.As(err, &body) || ctx.Err() != nil {
		return err
	}
	m.Files, m.NoFile = nil, "the mail server didn't take the mail with it attached"
	if again := n.retry(ctx, func() error { return n.sendMail(ctx, t, m) }); again != nil {
		return again
	}
	n.opts.Logf("the report was left out of the mail to %s: %v", t.Label, err)
	return nil
}

// errBody is an error from handing over the mail itself, the server having
// taken who it is from and to.
type errBody struct{ error }

// errSaid is what the server answered, rather than the connection failing.
type errSaid struct{ error }

func bodyErr(err error) error {
	var re errRetry
	if errors.As(err, &re) {
		re.err = errBody{re.err}
		return re
	}
	return errBody{err}
}

// mailErr says why a mail wasn't sent, and whether to try again: the server
// asked to (a 4xx reply) or the connection broke.
func mailErr(ctx context.Context, host string, err error) error {
	if ctx.Err() != nil {
		return errors.New("stopped before it could be sent")
	}
	var te *textproto.Error
	var ce *tls.CertificateVerificationError
	var ue x509.UnknownAuthorityError
	var he x509.HostnameError
	switch {
	case errors.As(err, &te):
		said := printable(te.Msg, 200)
		switch {
		case te.Code == 535 || te.Code == 534:
			return errSaid{fmt.Errorf("%s refused the user name or password (%d %s)", host, te.Code, said)}
		case te.Code >= 400 && te.Code < 500:
			return errRetry{err: errSaid{fmt.Errorf("%s: %d %s", host, te.Code, said)}}
		}
		return errSaid{fmt.Errorf("%s refused the mail: %d %s", host, te.Code, said)}
	case errors.As(err, &ce), errors.As(err, &ue), errors.As(err, &he):
		return fmt.Errorf("%s: its certificate isn't trusted, so nothing was sent (%v)", host, plainErr(err))
	}
	return errRetry{err: fmt.Errorf("%s: %v", host, plainErr(err))}
}

// plainErr is err as one printable line.
func plainErr(err error) string {
	return printable(err.Error(), 300)
}
