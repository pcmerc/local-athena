package engine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/pcmerc/local-athena/internal/redact"
)

// Curl is a command that sends a logged request again, for a POSIX shell
// (sh, bash, zsh): the method, URL and user agent, which is all a log has.
type Curl struct {
	Command string `json:"command"`
	// Notes say what the command leaves out or what to check before
	// running it, for people; they aren't in the command.
	Notes []string `json:"notes"`
}

// maxCurlURL and maxCurlAgent cap what goes into a command.
const (
	maxCurlURL   = 16 << 10
	maxCurlAgent = 2048
)

// ErrNoCurl means a request's log doesn't say enough to send it again.
var ErrNoCurl = errors.New("these logs don't record the request's method and URL")

// Curl finds the request req names and builds a curl command for it.
func (e *Engine) Curl(ctx context.Context, req TraceRequest) (*Curl, error) {
	return e.curl(ctx, req, nil)
}

// RedactedCurl is Curl without the query string or user agent, and with
// the path as a pattern: to show how a request was made, not to send it.
func (e *Engine) RedactedCurl(ctx context.Context, req TraceRequest) (*Curl, error) {
	if e.opts.Redactor == nil {
		return nil, ErrNoRedact
	}
	return e.curl(ctx, req, e.opts.Redactor)
}

func (e *Engine) curl(ctx context.Context, req TraceRequest, rd *redact.Redactor) (*Curl, error) {
	f, err := e.findRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	c, err := e.curlFor(ctx, f, rd)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, ErrNoCurl
	}
	return c, nil
}

// curlFor builds the command for the row f found; nil when its format
// doesn't log a method and URL.
func (e *Engine) curlFor(ctx context.Context, f *found, rd *redact.Redactor) (*Curl, error) {
	tr := f.t.format.Trace
	if tr == nil || tr.Method == "" || tr.URL == "" {
		return nil, nil
	}
	ua := "NULL"
	if tr.UserAgent != "" {
		ua = "CAST(" + tr.UserAgent + " AS VARCHAR)"
	}
	q := fmt.Sprintf("SELECT CAST(%s AS VARCHAR), CAST(%s AS VARCHAR), %s FROM %s WHERE %s LIMIT 1",
		tr.Method, tr.URL, ua, f.t.name, strings.Join(f.pin(), " AND "))
	var method, u, agent sql.NullString
	if err := e.db.QueryRowContext(ctx, q).Scan(&method, &u, &agent); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		return nil, err
	}
	if !u.Valid || u.String == "" {
		return nil, nil
	}
	if e.cantResend(method.String, u.String, u.String) {
		return nil, ErrHidden
	}
	var c *Curl
	if rd != nil {
		c = redactCurl(rd, method.String, u.String)
	} else {
		c = curlCommand(method.String, u.String, agent.String)
	}
	if f.t.format.Name == "s3" {
		c.Notes = append(c.Notes, "S3 requests are signed: without your credentials this one is likely to get 403 AccessDenied.")
	}
	return c, nil
}

// shellQuote quotes s for a POSIX shell: in single quotes nothing is
// special, and a single quote is closed, escaped and reopened.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// curlURL makes a logged URL safe to put in a command: percent-encoding
// spaces, control characters and anything not ASCII (which can hide what a
// URL says, as right-to-left marks do), which servers read as the same URL.
// A URL without a scheme and host, as web server logs write them, gets a
// stand-in host.
func curlURL(raw string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= ' ' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	s := b.String()
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return s, true
	}
	// ALB logs a request it couldn't read as "-" or a bare path; nginx
	// and Apache log only the path.
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return "https://HOST" + s, false
}

// curlAgent keeps a user agent to printable ASCII: anything else becomes ?.
func curlAgent(ua string) string {
	if len(ua) > maxCurlAgent {
		ua = ua[:maxCurlAgent]
	}
	b := []byte(ua)
	for i, c := range b {
		if c < ' ' || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

// curlCommand builds the command. Every value from the log is quoted, and
// -g turns off curl's own reading of [] and {} in the URL.
func curlCommand(method, rawURL, agent string) *Curl {
	c := &Curl{Notes: []string{}}
	if len(rawURL) > maxCurlURL {
		rawURL = rawURL[:maxCurlURL]
		c.Notes = append(c.Notes, "The URL was cut short: it is longer than 16 KB.")
	}
	u, whole := curlURL(rawURL)
	args := []string{"curl", "-sS", "-i", "-g"}
	m := strings.ToUpper(strings.TrimSpace(method))
	token := m != "" && len(m) <= 20
	for _, r := range m {
		if r < 'A' || r > 'Z' {
			token = false
		}
	}
	switch {
	case !token:
		if m != "" && m != "-" {
			c.Notes = append(c.Notes, "The logged method isn't one curl can send, so this sends a GET.")
		}
	case m == "GET":
	case m == "HEAD":
		args = append(args, "-I")
	default:
		args = append(args, "-X", m)
		if m != "OPTIONS" {
			c.Notes = append(c.Notes, m+" can change things on the server: check what it does before you run it. The log has no request body, so none is sent.")
		}
	}
	if a := strings.TrimSpace(agent); a != "" && a != "-" {
		args = append(args, "-A", shellQuote(curlAgent(a)))
	}
	args = append(args, shellQuote(u))
	if !whole {
		c.Notes = append(c.Notes, "The log has no host name: put the site's address in place of HOST.")
	}
	c.Notes = append(c.Notes, "Logs keep no cookies, other headers or body, so the response may differ from what the client got. The command is for bash, zsh and other POSIX shells.")
	c.Command = strings.Join(args, " ")
	return c
}
