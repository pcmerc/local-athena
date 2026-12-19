// Package notify sends alerts to webhooks: a Slack incoming webhook, or any
// HTTPS URL as plain JSON.
//
// A webhook URL is a secret (anyone who has it can post), so it is never
// printed, logged or put in an error: only its kind and host are.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind is the format a webhook is sent in.
type Kind string

const (
	Slack Kind = "slack"
	JSON  Kind = "json"
)

// A Target is one place alerts are sent to.
type Target struct {
	Kind Kind
	url  *url.URL
	// Label names it without the secret part: "Slack (hooks.slack.com)".
	Label string
}

const maxURL = 2048

// Parse reads a --notify value: a URL, or env:NAME to read the URL from the
// environment variable NAME, with slack: or json: in front to pick the
// format. Without one, a Slack webhook host means Slack and anything else
// means JSON.
func Parse(spec string, getenv func(string) string) (Target, error) {
	spec = strings.TrimSpace(spec)
	var kind Kind
	for _, k := range []Kind{Slack, JSON} {
		if p := string(k) + ":"; strings.HasPrefix(strings.ToLower(spec), p) && !strings.HasPrefix(strings.ToLower(spec), p+"//") {
			kind, spec = k, strings.TrimSpace(spec[len(p):])
		}
	}
	from := ""
	if name, ok := strings.CutPrefix(spec, "env:"); ok {
		if !envName(name) {
			return Target{}, fmt.Errorf("--notify env:%s: give the name of an environment variable", name)
		}
		from = " (from $" + name + ")"
		spec = strings.TrimSpace(getenv(name))
		if spec == "" {
			return Target{}, fmt.Errorf("--notify env:%s: $%s is not set", name, name)
		}
	}
	// From here on the value may be the secret itself: errors say what is
	// wrong with it without repeating it.
	if len(spec) > maxURL {
		return Target{}, fmt.Errorf("--notify%s: the URL is longer than %d characters", from, maxURL)
	}
	u, err := url.Parse(spec)
	switch {
	case err != nil || u.Host == "" || u.Opaque != "":
		return Target{}, fmt.Errorf("--notify%s: not a URL; give the webhook's https:// address, or env:NAME", from)
	case !strings.EqualFold(u.Scheme, "https"):
		return Target{}, fmt.Errorf("--notify%s: the webhook must be https://, so the alert and the URL's secret aren't sent in the clear", from)
	}
	u.Scheme = "https"
	host := u.Hostname()
	if kind == "" {
		kind = JSON
		if isSlackHost(host) {
			kind = Slack
		}
	}
	name := map[Kind]string{Slack: "Slack", JSON: "JSON"}[kind]
	return Target{Kind: kind, url: u, Label: name + " (" + host + ")"}, nil
}

func isSlackHost(h string) bool {
	h = strings.ToLower(h)
	return h == "hooks.slack.com" || h == "hooks.slack-gov.com"
}

func envName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, r := range s {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// A Message is an alert starting or ending, or the daily digest.
type Message struct {
	// State is "firing", "resolved", "test" or "digest".
	State  string
	Rule   string
	Table  string
	Value  string // "5xx 3.4%"
	Detail string // "12 of 350 requests in the newest 5 min of logs"
	// Text is the one line the terminal shows.
	Text string
	// Since: when it started firing; Lasted: how long, for a resolved one.
	Since  time.Time
	Lasted time.Duration
	Peak   string // the worst value, for a resolved one
	At     time.Time
	Source string // the logs, as local-athena was given them
	// For a digest: its text, a line each (the first a heading), in which
	// what came from the logs is in backticks and holds none; and the same
	// as data, for the JSON payload's digest field.
	Lines []string
	Data  any
}

// payload is the plain JSON body.
type payload struct {
	Type          string  `json:"type"` // always "alert"
	State         string  `json:"state"`
	Rule          string  `json:"rule,omitempty"`
	Table         string  `json:"table,omitempty"`
	Value         string  `json:"value,omitempty"`
	Detail        string  `json:"detail,omitempty"`
	Peak          string  `json:"peak,omitempty"`
	Since         string  `json:"since,omitempty"`
	LastedSeconds float64 `json:"lasted_seconds,omitempty"`
	At            string  `json:"at"`
	Source        string  `json:"source,omitempty"`
	Message       string  `json:"message"`
	Digest        any     `json:"digest,omitempty"`
}

func (m Message) body(k Kind) ([]byte, error) {
	if k == Slack {
		return json.Marshal(map[string]any{
			"text":         slackText(m),
			"unfurl_links": false,
			"unfurl_media": false,
		})
	}
	p := payload{Type: "alert", State: m.State, Rule: m.Rule, Table: m.Table, Value: m.Value,
		Detail: m.Detail, Peak: m.Peak, At: m.At.UTC().Format(time.RFC3339), Source: m.Source, Message: m.Text}
	if m.State == "digest" {
		p.Type, p.Message, p.Digest = "digest", strings.Join(m.Lines, "\n"), m.Data
	}
	if !m.Since.IsZero() {
		p.Since = m.Since.UTC().Format(time.RFC3339)
	}
	if m.State == "resolved" {
		p.LastedSeconds = m.Lasted.Round(time.Second).Seconds()
	}
	return json.Marshal(p)
}

// slackEscape keeps text as text: Slack reads <…> as links and mentions
// (<!channel>), and & starts an entity.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func slackText(m Message) string {
	e := slackEscape
	var b strings.Builder
	switch m.State {
	case "digest":
		for i, l := range m.Lines {
			if i == 0 {
				fmt.Fprintf(&b, ":bar_chart: *%s*", e(l))
				continue
			}
			if rest, ok := strings.CutPrefix(l, "  "); ok {
				l = "• " + rest // a table's details
			}
			b.WriteString("\n" + e(l))
		}
	case "test":
		b.WriteString(":white_check_mark: local-athena can post here. Alerts will look like this one.")
	case "resolved":
		fmt.Fprintf(&b, ":large_green_circle: *Resolved %s* on %s", e(m.Rule), e(m.Table))
		if m.Lasted > 0 {
			fmt.Fprintf(&b, " after %s", lasted(m.Lasted))
		}
		fmt.Fprintf(&b, "\nNow %s (%s)", e(m.Value), e(m.Detail))
		if m.Peak != "" && m.Peak != m.Value {
			fmt.Fprintf(&b, "; at worst %s", e(m.Peak))
		}
	default:
		fmt.Fprintf(&b, ":red_circle: *Alert %s* on %s\n%s", e(m.Rule), e(m.Table), e(strings.TrimPrefix(m.Text, "Alert "+m.Rule+": ")))
	}
	if m.Source != "" {
		fmt.Fprintf(&b, "\nLogs: `%s`", strings.ReplaceAll(e(m.Source), "`", "'"))
	}
	return b.String()
}

func lasted(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
	return fmt.Sprintf("%.1f h", d.Hours())
}

// Options tune a Notifier; the zero value is fine.
type Options struct {
	// Client sends the requests (tests give one that trusts their server).
	// It must not follow redirects: the default doesn't.
	Client    *http.Client
	UserAgent string
	// Logf reports what couldn't be sent, on the terminal.
	Logf func(format string, args ...any)
	// Backoff is the wait before each retry (default 2s, 10s, 30s).
	Backoff []time.Duration
	// PerMinute caps the messages sent to one target (default 10, with a
	// burst of as many).
	PerMinute int
}

const queueSize = 64

// A Notifier sends messages to its targets in the background, in order,
// retrying for a while if one can't be reached.
type Notifier struct {
	opts    Options
	workers []*worker
	wg      sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
	// mu guards closed: Send holds it to queue, Close to close the queues.
	mu     sync.RWMutex
	closed bool
}

type worker struct {
	t       Target
	q       chan Message
	tokens  float64
	last    time.Time
	dropped int // since last reported
	mu      sync.Mutex
}

// NewClient is the HTTP client notifications are sent with: a timeout, the
// proxy settings from the environment, and no redirects (a webhook that
// redirects would send the alert, and maybe the URL's secret, elsewhere).
func NewClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// New starts a Notifier for targets. Close it to send what is queued.
func New(targets []Target, opts Options) *Notifier {
	if opts.Client == nil {
		opts.Client = NewClient()
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.Backoff == nil {
		opts.Backoff = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second}
	}
	if opts.PerMinute <= 0 {
		opts.PerMinute = 10
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "local-athena"
	}
	n := &Notifier{opts: opts}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	for _, t := range targets {
		w := &worker{t: t, q: make(chan Message, queueSize), tokens: float64(opts.PerMinute)}
		n.workers = append(n.workers, w)
		n.wg.Add(1)
		go n.run(w)
	}
	return n
}

// Send queues m for every target, without waiting. A target that is too far
// behind, or past its messages a minute, misses it, and the terminal says so.
func (n *Notifier) Send(m Message) {
	if n == nil {
		return
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.closed {
		return
	}
	now := time.Now()
	for _, w := range n.workers {
		w.mu.Lock()
		w.tokens += now.Sub(w.last).Minutes() * float64(n.opts.PerMinute)
		if full := float64(n.opts.PerMinute); w.tokens > full {
			w.tokens = full
		}
		w.last = now
		ok := w.tokens >= 1
		if ok {
			w.tokens--
		}
		w.mu.Unlock()
		if ok {
			select {
			case w.q <- m:
				w.mu.Lock()
				skipped := w.dropped
				w.dropped = 0
				w.mu.Unlock()
				if skipped > 0 {
					n.opts.Logf("sending alerts to %s again (%d skipped)", w.t.Label, skipped)
				}
				continue
			default:
			}
		}
		w.mu.Lock()
		w.dropped++
		first := w.dropped == 1
		w.mu.Unlock()
		if first {
			n.opts.Logf("not sending alerts to %s for now: more than %d a minute (the terminal and the page still show them)", w.t.Label, n.opts.PerMinute)
		}
	}
}

func (n *Notifier) run(w *worker) {
	defer n.wg.Done()
	for m := range w.q {
		if err := n.deliver(n.ctx, w.t, m); err != nil {
			what := "alert"
			if m.State == "digest" {
				what = "daily digest"
			}
			n.opts.Logf("%s not sent to %s: %v", what, w.t.Label, err)
		}
	}
}

// Close sends what is queued, waiting until ctx is done at most, then stops.
func (n *Notifier) Close(ctx context.Context) {
	if n == nil {
		return
	}
	n.once.Do(func() {
		n.mu.Lock()
		n.closed = true
		for _, w := range n.workers {
			close(w.q)
		}
		n.mu.Unlock()
		done := make(chan struct{})
		go func() { n.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			n.cancel()
			<-done
		}
		n.cancel()
	})
}

// Test sends a test message to t and says whether it got there.
func Test(ctx context.Context, t Target, m Message, opts Options) error {
	if opts.Client == nil {
		opts.Client = NewClient()
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "local-athena"
	}
	m.State = "test"
	n := &Notifier{opts: opts}
	n.opts.Backoff = []time.Duration{}
	return n.deliver(ctx, t, m)
}

// errRetry marks a failure worth trying again: the network, a rate limit, a
// server error. after is how long the server asked to wait, if it said.
type errRetry struct {
	err   error
	after time.Duration
}

func (e errRetry) Error() string { return e.err.Error() }

func (n *Notifier) deliver(ctx context.Context, t Target, m Message) error {
	body, err := m.body(t.Kind)
	if err != nil {
		return err
	}
	for try := 0; ; try++ {
		err = n.post(ctx, t, body)
		var re errRetry
		if err == nil || !errors.As(err, &re) || try >= len(n.opts.Backoff) {
			if re.err != nil {
				return re.err
			}
			return err
		}
		wait := n.opts.Backoff[try]
		if re.after > wait {
			wait = re.after
		}
		select {
		case <-ctx.Done():
			return re.err
		case <-time.After(wait):
		}
	}
}

func (n *Notifier) post(ctx context.Context, t Target, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("could not make the request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", n.opts.UserAgent)
	resp, err := n.opts.Client.Do(req)
	if err != nil {
		// A *url.Error repeats the whole URL, secret and all: keep only why.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if ctx.Err() != nil {
			return errors.New("stopped before it could be sent")
		}
		return errRetry{err: fmt.Errorf("could not reach %s: %v", t.url.Hostname(), err)}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch c := resp.StatusCode; {
	case c >= 200 && c < 300:
		return nil
	case c >= 300 && c < 400:
		return fmt.Errorf("HTTP %d: the webhook redirects elsewhere; give the address it redirects to", c)
	case c == http.StatusTooManyRequests || c >= 500:
		return errRetry{err: fmt.Errorf("HTTP %d from %s", c, t.url.Hostname()), after: retryAfter(resp.Header.Get("Retry-After"))}
	case c == http.StatusNotFound || c == http.StatusGone || c == http.StatusForbidden || c == http.StatusUnauthorized:
		return fmt.Errorf("HTTP %d: the webhook was refused; check that the URL is right and still active", c)
	default:
		return fmt.Errorf("HTTP %d from %s", c, t.url.Hostname())
	}
}

// retryAfter reads a Retry-After of seconds, up to a minute.
func retryAfter(v string) time.Duration {
	s, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || s <= 0 {
		return 0
	}
	if s > 60 {
		s = 60
	}
	return time.Duration(s) * time.Second
}
