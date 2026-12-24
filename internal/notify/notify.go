// Package notify sends alerts: to a Slack, Microsoft Teams or Discord
// webhook, any HTTPS URL as plain JSON, PagerDuty, Opsgenie, or by email.
//
// A webhook URL, a service's key and a mail password are secrets (anyone
// who has one can post), so they are never printed, logged or put in an
// error: only the kind and host are.
package notify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind is where, and so in what form, alerts are sent.
type Kind string

const (
	Slack     Kind = "slack"
	JSON      Kind = "json"
	Teams     Kind = "teams"
	Discord   Kind = "discord"
	PagerDuty Kind = "pagerduty"
	Opsgenie  Kind = "opsgenie"
	Email     Kind = "email"
)

// TakesDigest is whether the daily digest goes there too: PagerDuty and
// Opsgenie take alerts only, as a summary isn't an incident.
func (k Kind) TakesDigest() bool { return k != PagerDuty && k != Opsgenie }

// A Target is one place alerts are sent to.
type Target struct {
	Kind Kind
	// url is where it is posted: the webhook, or the service's API.
	url *url.URL
	// key is PagerDuty's routing key or Opsgenie's API key.
	key  string
	mail *mailer
	// Label names it without the secret part: "Slack (hooks.slack.com)".
	Label string
}

const maxURL = 2048

// prefixes pick the kind, in front of the rest of a --notify value.
var prefixes = []struct {
	p    string
	kind Kind
	eu   bool
}{
	{"pagerduty-eu:", PagerDuty, true}, {"opsgenie-eu:", Opsgenie, true},
	{"pagerduty:", PagerDuty, false}, {"opsgenie:", Opsgenie, false},
	{"slack:", Slack, false}, {"json:", JSON, false}, {"teams:", Teams, false}, {"discord:", Discord, false},
	{"email:", Email, false},
}

// nextDest is where another destination starts in a list of them.
var nextDest = func() *regexp.Regexp {
	starts := []string{"env:", "https?://"}
	for _, p := range prefixes {
		starts = append(starts, regexp.QuoteMeta(p.p))
	}
	return regexp.MustCompile(`(?i)[\s,]+(?:` + strings.Join(starts, "|") + `)`)
}()

// Split takes a list of --notify values apart, as one environment variable
// holds them: separated by spaces, line ends or commas. Those between the
// addresses of an email: destination stay in it.
func Split(s string) []string {
	var out []string
	add := func(v string) {
		if v = strings.Trim(v, ", \t\r\n"); v != "" {
			out = append(out, v)
		}
	}
	from := 0
	for _, m := range nextDest.FindAllStringIndex(s, -1) {
		add(s[from:m[0]])
		from = m[0]
	}
	add(s[from:])
	return out
}

// Parse reads a --notify value: a webhook URL, with slack:, teams:,
// discord: or json: in front to pick the format (without one, a Slack,
// Teams or Discord host picks that and anything else means JSON); pagerduty: and a routing key;
// opsgenie: and an API key (-eu after either for the EU service region);
// or email: and the addresses to send to, through the mail server that
// LOCAL_ATHENA_SMTP_HOST names. env:NAME in place of the URL, key or
// addresses reads them from the environment variable NAME.
func Parse(spec string, getenv func(string) string) (Target, error) {
	spec = strings.TrimSpace(spec)
	var kind Kind
	eu := false
	for _, p := range prefixes {
		if l := strings.ToLower(spec); strings.HasPrefix(l, p.p) && !strings.HasPrefix(l, p.p+"//") {
			kind, eu, spec = p.kind, p.eu, strings.TrimSpace(spec[len(p.p):])
			break
		}
	}
	from := ""
	if name, ok := strings.CutPrefix(spec, "env:"); ok {
		if !envName(name) {
			return Target{}, fmt.Errorf("--notify env:%s: give the name of an environment variable", name)
		}
		from = " (from $" + name + ")"
		if getenv != nil {
			spec = strings.TrimSpace(getenv(name))
		} else {
			spec = ""
		}
		if spec == "" {
			return Target{}, fmt.Errorf("--notify env:%s: $%s is not set", name, name)
		}
	}
	// From here on the value may be the secret itself: errors say what is
	// wrong with it without repeating it.
	switch kind {
	case PagerDuty, Opsgenie:
		return parseKey(kind, eu, spec, from)
	case Email:
		return parseEmail(spec, from, getenv)
	}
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
		switch {
		case isSlackHost(host):
			kind = Slack
		case isTeamsHost(host):
			kind = Teams
		case isDiscordHost(host):
			kind = Discord
		}
	}
	if kind == Discord && !strings.Contains(u.Path, "/webhooks/") {
		return Target{}, fmt.Errorf("--notify%s: a Discord webhook's address has /api/webhooks/ in it: copy it from the channel's Integrations, Webhooks", from)
	}
	name := map[Kind]string{Slack: "Slack", JSON: "JSON", Teams: "Teams", Discord: "Discord"}[kind]
	return Target{Kind: kind, url: u, Label: name + " (" + host + ")"}, nil
}

func isSlackHost(h string) bool {
	h = strings.ToLower(h)
	return h == "hooks.slack.com" || h == "hooks.slack-gov.com"
}

// isTeamsHost: a Teams workflow's webhook (Power Automate), or an old
// Office 365 connector's. A Logic App's (logic.azure.com) may be anything,
// so it needs teams: in front.
func isTeamsHost(h string) bool {
	h = strings.ToLower(h)
	return strings.HasSuffix(h, ".api.powerplatform.com") || strings.HasSuffix(h, ".webhook.office.com")
}

// isDiscordHost: Discord's own, and its test builds'.
func isDiscordHost(h string) bool {
	switch strings.ToLower(h) {
	case "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com":
		return true
	}
	return false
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
	// Causes: what is behind it, a line each, in which what came from the
	// logs is in backticks and holds none.
	Causes []string
	At     time.Time
	Source string // the logs, as local-athena was given them
	// For a digest: its text, a line each (the first a heading), in which
	// what came from the logs is in backticks and holds none; and the same
	// as data, for the JSON payload's digest field.
	Lines []string
	Data  any
	// Files go with it: mail has them attached, and nothing else can. Saved
	// are the files kept on this machine, which every message but a page to
	// PagerDuty or Opsgenie links to or names; NoFile says why there is none.
	Files  []File
	Saved  []Kept
	NoFile string
	// Link opens the dashboard at what it is about: an http(s) address with
	// nothing in it that ends a link in any of the services' text.
	Link string
}

// Kept is a report kept on this machine.
type Kept struct {
	Path string
	// Name is what the report is called, and Sealed says that it is
	// encrypted: Path is of no use to anybody then, and Name is what the web
	// UI and local-athena reports export know it by.
	Name   string
	Sealed bool
	// Link opens it in the web UI, "" where that can't be: an address as
	// Message.Link is.
	Link  string
	Table string // what it is on
}

// linkText and reportText are what the links are called where they can have
// a name.
const (
	linkText   = "Open the dashboard"
	reportText = "Open the report"
)

// A link is one of a message's: its name as a button or a link, and as the
// label of an address in plain text.
type link struct{ text, label, url string }

// links are the message's: the dashboard, then the reports.
func (m Message) links() []link {
	var out []link
	if m.Link != "" {
		out = append(out, link{linkText, "Dashboard", m.Link})
	}
	return append(out, m.reportLinks()...)
}

// reportLinks are the reports', named by their tables if there are several.
func (m Message) reportLinks() []link {
	var out []link
	for _, k := range m.Saved {
		if k.Link != "" {
			l := link{reportText, "Report", k.Link}
			if len(m.Saved) > 1 && k.Table != "" {
				l.text = "Report on " + k.Table
				l.label = l.text
			}
			out = append(out, l)
		}
	}
	return out
}

// A File is an attachment.
type File struct {
	Name string // letters, digits, dots, - and _
	Type string // text/html or text/markdown; it is UTF-8
	Text string
}

// fileLines name the message's files, a line each: attached is whether they
// are on it. Those with a link are among links instead.
func (m Message) fileLines(attached bool) []string {
	var out []string
	if attached {
		for _, f := range m.Files {
			out = append(out, "Attached: `"+strings.ReplaceAll(f.Name, "`", "'")+"`")
		}
	}
	for _, k := range m.Saved {
		switch {
		case k.Link != "":
		case k.Sealed:
			out = append(out, "Report (encrypted; it opens in the web UI): `"+strings.ReplaceAll(k.Name, "`", "'")+"`")
		default:
			out = append(out, "Report: `"+strings.ReplaceAll(k.Path, "`", "'")+"`")
		}
	}
	if m.NoFile != "" {
		out = append(out, "No report: "+m.NoFile)
	}
	return out
}

// payload is the plain JSON body.
type payload struct {
	Type          string   `json:"type"` // always "alert"
	State         string   `json:"state"`
	Rule          string   `json:"rule,omitempty"`
	Table         string   `json:"table,omitempty"`
	Value         string   `json:"value,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	Peak          string   `json:"peak,omitempty"`
	Causes        []string `json:"causes,omitempty"`
	Since         string   `json:"since,omitempty"`
	LastedSeconds float64  `json:"lasted_seconds,omitempty"`
	At            string   `json:"at"`
	Source        string   `json:"source,omitempty"`
	Message       string   `json:"message"`
	Digest        any      `json:"digest,omitempty"`
	Reports       []string `json:"reports,omitempty"`      // the files kept; an encrypted one's name
	ReportLinks   []string `json:"report_links,omitempty"` // and where they open
	Link          string   `json:"link,omitempty"`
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
		Detail: m.Detail, Peak: m.Peak, Causes: m.Causes, At: m.At.UTC().Format(time.RFC3339), Source: m.Source, Message: m.Text, Link: m.Link}
	for _, k := range m.Saved {
		if k.Sealed {
			p.Reports = append(p.Reports, k.Name)
		} else {
			p.Reports = append(p.Reports, k.Path)
		}
	}
	for _, l := range m.reportLinks() {
		p.ReportLinks = append(p.ReportLinks, l.url)
	}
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
	for _, c := range m.Causes {
		b.WriteString("\n• " + e(c))
	}
	for _, l := range m.fileLines(false) {
		b.WriteString("\n" + e(l))
	}
	if m.Source != "" {
		fmt.Fprintf(&b, "\nLogs: `%s`", strings.ReplaceAll(e(m.Source), "`", "'"))
	}
	for i, l := range m.links() {
		sep := " · "
		if i == 0 {
			sep = "\n"
		}
		b.WriteString(sep + "<" + e(l.url) + "|" + strings.ReplaceAll(e(l.text), "|", "-") + ">")
	}
	return b.String()
}

// plain is m as plain text, for Teams and Discord: a heading, then a line
// each of what follows it. What came from the logs is in backticks, as in
// the digest's lines.
func (m Message) plain() (head string, rest []string) { return m.plainText(false, nil) }

// plainText is plain, for a message that has its files attached or not, and
// with links as addresses in its text.
func (m Message) plainText(attached bool, links []link) (head string, rest []string) {
	switch m.State {
	case "digest":
		if len(m.Lines) > 0 {
			head = m.Lines[0]
		}
		for _, l := range m.Lines[min(1, len(m.Lines)):] {
			if r, ok := strings.CutPrefix(l, "  "); ok {
				l = "• " + r
			}
			rest = append(rest, l)
		}
	case "test":
		head = "local-athena can send alerts here"
		rest = []string{"This is a test of --notify. Alerts will come like this one: the rule, the table and the value; and when one ends, how long it lasted and the worst it got."}
	case "resolved":
		head = "Resolved " + m.Rule + " on " + m.Table
		if m.Lasted > 0 {
			head += " after " + lasted(m.Lasted)
		}
		l := "Now " + m.Value
		if m.Detail != "" {
			l += " (" + m.Detail + ")"
		}
		if m.Peak != "" && m.Peak != m.Value {
			l += "; at worst " + m.Peak
		}
		rest = []string{l}
	default:
		head = "Alert " + m.Rule + " on " + m.Table
		rest = []string{strings.TrimPrefix(m.Text, "Alert "+m.Rule+": ")}
		if !m.Since.IsZero() {
			rest = append(rest, "Since "+m.Since.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
	}
	for _, c := range m.Causes {
		rest = append(rest, "• "+c)
	}
	rest = append(rest, m.fileLines(attached)...)
	if m.Source != "" {
		rest = append(rest, "Logs: `"+strings.ReplaceAll(m.Source, "`", "'")+"`")
	}
	for _, l := range links {
		rest = append(rest, l.label+": "+l.url)
	}
	return head, rest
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
	// Dial connects to a mail server, and RootCAs is who its certificate
	// may be from (tests give their own; the default is the system's).
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	RootCAs *x509.CertPool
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
func (n *Notifier) Send(m Message) { n.SendTo(func(Kind) bool { return true }, m) }

// SendTo is Send to the targets of the kinds that to picks only.
func (n *Notifier) SendTo(to func(Kind) bool, m Message) {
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
		if !to(w.t.Kind) || m.State == "digest" && !w.t.Kind.TakesDigest() {
			continue
		}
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
	if t.Kind == Email {
		return n.deliverMail(ctx, t, m)
	}
	reqs, err := t.requests(m)
	if err != nil {
		return err
	}
	for _, r := range reqs {
		if r.after > 0 {
			select {
			case <-ctx.Done():
				return errors.New("stopped before it could be sent")
			case <-time.After(r.after):
			}
		}
		if err := n.retry(ctx, func() error { return n.post(ctx, t, r) }); err != nil {
			return err
		}
	}
	return nil
}

// retry tries send again after each backoff while it fails in a way worth
// trying again.
func (n *Notifier) retry(ctx context.Context, send func() error) error {
	for try := 0; ; try++ {
		err := send()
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

func (n *Notifier) post(ctx context.Context, t Target, r request) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(r.body))
	if err != nil {
		return errors.New("could not make the request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", n.opts.UserAgent)
	if r.auth != "" {
		req.Header.Set("Authorization", r.auth)
	}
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
	said, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	c := resp.StatusCode
	why := func() string {
		if s := serverSays(said, t.secrets()...); s != "" {
			return ": " + s
		}
		return ""
	}
	switch {
	case c >= 200 && c < 300, c == http.StatusNotFound && r.missingOK:
		return nil
	case c >= 300 && c < 400:
		return fmt.Errorf("HTTP %d: the webhook redirects elsewhere; give the address it redirects to", c)
	case c == http.StatusTooManyRequests || c >= 500:
		return errRetry{err: fmt.Errorf("HTTP %d from %s", c, t.url.Hostname()), after: retryAfter(resp.Header.Get("Retry-After"))}
	case t.Kind == PagerDuty && c == http.StatusBadRequest:
		return fmt.Errorf("HTTP 400: PagerDuty refused the event; check the routing key, the Integration Key of an Events API v2 integration%s", why())
	case t.Kind == Opsgenie && (c == http.StatusUnauthorized || c == http.StatusForbidden):
		return fmt.Errorf("HTTP %d: Opsgenie refused the key; it is the API key of an API integration, with create and update access (and opsgenie-eu: for the EU region)%s", c, why())
	case c == http.StatusNotFound || c == http.StatusGone || c == http.StatusForbidden || c == http.StatusUnauthorized:
		return fmt.Errorf("HTTP %d: the webhook was refused; check that the URL is right and still active", c)
	default:
		return fmt.Errorf("HTTP %d from %s%s", c, t.url.Hostname(), why())
	}
}

// secrets are what a server's reply mustn't bring to the terminal: the key,
// and the parts of the URL that may be one.
func (t Target) secrets() []string {
	out := []string{t.key}
	if t.url != nil {
		out = append(out, t.url.Path, t.url.RawQuery)
		for _, p := range strings.Split(t.url.Path, "/") {
			out = append(out, p)
		}
		for _, vs := range t.url.Query() {
			out = append(out, vs...)
		}
		if p, ok := t.url.User.Password(); ok {
			out = append(out, p)
		}
	}
	return out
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
