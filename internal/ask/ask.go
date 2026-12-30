// Package ask turns a question in plain English into DuckDB SQL with
// Claude, for the web UI's Ask box (--ask).
//
// What it sends Anthropic is the question and the schema: the tables' and
// columns' names, types and descriptions, and the SQL functions local-athena
// adds. It never sends a row of the logs, where they come from, or when
// they are from. The SQL that comes back is only text for the editor: it
// runs when the person reads it and presses Run, like any other query.
package ask

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// The defaults.
const (
	DefaultModel  = "claude-opus-5-5"
	DefaultEffort = "medium"
	// DefaultPerHour caps the questions an hour, whoever asks them: each
	// costs money on the account the credentials belong to.
	DefaultPerHour = 60
	defaultTimeout = 2 * time.Minute

	MaxQuestion    = 1000 // runes
	maxTables      = 60
	maxColumns     = 300 // a table
	maxDoc         = 300 // runes of a column's description
	maxSQL         = 20000
	maxExplanation = 1500
	maxTokens      = 16000
)

// Table, Column and Function are the schema an answer is written against.
type Table struct {
	Name    string
	Kind    string // table or view
	Columns []Column
}

type Column struct {
	Name, Type, Doc string
}

type Function struct {
	Name, Doc string
}

// Request is one question.
type Request struct {
	Question string
	// Focus is the table the person is looking at, if any.
	Focus     string
	Tables    []Table
	Functions []Function
	// Dialect names the SQL engine, as in "DuckDB v2.0.1".
	Dialect string
}

// Answer is the query and what it does. SQL is "" when the question can't
// be answered from these tables; Explanation then says why.
type Answer struct {
	SQL         string `json:"sql"`
	Explanation string `json:"explanation"`
	// Model is the model that answered: another than the one asked if that
	// one declined and a fallback took over.
	Model        string `json:"model"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	// Warning says what to look at before running it, if anything.
	Warning string `json:"warning,omitempty"`
}

// Options tune an Asker; the zero value is fine.
type Options struct {
	Model   string // default DefaultModel
	Effort  string // low, medium, high, xhigh or max; default DefaultEffort
	PerHour int    // default DefaultPerHour
	Timeout time.Duration
	// For tests: where the API is, and the client to reach it with.
	BaseURL    string
	HTTPClient *http.Client
	APIKey     string
}

// An Asker asks Claude, one question at a time.
type Asker struct {
	client anthropic.Client
	opts   Options
	busy   chan struct{}
	mu     sync.Mutex
	asked  []time.Time // in the last hour
}

// Efforts are the effort levels Options.Effort takes.
var Efforts = []string{"low", "medium", "high", "xhigh", "max"}

// New makes an Asker. Credentials are the Anthropic SDK's: ANTHROPIC_API_KEY,
// ANTHROPIC_AUTH_TOKEN, or the profile `ant auth login` saved.
func New(opts Options) (*Asker, error) {
	if opts.Model == "" {
		opts.Model = DefaultModel
	}
	if opts.Effort == "" {
		opts.Effort = DefaultEffort
	}
	ok := false
	for _, e := range Efforts {
		ok = ok || opts.Effort == e
	}
	if !ok {
		return nil, fmt.Errorf("effort %q: give one of %s", opts.Effort, strings.Join(Efforts, ", "))
	}
	if opts.PerHour <= 0 {
		opts.PerHour = DefaultPerHour
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	o := []option.RequestOption{option.WithRequestTimeout(opts.Timeout)}
	if opts.BaseURL != "" {
		o = append(o, option.WithBaseURL(opts.BaseURL))
	}
	if opts.HTTPClient != nil {
		o = append(o, option.WithHTTPClient(opts.HTTPClient))
	}
	if opts.APIKey != "" {
		o = append(o, option.WithAPIKey(opts.APIKey))
	}
	return &Asker{client: anthropic.NewClient(o...), opts: opts, busy: make(chan struct{}, 1)}, nil
}

// Model is the model questions go to.
func (a *Asker) Model() string { return a.opts.Model }

// HasCredentials says whether the SDK will find credentials: an
// environment variable it reads, or a profile saved by `ant auth login`.
// It doesn't check them; the first question does.
func HasCredentials(getenv func(string) string) bool {
	for _, v := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE"} {
		if strings.TrimSpace(getenv(v)) != "" {
			return true
		}
	}
	var dirs []string
	if d := getenv("ANTHROPIC_CONFIG_DIR"); d != "" {
		dirs = append(dirs, d)
	}
	if d := getenv("XDG_CONFIG_HOME"); d != "" {
		dirs = append(dirs, filepath.Join(d, "anthropic"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".config", "anthropic"))
	}
	if d, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, filepath.Join(d, "anthropic"))
	}
	for _, d := range dirs {
		if _, err := os.Stat(d); err == nil {
			return true
		}
	}
	return false
}

// Error is a failure to tell the person about, with the HTTP status the
// web API answers with.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func fail(status int, format string, a ...any) error {
	return &Error{Status: status, Msg: fmt.Sprintf(format, a...)}
}

// take claims the one place for a question, and one of the hour's.
func (a *Asker) take(now time.Time) error {
	select {
	case a.busy <- struct{}{}:
	default:
		return fail(http.StatusTooManyRequests, "Claude is still on the last question: wait for it, then ask again")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.asked[:0]
	for _, t := range a.asked {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	a.asked = keep
	if len(a.asked) >= a.opts.PerHour {
		<-a.busy
		wait := time.Hour - now.Sub(a.asked[0])
		return fail(http.StatusTooManyRequests, "that's %d questions in the last hour, the most --ask allows; ask again in %d min", a.opts.PerHour, int(wait.Minutes())+1)
	}
	a.asked = append(a.asked, now)
	return nil
}

// Ask asks Claude for a query that answers req.Question.
func (a *Asker) Ask(ctx context.Context, req Request) (*Answer, error) {
	q := strings.TrimSpace(req.Question)
	switch {
	case q == "":
		return nil, fail(http.StatusBadRequest, "ask a question, such as: which paths got the most 5xx in the last hour?")
	case !utf8.ValidString(q):
		return nil, fail(http.StatusBadRequest, "the question isn't valid text")
	case utf8.RuneCountInString(q) > MaxQuestion:
		return nil, fail(http.StatusBadRequest, "keep the question under %d characters", MaxQuestion)
	case len(req.Tables) == 0:
		return nil, fail(http.StatusBadRequest, "there are no tables to ask about")
	}
	if err := a.take(time.Now()); err != nil {
		return nil, err
	}
	defer func() { <-a.busy }()

	user := "<question>\n" + q + "\n</question>"
	if req.Focus != "" {
		user = "The person is looking at the table " + oneLine(req.Focus, 128) + ".\n\n" + user
	}
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(a.opts.Model),
		MaxTokens: maxTokens,
		System: []anthropic.BetaTextBlockParam{
			{Text: instructions},
			// The schema changes only with what is loaded: cached.
			{Text: schemaText(req), CacheControl: anthropic.NewBetaCacheControlEphemeralParam()},
		},
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user))},
		Thinking: anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{}},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(a.opts.Effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: answerSchema},
		},
		// A question the model declines goes to the fallback Anthropic
		// picks for the reason, in the same call.
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	}
	// One deadline for the question, the SDK's retries included.
	ctx, cancel := context.WithTimeout(ctx, a.opts.Timeout)
	defer cancel()
	msg, err := a.client.Beta.Messages.New(ctx, params)
	if err != nil {
		return nil, apiError(ctx, err)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return nil, fail(http.StatusUnprocessableEntity, "Claude declined to answer that question; try asking it another way")
	case anthropic.BetaStopReasonMaxTokens:
		return nil, fail(http.StatusBadGateway, "Claude's answer was cut off before it finished; try a narrower question")
	}
	var text string
	for _, b := range msg.Content {
		if t, ok := b.AsAny().(anthropic.BetaTextBlock); ok {
			text = t.Text // the last one is the answer
		}
	}
	var out struct {
		SQL         string `json:"sql"`
		Explanation string `json:"explanation"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, fail(http.StatusBadGateway, "Claude's answer wasn't in the form asked for; ask again")
	}
	ans := &Answer{SQL: strings.TrimSpace(out.SQL), Explanation: oneLine(out.Explanation, maxExplanation),
		Model: string(msg.Model), InputTokens: msg.Usage.InputTokens + msg.Usage.CacheReadInputTokens + msg.Usage.CacheCreationInputTokens,
		OutputTokens: msg.Usage.OutputTokens}
	if len(ans.SQL) > maxSQL {
		return nil, fail(http.StatusBadGateway, "Claude's query is longer than %d characters; try a narrower question", maxSQL)
	}
	if hidden(ans.SQL) {
		// Bidi overrides and the like make a query read differently in the
		// editor from what runs; no honest query needs them.
		return nil, fail(http.StatusBadGateway, "Claude's query holds hidden characters (controls or bidi marks) that make it read differently from what runs; ask again")
	}
	ans.Warning = check(ans.SQL)
	return ans, nil
}

// apiError says what went wrong talking to the API, without the request
// (or anything secret) in it.
func apiError(ctx context.Context, err error) error {
	var apierr *anthropic.Error
	switch {
	case errors.As(err, &apierr):
		switch apierr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fail(http.StatusBadGateway, "the Claude API refused the credentials (%d): set ANTHROPIC_API_KEY, or run `ant auth login`, and start local-athena again", apierr.StatusCode)
		case http.StatusTooManyRequests:
			return fail(http.StatusTooManyRequests, "the Claude API is rate limiting this account; try again in a minute")
		case http.StatusPaymentRequired:
			return fail(http.StatusBadGateway, "the Claude API says the account can't pay for this (402): check its billing or spend limits")
		case http.StatusBadRequest, http.StatusNotFound, http.StatusRequestEntityTooLarge:
			return fail(http.StatusBadGateway, "the Claude API refused the request (%d %s)", apierr.StatusCode, oneLine(string(apierr.Type()), 64))
		case 529, http.StatusServiceUnavailable:
			return fail(http.StatusServiceUnavailable, "the Claude API is overloaded; try again shortly")
		}
		return fail(http.StatusBadGateway, "the Claude API answered %d; try again", apierr.StatusCode)
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return fail(http.StatusGatewayTimeout, "Claude took too long to answer; try again, or a narrower question")
	case ctx.Err() != nil:
		return fail(499, "the question was cancelled")
	}
	return fail(http.StatusBadGateway, "can't reach the Claude API (api.anthropic.com): %s", oneLine(err.Error(), 200))
}

// answerSchema is the form of the answer.
var answerSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"sql": map[string]any{
			"type":        "string",
			"description": "One read-only DuckDB query that answers the question, or an empty string if these tables can't answer it.",
		},
		"explanation": map[string]any{
			"type":        "string",
			"description": "One or two plain sentences: what the query shows and any assumption made, or why the question can't be answered.",
		},
	},
	"required":             []string{"sql", "explanation"},
	"additionalProperties": false,
}

const instructions = `You write SQL for local-athena, a tool that queries web server and AWS logs (load balancers, CloudFront, S3, WAF, VPC Flow Logs, CloudTrail, GuardDuty and Security Hub findings and others) on the person's own machine with DuckDB. You get a question in plain English and the schema of what is loaded: tables, columns with their types and what they hold, and the extra SQL functions. You don't see any rows.

Write one read-only query (SELECT or WITH) in DuckDB's dialect that answers the question, using only the tables, columns and functions listed. Some guidance:
- Times are UTC, in TIMESTAMP columns (time, in most tables). Logs are often hours or days old, so take "now", "today", "the last hour" and the like from the newest entry, for example time > (SELECT max(time) FROM alb_logs) - INTERVAL 1 HOUR, rather than from now() or current_date.
- Prefer the table the person is looking at, unless the question is about another kind of log.
- guardduty_findings and securityhub_findings have a finding again each time it was updated: count(DISTINCT id), or keep each id's newest row, to count findings. NOT archived AND NOT finding_closed(id, severity_level, last_seen) on that row keeps those still open.
- Tables whose names end in _errors hold lines that couldn't be parsed; events holds marks on the charts (deploys and other events).
- When the query lists rows, end it with LIMIT 100 unless the question asks for a number. Give columns short, readable names.
- Integer division with / gives a decimal in DuckDB; use // for whole numbers. round(x, 1) for percentages.
- Lambdas are written lambda x: x + 1.

Put the query in sql, and in explanation say in a sentence or two what it shows and any assumption you made (which table, what counts as an error). If the tables can't answer the question, leave sql empty and say why in explanation.`

// schemaText is the schema as the model reads it.
func schemaText(req Request) string {
	var b strings.Builder
	dialect := req.Dialect
	if dialect == "" {
		dialect = "DuckDB"
	}
	fmt.Fprintf(&b, "SQL engine: %s\n\n", oneLine(dialect, 64))
	for i, t := range req.Tables {
		if i == maxTables {
			fmt.Fprintf(&b, "(%d more tables left out)\n", len(req.Tables)-maxTables)
			break
		}
		kind := "table"
		if t.Kind == "view" {
			kind = "view"
		}
		fmt.Fprintf(&b, "%s %s\n", kind, oneLine(t.Name, 128))
		for j, c := range t.Columns {
			if j == maxColumns {
				fmt.Fprintf(&b, "  (%d more columns)\n", len(t.Columns)-maxColumns)
				break
			}
			fmt.Fprintf(&b, "  %s %s", oneLine(c.Name, 128), oneLine(c.Type, 128))
			if c.Doc != "" {
				fmt.Fprintf(&b, " -- %s", oneLine(c.Doc, maxDoc))
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	if len(req.Functions) > 0 {
		b.WriteString("Extra SQL functions:\n")
		for _, f := range req.Functions {
			fmt.Fprintf(&b, "  %s", oneLine(f.Name, 128))
			if f.Doc != "" {
				fmt.Fprintf(&b, " -- %s", oneLine(f.Doc, maxDoc))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// oneLine keeps s to one line of at most n runes.
// hidden says whether s holds characters that change how the text around
// them shows rather than show themselves: controls other than tab and
// newline, bidi marks, zero-width and other format characters.
func hidden(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return false
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
			return true
		}
		return false
	}) >= 0
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return s
}

var (
	firstWord  = regexp.MustCompile(`^\s*(?:(?:--[^\n]*\n|/\*.*?\*/)\s*)*\(*\s*([A-Za-z]+)`)
	readWords  = map[string]bool{"SELECT": true, "WITH": true, "FROM": true, "SUMMARIZE": true, "DESCRIBE": true, "SHOW": true, "PIVOT": true, "UNPIVOT": true, "VALUES": true, "TABLE": true, "EXPLAIN": true}
	moreAfterS = regexp.MustCompile(`;\s*\S`)
)

// check says what to look at in a query before running it: one that isn't
// a plain read, or more than one statement. The web UI's own lockdown
// still applies when it runs.
func check(sql string) string {
	if sql == "" {
		return ""
	}
	m := firstWord.FindStringSubmatch(sql)
	if m == nil || !readWords[strings.ToUpper(m[1])] {
		return "This isn't a plain query: read it before you run it."
	}
	if moreAfterS.MatchString(strings.TrimRight(sql, "; \n\t")) {
		return "This is more than one statement: read it before you run it."
	}
	return ""
}
