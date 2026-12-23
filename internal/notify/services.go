package notify

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The services' own API hosts: a PagerDuty or Opsgenie target is a key, not
// a URL, so where it is sent is fixed here.
var serviceHosts = map[Kind][2]string{
	PagerDuty: {"events.pagerduty.com", "events.eu.pagerduty.com"},
	Opsgenie:  {"api.opsgenie.com", "api.eu.opsgenie.com"},
}

// parseKey reads a PagerDuty routing key or an Opsgenie API key.
func parseKey(kind Kind, eu bool, key, from string) (Target, error) {
	if !keyLike(key) {
		if kind == PagerDuty {
			return Target{}, fmt.Errorf("--notify pagerduty%s: give the routing key (the Integration Key of an Events API v2 integration), or env:NAME for one in an environment variable", from)
		}
		return Target{}, fmt.Errorf("--notify opsgenie%s: give the API key of an Opsgenie API integration, or env:NAME for one in an environment variable", from)
	}
	region := 0
	if eu {
		region = 1
	}
	host := serviceHosts[kind][region]
	path := "/v2/enqueue"
	name := "PagerDuty"
	if kind == Opsgenie {
		path, name = "/v2/alerts", "Opsgenie"
	}
	return Target{Kind: kind, url: &url.URL{Scheme: "https", Host: host, Path: path}, key: key,
		Label: name + " (" + host + ")"}, nil
}

// keyLike is whether s could be a service's key: letters, digits, - and _
// (a PagerDuty key is 32 of them, an Opsgenie one a UUID).
func keyLike(s string) bool {
	if len(s) < 16 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// A request is one HTTPS POST of a delivery.
type request struct {
	url  string
	body []byte
	// auth is the Authorization header, if the service wants one.
	auth string
	// after is a wait before it is sent.
	after time.Duration
	// missingOK: a 404 means there was nothing left to do.
	missingOK bool
}

// settle is how long the Opsgenie test waits for its alert to exist before
// closing it (Opsgenie takes alerts in and makes them a moment later).
var settle = 3 * time.Second

// requests is what delivering m to t takes.
func (t Target) requests(m Message) ([]request, error) {
	var body []byte
	var err error
	switch t.Kind {
	case PagerDuty:
		return t.pagerDuty(m)
	case Opsgenie:
		return t.opsgenie(m)
	case Teams:
		body, err = teamsBody(m)
	case Discord:
		body, err = discordBody(m)
	default:
		body, err = m.body(t.Kind)
	}
	if err != nil {
		return nil, err
	}
	return []request{{url: t.url.String(), body: body}}, nil
}

// alertKey names one alert rule on one table of one set of logs, so that
// an alert's end closes what its start opened, and a restarted local-athena
// adds to the incident already open rather than opening a second one.
func alertKey(m Message) string {
	h := sha256.Sum256([]byte(m.Source + "\x00" + m.Table + "\x00" + m.Rule))
	return "local-athena-" + hex.EncodeToString(h[:12])
}

func randomKey() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// cut shortens s to at most n runes, with … at the end if it had more.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func (m Message) details() map[string]string {
	d := map[string]string{}
	for k, v := range map[string]string{"rule": m.Rule, "table": m.Table, "value": m.Value,
		"detail": m.Detail, "peak": m.Peak, "logs": m.Source, "causes": strings.Join(m.Causes, "\n")} {
		if v != "" {
			d[k] = cut(v, 1000)
		}
	}
	if !m.Since.IsZero() {
		d["since"] = m.Since.UTC().Format(time.RFC3339)
	}
	if m.Link != "" {
		d["dashboard"] = m.Link
	}
	return d
}

func stamp(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format(time.RFC3339)
}

// pagerDuty is m for PagerDuty's Events API v2: an alert triggers an
// incident and its end resolves it. The test is a change event, which shows
// on the service without paging anyone.
func (t Target) pagerDuty(m Message) ([]request, error) {
	source := m.Source
	if source == "" {
		source = "local-athena"
	}
	var v any
	u := *t.url
	switch m.State {
	case "test":
		u.Path = "/v2/change/enqueue"
		v = map[string]any{
			"routing_key": t.key,
			"payload": map[string]any{
				"summary":        "local-athena can send alerts here: a test of --notify",
				"timestamp":      stamp(m.At),
				"source":         cut(source, 255),
				"custom_details": map[string]string{"sent_by": "local-athena notify-test"},
			},
		}
	case "resolved":
		v = map[string]any{"routing_key": t.key, "event_action": "resolve", "dedup_key": alertKey(m)}
	case "firing":
		p := map[string]any{
			"routing_key":  t.key,
			"event_action": "trigger",
			"dedup_key":    alertKey(m),
			"client":       "local-athena",
			"payload": map[string]any{
				"summary":        cut(m.Text, 1024),
				"source":         cut(source, 255),
				"severity":       "error",
				"timestamp":      stamp(m.At),
				"component":      cut(m.Table, 255),
				"group":          "local-athena",
				"class":          cut(m.Rule, 255),
				"custom_details": m.details(),
			},
		}
		if m.Link != "" {
			p["links"] = []map[string]string{{"href": m.Link, "text": linkText}}
		}
		v = p
	default:
		return nil, nil // the digest isn't an incident
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return []request{{url: u.String(), body: b}}, nil
}

// opsgenie is m for Opsgenie's Alert API: an alert creates one and its end
// closes it, both by an alias. The test creates a P5 alert and closes it.
func (t Target) opsgenie(m Message) ([]request, error) {
	auth := "GenieKey " + t.key
	closeURL := func(alias string) string {
		u := *t.url
		u.Path = "/v2/alerts/" + alias + "/close"
		u.RawQuery = "identifierType=alias"
		return u.String()
	}
	head, rest := m.plainText(false, m.links())
	switch m.State {
	case "test":
		alias := "local-athena-test-" + randomKey()
		create, err := json.Marshal(map[string]any{
			"message":     "local-athena test of --notify: you can close this",
			"alias":       alias,
			"description": "local-athena can send alerts here. Alerts will open like this one, and close when they end.",
			"tags":        []string{"local-athena", "test"},
			"source":      "local-athena",
			"priority":    "P5",
		})
		if err != nil {
			return nil, err
		}
		closing, _ := json.Marshal(map[string]any{"source": "local-athena", "note": "The test is over."})
		return []request{
			{url: t.url.String(), body: create, auth: auth},
			{url: closeURL(alias), body: closing, auth: auth, after: settle, missingOK: true},
		}, nil
	case "resolved":
		b, err := json.Marshal(map[string]any{"source": "local-athena",
			"note": cut(head+"\n"+strings.Join(rest, "\n"), 25000)})
		if err != nil {
			return nil, err
		}
		return []request{{url: closeURL(alertKey(m)), body: b, auth: auth, missingOK: true}}, nil
	case "firing":
		msg := m.Rule + " on " + m.Table
		if m.Value != "" {
			msg += ": " + m.Value
		}
		b, err := json.Marshal(map[string]any{
			"message":     cut(msg, 130),
			"alias":       alertKey(m),
			"description": cut(strings.Join(rest, "\n"), 15000),
			"tags":        []string{"local-athena"},
			"details":     m.details(),
			"entity":      cut(m.Table, 512),
			"source":      "local-athena",
			"priority":    "P3",
		})
		if err != nil {
			return nil, err
		}
		return []request{{url: t.url.String(), body: b, auth: auth}}, nil
	}
	return nil, nil
}

const maxTeamsButtons = 6

// teamsBody is m as an Adaptive Card, which a Teams workflow ("Post to a
// channel when a webhook request is received") posts to its channel. The
// text is in TextRuns, which Teams shows as written: unlike a TextBlock's
// Markdown, nothing in them becomes a link or formatting.
func teamsBody(m Message) ([]byte, error) {
	// Teams shows at most six buttons on a card: the rest are addresses in
	// its text.
	buttons := m.links()
	n := min(len(buttons), maxTeamsButtons)
	head, rest := m.plainText(false, buttons[n:])
	color := map[string]string{"resolved": "good", "test": "accent", "digest": "accent"}[m.State]
	if color == "" {
		color = "attention"
	}
	body := []any{map[string]any{"type": "RichTextBlock", "inlines": []any{
		map[string]any{"type": "TextRun", "text": head, "weight": "bolder", "size": "medium", "color": color},
	}}}
	for _, l := range rest {
		body = append(body, map[string]any{"type": "RichTextBlock", "inlines": textRuns(l)})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
		"msteams": map[string]any{"width": "Full"},
	}
	var actions []any
	for _, l := range buttons[:n] {
		actions = append(actions, map[string]any{"type": "Action.OpenUrl", "title": l.text, "url": l.url})
	}
	if actions != nil {
		card["actions"] = actions
	}
	return json.Marshal(map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	})
}

// textRuns is a line with what is in backticks (from the logs) in a
// monospace font, the backticks left out.
func textRuns(l string) []any {
	var out []any
	for i, part := range strings.Split(l, "`") {
		if part == "" {
			continue
		}
		run := map[string]any{"type": "TextRun", "text": part}
		if i%2 == 1 {
			run["fontType"] = "monospace"
		}
		out = append(out, run)
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"type": "TextRun", "text": " "})
	}
	return out
}

// serverSays is the reason a service gave for refusing a request, as one
// short line of plain text, without the target's secrets in it.
func serverSays(b []byte, secrets ...string) string {
	var said []string
	var v map[string]any
	if json.Unmarshal(b, &v) == nil {
		for _, k := range []string{"message", "error", "errors"} {
			said = append(said, flatten(v[k])...)
		}
	} else if len(b) < 300 {
		said = append(said, string(b))
	}
	s := strings.Join(said, "; ")
	for _, sec := range secrets {
		if len(sec) >= 8 {
			s = strings.ReplaceAll(s, sec, "…")
		}
	}
	return printable(s, 200)
}

// printable is s as one line of at most n printable runes: what a server
// says can't move the terminal's cursor or change its colours.
func printable(s string, n int) string {
	var out strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
		case unicode.IsPrint(r):
			if space && out.Len() > 0 {
				out.WriteByte(' ')
			}
			space = false
			out.WriteRune(r)
		}
	}
	return cut(out.String(), n)
}

func flatten(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, flatten(x)...)
		}
		return out
	case map[string]any:
		if m, ok := v["message"]; ok {
			return flatten(m)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []string
		for _, k := range keys {
			for _, s := range flatten(v[k]) {
				out = append(out, k+": "+s)
			}
		}
		return out
	}
	return nil
}
