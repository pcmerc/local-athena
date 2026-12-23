package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Discord shows a webhook message's content as Markdown, and reads
// <@id>, <#channel> and @everyone as mentions. What came from the logs
// must come out as written, and ping no one:
//
//   - allowed_mentions with nothing in parse: no mention pings anyone,
//     whatever the text holds;
//   - flags 4 (SUPPRESS_EMBEDS): a URL in the text gets no preview, so
//     Discord doesn't go and fetch a page the logs named;
//   - Markdown's characters are escaped outside code spans, so a path
//     can't become a link ([text](url)), a heading or a spoiler; what the
//     digest has in backticks stays a code span, where nothing is read.
const (
	discordMax           = 2000 // the most characters in a message's content
	discordSuppressEmbed = 1 << 2
)

// discordEscaper puts a backslash in front of each character Discord's
// Markdown reads anywhere in a line: emphasis, strike, spoilers, code,
// links ([text](url)), and < and @ for mentions, channels and timestamps.
var discordEscaper = strings.NewReplacer(
	`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`,
	"<", `\<`, "[", `\[`, "]", `\]`, "@", `\@`,
)

// discordEscape is s as text. The characters Markdown reads only at a
// line's start (> a quote, # a heading, - a list or -# small text) are
// escaped there, and left as they are elsewhere: 5xx>2% stays readable in
// a phone's notification, which shows the text without Markdown.
func discordEscape(s string) string {
	s = discordEscaper.Replace(s)
	if t := strings.TrimLeft(s, " "); t != "" && strings.ContainsRune(">#-", rune(t[0])) {
		i := len(s) - len(t)
		s = s[:i] + `\` + s[i:]
	}
	return s
}

// discordLineMax is the most characters of a line that are sent, before
// escaping (which at most doubles it).
const discordLineMax = 400

// discordLine is a line with what is in backticks kept as code spans and
// the rest escaped. It is cut before it is escaped, so a cut can't leave a
// code span open: each span is put back whole, backticks and all.
func discordLine(l string) string {
	var b strings.Builder
	for i, part := range strings.Split(cut(l, discordLineMax), "`") {
		if i%2 == 1 && part != "" {
			b.WriteString("`" + part + "`")
			continue
		}
		if i == 0 {
			b.WriteString(discordEscape(part))
		} else {
			b.WriteString(discordEscaper.Replace(part))
		}
	}
	return b.String()
}

// discordText is m as the message's content: a bold heading, then its
// lines, cut to Discord's limit at a line's end.
func discordText(m Message) string {
	head, rest := m.plain()
	icon := map[string]string{"resolved": "🟢", "test": "✅", "digest": "📊"}[m.State]
	if icon == "" {
		icon = "🔴"
	}
	lines := []string{icon + " **" + discordEscape(cut(head, discordLineMax)) + "**"}
	for _, l := range rest {
		lines = append(lines, discordLine(l))
	}
	// <…> around the address: nothing in it ends the link, and no preview.
	link := ""
	for i, l := range m.links() {
		s := "[" + discordEscape(l.text) + "](<" + l.url + ">)"
		if len(link)+len(s) > discordMax/2 {
			link += fmt.Sprintf("\n… and %d more links", len(m.links())-i)
			break
		}
		if i == 0 {
			link = "\n" + s
		} else {
			link += " · " + s
		}
	}
	var b strings.Builder
	for i, l := range lines {
		more := fmt.Sprintf("\n… and %d more lines", len(lines)-i)
		if i > 0 && utf8.RuneCountInString(b.String())+1+utf8.RuneCountInString(l)+len(more)+len(link) > discordMax {
			b.WriteString(more)
			break
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l)
	}
	return b.String() + link
}

func discordBody(m Message) ([]byte, error) {
	return json.Marshal(map[string]any{
		"content":          discordText(m),
		"username":         "local-athena",
		"allowed_mentions": map[string]any{"parse": []string{}},
		"flags":            discordSuppressEmbed,
	})
}
