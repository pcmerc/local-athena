package logwho

import (
	"regexp"
	"strings"
)

// maxAgent is how long a user agent is at most.
const maxAgent = 600

// Any user agent but a browser's, such as an app's, by the key it is under: a
// value in quotes, or one up to the end of its field.
var agentRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:http[_-])?user[_ -]?agent["']?\s*[:=]\s*(?:"((?:[^"\\]|\\.){1,600})"|'([^']{1,600})'|([^"'\t\n|,;\s][^\t\n|]{0,599}))`)

// mozilla is the browser's user agent s starts with, by how all of them are
// written: products with a version, and what is in brackets after them. What
// the line says next isn't part of it. By hand, as a pattern takes ten times
// as long and every line is read.
func mozilla(s string) string {
	n := len("Mozilla/5.0")
	if len(s) < n || s[7] != '/' || !digit(s[8]) || s[9] != '.' || !digit(s[10]) {
		return ""
	}
	for n < len(s) && s[n] == ' ' {
		k := product(s[n+1:])
		if k == 0 {
			break
		}
		n += 1 + k
	}
	return s[:n]
}

// product is how long the product or the remark is that s starts with; 0 for
// neither.
func product(s string) int {
	if strings.HasPrefix(s, "(") {
		depth := 0
		for i := range len(s) {
			switch s[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return i + 1
				}
			}
			if depth > 2 {
				break
			}
		}
		return 0
	}
	in := func(from int, more string) (i int) {
		for i = from; i < len(s) && (letter(s[i]|0x20) || digit(s[i]) || strings.IndexByte(more, s[i]) >= 0); i++ {
		}
		return i
	}
	if s == "" || !letter(s[0]|0x20) {
		return 0
	}
	i := in(1, "._-")
	if i < len(s) && s[i] == '/' {
		if end := in(i+1, "._-+"); end > i+1 {
			return end
		}
	}
	if strings.HasPrefix(s, "like Gecko") {
		return len("like Gecko")
	}
	switch s[:i] {
	case "Mobile", "Tablet", "Safari":
		return i
	}
	return 0
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// Agent is the user agent a line has of whom it is about: a browser's
// wherever it is, another under a key that says so. "" for none.
func Agent(line string) string {
	if len(line) > maxLine {
		line = line[:maxLine]
	}
	// JSON can have a \ before each /, and the logs of IIS a + for a space.
	if i := strings.Index(line, "Mozilla"); i >= 0 {
		s := line[i:min(len(line), i+2*maxAgent)]
		if strings.HasPrefix(s, `Mozilla\/`) {
			s = strings.ReplaceAll(s, `\/`, "/")
		}
		if len(s) > 12 && s[11] == '+' && !strings.ContainsRune(s[:12], ' ') {
			s, _, _ = strings.Cut(s, " ")
			s = strings.ReplaceAll(s, "+", " ")
		}
		if m := mozilla(s); m != "" {
			return m
		}
	}
	if !mayAgent(line) {
		return ""
	}
	m := agentRe.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	s := strings.TrimSpace(m[1] + m[2] + m[3])
	if nobody[lower(s)] || s == hidden {
		return ""
	}
	return strings.ReplaceAll(s, `\/`, "/")
}

// mayAgent tells whether a line can have one under a key: the pattern takes
// long, and most lines have none.
func mayAgent(line string) bool {
	for at := 0; ; {
		i := strings.IndexAny(line[at:], "aA")
		if i < 0 {
			return false
		}
		at += i
		if len(line)-at >= len("agent") && strings.EqualFold(line[at:at+len("agent")], "agent") {
			return true
		}
		at++
	}
}

// Read is what a line says of whom it is about, all at once: what it tells
// of a login (Login), their address (Addr), name (Find) and user agent.
func Read(line string) (did, ip, who, agent string) {
	did, who = login(line)
	if who == "" {
		who, _ = Find(line)
	}
	return did, Addr(line), who, Agent(line)
}
