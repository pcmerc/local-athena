// Package attacks finds attack attempts in a request: SQL injection,
// cross-site scripting, path traversal, file inclusion, Log4Shell, SSRF to
// a cloud's metadata service, command and template injection, Shellshock,
// header (CRLF) injection and NoSQL injection, in its URL and user agent.
//
// It reads what a request asked for, not what happened: an attempt that
// got a 2xx or 5xx answer is the one to look at, as it may have worked.
// The rules are written to be specific, so a word in a search is not an
// attack; a scanner that hides its payload well goes unnoticed.
package attacks

import (
	"net/url"
	"regexp"
	"strings"
)

// Kinds, as shown.
const (
	SQLi       = "SQL injection"
	XSS        = "cross-site scripting"
	Traversal  = "path traversal"
	Inclusion  = "file inclusion"
	Log4Shell  = "Log4Shell (JNDI)"
	SSRF       = "SSRF"
	Command    = "command injection"
	Template   = "template injection"
	Shellshock = "Shellshock"
	CRLF       = "header injection (CRLF)"
	NoSQL      = "NoSQL injection"
)

// Kinds are every kind, in the order Find reports them.
var Kinds = []string{Log4Shell, Shellshock, SQLi, NoSQL, Command, Template, SSRF, Inclusion, Traversal, XSS, CRLF}

// MaxInput is how much of a URL, or of a user agent, is read.
const MaxInput = 8 << 10

var rules = []struct {
	kind string
	re   *regexp.Regexp
	ua   bool // looked for in the user agent too
}{
	// ${jndi:…}, and its disguises: ${${lower:j}ndi:…}, ${${::-j}…}.
	{Log4Shell, regexp.MustCompile(`\$\{[^}]{0,40}(jndi\s*:|\$\{|lower:|upper:|::-)`), true},
	{Shellshock, regexp.MustCompile(`\(\s*\)\s*\{\s*:?\s*;\s*\}`), true},
	{SQLi, regexp.MustCompile(`\bunion(\s+all)?\s+(distinct\s+)?select\b` +
		`|'\s*(or|and)\s+['"0-9a-z_]+\s*(=|like\b)` +
		`|\b(or|and)\s+(\d+)\s*=\s*(\d+)\b` +
		`|\b(sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+'` +
		`|;\s*(drop|truncate|alter|insert|update|delete|exec|declare|shutdown)\s+\w` +
		`|'\s*(--|#|/\*)|/\*!\d*|/\*\*/\s*(select|union|or|and)\b` +
		`|\b(information_schema|xp_cmdshell|sysobjects|pg_catalog\.|load_file\s*\(|into\s+(out|dump)file)` +
		`|\b(extractvalue|updatexml)\s*\(`), false},
	{NoSQL, regexp.MustCompile(`\[\$(ne|gt|gte|lt|lte|regex|where|exists|nin|in|or)\]|\$where\b`), false},
	{Command, regexp.MustCompile("(;|\\|\\|?|&&|\\$\\(|`)\\s*(cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|powershell|cmd(\\.exe)?|python3?|perl)(\\s|$|[;|&`)'\"/<>])"), false},
	{Template, regexp.MustCompile(`\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*|#\{\s*\d+\s*\*|\{\{\s*(config|self|request)\b`), false},
	{SSRF, regexp.MustCompile(`=\s*(https?://|//)?(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|\[?fd00:ec2::254\]?)` +
		`|=\s*(https?|gopher|dict)://(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\])`), false},
	{Inclusion, regexp.MustCompile(`\b(php|expect|phar|zip)://|=\s*file:/|\bdata:text/html;base64`), false},
	{Traversal, regexp.MustCompile(`(\.\./|\.\.\\){2,}|/etc/(passwd|shadow)\b|c:\\windows\\|\bwin\.ini\b|\bboot\.ini\b|/proc/self/`), false},
	{XSS, regexp.MustCompile(`<\s*/?\s*(script|iframe|svg|object|embed)\b|javascript\s*:|\bon(error|load|mouseover|focus|click|begin|toggle|animationstart)\s*=` +
		`|document\.(cookie|domain)|\balert\s*\(\s*[0-9'"` + "`" + `d]`), false},
}

// crlf: a line break written into the URL, before what looks like a
// header, or the pair a header ends with.
var crlf = regexp.MustCompile(`%0d%0a|%0a\s*(set-cookie|location|content-[a-z]+|x-[a-z-]+)\s*:`)

// URLPrefilter and UAPrefilter are regular expressions (case-insensitive)
// that every request Find finds something in matches, in its URL or its
// user agent: a query can skip the rest unread. A user agent is only
// looked at for Log4Shell and Shellshock, as most have brackets. A URL's
// own scheme isn't enough, as every request to a load balancer has one: only
// an address in a parameter, or one of the wrappers. They read the URL as it
// is logged, where a space can still be a plus.
const (
	URLPrefilter = `[<>'"` + "`" + `;|$(){}\[\]\\*]|%|&&|\.\.|=[\s+]*(https?|gopher|dict)://|\b(php|expect|phar|zip)://|jndi|union|select|sleep|benchmark|waitfor|passwd|shadow|win\.ini|boot\.ini|/proc/|` +
		`169\.254|metadata|100\.100|fd00:ec2|javascript|on[a-z]+[\s+]*=|alert|document\.|information_schema|extractvalue|updatexml|` +
		`xp_cmdshell|sysobjects|pg_catalog|outfile|dumpfile|\b(or|and)[\s+]|=[\s+]*file:`
	UAPrefilter = `\$\{|\(\s*\)\s*\{`
)

// A Hit is an attack found in a request, and the text that gives it away:
// what the rule matched, decoded and in small letters, not what is around
// it.
type Hit struct{ Kind, Text string }

// callback is Log4Shell's text to its end, with where it calls: the
// attacker's own server.
var callback = regexp.MustCompile(`\$\{[^\s&"'<>]{0,160}`)

// Hits are what Find finds, with the text of each.
func Hits(rawURL, ua string) []Hit {
	texts := map[string]string{}
	find(rawURL, ua, func(kind string, re *regexp.Regexp, s string) {
		if texts[kind] != "" {
			return
		}
		at := re.FindStringIndex(s)
		texts[kind] = s[at[0]:at[1]]
		if kind == Log4Shell {
			texts[kind] = callback.FindString(s[at[0]:])
		}
	})
	var out []Hit
	for _, k := range Kinds {
		if t, ok := texts[k]; ok {
			out = append(out, Hit{k, t})
		}
	}
	return out
}

// Find returns the kinds of attack in the request's URL and user agent,
// each once, in the order of Kinds.
func Find(rawURL, ua string) []string {
	found := map[string]bool{}
	find(rawURL, ua, func(kind string, _ *regexp.Regexp, _ string) { found[kind] = true })
	var out []string
	for _, k := range Kinds {
		if found[k] {
			out = append(out, k)
		}
	}
	return out
}

// find calls hit for each rule that matches, with the text it does in.
func find(rawURL, ua string, hit func(kind string, re *regexp.Regexp, s string)) {
	if len(rawURL) > MaxInput {
		rawURL = rawURL[:MaxInput]
	}
	if len(ua) > MaxInput {
		ua = ua[:MaxInput]
	}
	u := normalize(rawURL)
	a := normalize(ua)
	for _, r := range rules {
		if r.re.MatchString(u) {
			hit(r.kind, r.re, u)
		} else if r.ua && r.re.MatchString(a) {
			hit(r.kind, r.re, a)
		}
	}
	if low := strings.ToLower(rawURL); crlf.MatchString(low) {
		hit(CRLF, crlf, low)
	}
}

// normalize decodes s as a URL is, up to three times (for payloads
// encoded twice to get past a filter), and lower-cases it.
func normalize(s string) string {
	for range 3 {
		d, err := url.QueryUnescape(s)
		if err != nil {
			d, err = url.PathUnescape(s)
		}
		if err != nil || d == s {
			break
		}
		s = d
	}
	// IIS's %u00xx.
	if strings.Contains(s, "%u00") {
		s = strings.NewReplacer("%u0027", "'", "%u0022", `"`, "%u003c", "<", "%u003e", ">", "%u002e", ".", "%u002f", "/", "%u005c", `\`).Replace(strings.ToLower(s))
	}
	return strings.ToLower(s)
}
