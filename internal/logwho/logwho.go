// Package logwho reads who a line of an application's log is about, and from
// which address: "User: jane  IP Address: 203.0.113.7". Programs write both
// in many ways, so it knows the usual ones: a value under a name ("user=",
// "User:", "username" in JSON), and the sentences logins are told in
// ("Accepted password for jane from 203.0.113.7").
//
// It reads what the line says, no more: that a line names someone isn't
// proof they did it, and a line that says it otherwise has nobody.
package logwho

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxLine is how much of a line is read: a login says who it is at its
// start, and a dump of something else can be megabytes.
const maxLine = 20000

// one is a name that is one word, for the patterns below: an apostrophe is
// part of it between letters, as in o'brien, and not in jane's.
const one = "[^\\s,;|&\"'`()\\[\\]<>=]{1,200}(?:['’]\\p{L}{2}[^\\s,;|&\"'`()\\[\\]<>=]{0,100})?"

// before is what a key can have before its "user", for the patterns below.
const before = `["']?(?:current|remote|auth|login|logged[ _-]?in)?[ _-]?$`

// Span is where a name is in a line: line[From:To].
type Span struct{ From, To int }

var (
	// What is before a name's key (see key), at most keyBefore bytes, at the
	// line's start or not. Every line is read, which a pattern for it all
	// takes many times as long for: so key, quoted and oneWord are by hand.
	beforeRe = regexp.MustCompile(`(?i)[^a-z0-9_.-]` + before)
	startRe  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.-])` + before)
	// A name after the key that is words with capitals, up to the end of
	// their field, such as a tab.
	fullRe = regexp.MustCompile(`^(\p{Lu}[\p{L}'’.-]*(?: \p{Lu}[\p{L}'’.-]*){1,3}) *(?:[\t,;|]|$)`)
	// What an object under the key has: {"id": 7, "email": "…"}.
	insideRe = regexp.MustCompile(`(?i)"(user_?name|login|e_?mail|name|id)"\s*:\s*(?:"([^"\\]{1,200})"|([0-9]{1,20}))`)

	// Sentences that tell of a login, each with the name in its group, and
	// words one can't do without, in lower case: one of each list.
	sentences = []sentence{
		{[][]string{{" as "}, {"log", "sign"}}, regexp.MustCompile("(?i)\\b(?:logged|signed)[ -]?(?:in|on) as (?:user )?[\"'`]?(" + one + ")")},
		{[][]string{{"user "}}, regexp.MustCompile("(?i)\\buser [\"'`]?(" + one + ")[\"'`]? (?:has |was |is |have )?(?:successfully )?(?:logged|signed|authenticated|failed)\\b")},
		// sshd's, and those like it.
		{[][]string{{" from "}, {"accepted ", "failed "}}, regexp.MustCompile(`\b(?:Accepted|Failed) \S+ for (?:invalid user |user )?(\S{1,200}) from `)},
		{[][]string{{" for ", " by ", " of "}, {"log", "sign", "auth"}}, regexp.MustCompile("(?i)\\b(?:log(?:ged)?[ -]?(?:in|on)|sign(?:ed)?[ -]?(?:in|on)|authentication|authenticated) (?:succeeded |successful |success |failed |failure |attempt |denied )?(?:for|by|of) (?:user )?[\"'`]?(" + one + ")")},
	}

	// What stands for nobody, and words that follow "user:" in a sentence.
	nobody = map[string]bool{"": true, "-": true, "--": true, "null": true, "(null)": true, "nil": true, "none": true, "undefined": true,
		"unknown": true, "anonymous": true, "n/a": true, "na": true, "true": true, "false": true, "not": true, "no": true, "is": true, "0": true}
)

// keyBefore is more than a key has before its "user": a separator, a quote,
// "logged in" and a space.
const keyBefore = 16

type sentence struct {
	need [][]string
	re   *regexp.Regexp
}

// may tells whether low, a line in lower case, can have the sentence.
func (x sentence) may(low string) bool {
	for _, any := range x.need {
		if !slices.ContainsFunc(any, func(w string) bool { return strings.Contains(low, w) }) {
			return false
		}
	}
	return true
}

// lower is s with A to Z in lower case, and every byte where it was.
func lower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	from := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b.WriteString(s[from:i])
			b.WriteByte(c + 'a' - 'A')
			from = i + 1
		}
	}
	if from == 0 {
		return s
	}
	b.WriteString(s[from:])
	return b.String()
}

// Find is the name of whom a line is about; ok is false when it names
// nobody. Where it has both a name and a number for them, it is the name.
func Find(line string) (name string, ok bool) {
	best, rank := Span{}, 99
	for _, s := range find(line) {
		if s.rank < rank {
			best, rank = s.Span, s.rank
		}
	}
	return line[best.From:best.To], rank < 99
}

// Spans are all the places a line names someone in, in order: each of them
// if it has more than one.
func Spans(line string) []Span {
	var out []Span
	for _, s := range find(line) {
		out = append(out, s.Span)
	}
	return out
}

// hidden is what a name reads as in logs that hide it (--hide-paths).
const hidden = "{hidden}"

// Replace puts with(name) in place of each name a line has for whom it is
// about, and of that name wherever else the line has it as a word.
func Replace(line string, with func(name string) string) string {
	var b strings.Builder
	var names []string
	put, last := map[string]string{}, 0
	for _, s := range Spans(line) {
		name := line[s.From:s.To]
		if s.From < last || name == hidden {
			continue
		}
		if _, ok := put[name]; !ok {
			put[name] = with(name)
			names = append(names, name)
		}
		b.WriteString(line[last:s.From])
		b.WriteString(put[name])
		last = s.To
	}
	if len(names) == 0 {
		return line
	}
	b.WriteString(line[last:])
	line = b.String()
	// jane.roe before jane, which is a part of it.
	sort.SliceStable(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		// A number or a short word can be in the line by chance.
		if len(name) >= 4 && strings.Trim(name, "0123456789#") != "" {
			line = replaceWord(line, name, put[name])
		}
	}
	return line
}

// replaceWord puts with in place of word in s, where it stands alone; an _
// next to it is a separator.
func replaceWord(s, word, with string) string {
	var b strings.Builder
	last := 0
	for at := 0; ; {
		i := strings.Index(s[at:], word)
		if i < 0 {
			break
		}
		from := at + i
		at = from + len(word)
		before, _ := utf8.DecodeLastRuneInString(s[:from])
		after, _ := utf8.DecodeRuneInString(s[at:])
		if wordy(before) || wordy(after) {
			continue
		}
		b.WriteString(s[last:from])
		b.WriteString(with)
		last = at
	}
	b.WriteString(s[last:])
	return b.String()
}

func wordy(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

type ranked struct {
	Span
	rank int // 0 for a name, 1 for a number or ID
}

func find(line string) []ranked {
	if len(line) > maxLine {
		line = line[:maxLine]
	}
	var out []ranked
	add := func(from, to, rank int) {
		// What ends a sentence isn't the name's.
		for to > from && strings.IndexByte(".:!?", line[to-1]) >= 0 {
			to--
		}
		if !nobody[lower(line[from:to])] {
			out = append(out, ranked{Span{from, to}, rank})
		}
	}
	low := lower(line)
	// done is the end of the last key.
	for from, done, n := 0, 0, 0; n < 50; {
		i := strings.Index(low[from:], "user")
		if i < 0 {
			break
		}
		i += from
		from = i + len("user")
		if to, rank := key(low[i:]); to > 0 && starts(line, max(done, i-keyBefore), i) {
			n++
			at := i + to
			from, done = at, at
			rest := line[at:]
			if strings.HasPrefix(rest, `{"`) {
				in := rest
				if i := strings.IndexByte(in, '}'); i >= 0 {
					in = in[:i]
				}
				for _, x := range insideRe.FindAllStringSubmatchIndex(in, 20) {
					r := 0
					if strings.EqualFold(in[x[2]:x[3]], "id") {
						r = 1
					}
					g := 4
					if x[g] < 0 {
						g = 6
					}
					add(at+x[g], at+x[g+1], r)
				}
				continue
			}
			if to := quoted(rest); to > 0 {
				add(at+1, at+to, rank)
			} else if to := full(rest); to > 0 {
				add(at, at+to, rank)
			} else if to := oneWord(rest); to > 0 {
				add(at, at+to, rank)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, x := range sentences {
		if !x.may(low) {
			continue
		}
		if m := x.re.FindStringSubmatchIndex(line); m != nil {
			if add(m[2], m[3], 0); len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

var (
	// What a client's address is called, or is before it: client_ip, from.
	given = map[string]bool{"ip": true, "addr": true, "address": true, "ipaddress": true, "ipaddr": true, "client": true, "clientip": true,
		"remote": true, "remoteip": true, "source": true, "src": true, "host": true, "for": true, "xff": true, "from": true}
	// What an address reads as in logs that aren't to hold any.
	labelRe = regexp.MustCompile(`\bip-[0-9a-f]{12}\b`)
	// Addresses anyone on the internet can have, IPv6's.
	global6 = netip.MustParsePrefix("2000::/3")
)

// key is where the value of a name's key ends up to, when low, in lower case,
// starts with one: user, user name, user_id, "username", userlogin, each with
// a colon or = after it. rank is 1 for a number or ID. 0 for no such key, as
// user_agent is none.
func key(low string) (to, rank int) {
	to = len("user")
	rest := low[to:]
	if rest != "" && (rest[0] == ' ' || rest[0] == '_' || rest[0] == '-') {
		rest = rest[1:]
	}
	for _, w := range []string{"name", "id", "email", "login"} {
		if strings.HasPrefix(rest, w) {
			to = len(low) - len(rest) + len(w)
			if w == "id" {
				rank = 1
			}
			break
		}
	}
	if to < len(low) && (low[to] == '"' || low[to] == '\'') {
		to++
	}
	for to < len(low) && (low[to] == ' ' || low[to] == '\t') {
		to++
	}
	if to == len(low) || low[to] != ':' && low[to] != '=' {
		return 0, 0
	}
	for to++; to < len(low) && (low[to] == ' ' || low[to] == '\t'); to++ {
	}
	return to, rank
}

// starts tells whether a key can start at line[at:], by what is before it
// from from on: nothing, no part of a word, or "remote_" and the like.
// super-user isn't one.
func starts(line string, from, at int) bool {
	if at == 0 {
		return true
	}
	if at > from {
		if c := line[at-1]; c < utf8.RuneSelf && !alnum(c) && c != '.' && c != '-' {
			return true
		}
	}
	if from == 0 {
		return startRe.MatchString(line[:at])
	}
	return beforeRe.MatchString(line[from:at])
}

// maxName is how many letters a name has at most.
const maxName = 200

// quoted is where the quote after a name is, when s starts with one in
// quotes; 0 for none.
func quoted(s string) int {
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return 0
	}
	n := 0
	for i, r := range s[1:] {
		switch {
		case r == rune(s[0]) && n > 0:
			return i + 1
		case r == rune(s[0]) || r == '\\' || n == maxName:
			return 0
		}
		n++
	}
	return 0
}

// full is where a name of several words ends that s starts with; 0 for none.
func full(s string) int {
	if r, _ := utf8.DecodeRuneInString(s); !unicode.IsUpper(r) {
		return 0
	}
	if m := fullRe.FindStringSubmatchIndex(s); m != nil {
		return m[3]
	}
	return 0
}

// ends tells whether r is no part of a name that is one word.
func ends(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\f', ',', ';', '|', '&', '"', '\'', '`', '(', ')', '[', ']', '<', '>', '=':
		return true
	}
	return false
}

// oneWord is where a name that is one word ends that s starts with, as in
// the pattern one; 0 for none.
func oneWord(s string) int {
	word := func(s string, most int) int {
		n := 0
		for i, r := range s {
			if n == most || ends(r) {
				return i
			}
			n++
		}
		return len(s)
	}
	to := word(s, maxName)
	if to == 0 {
		return 0
	}
	// An apostrophe with two letters after it is in the name.
	q, size := utf8.DecodeRuneInString(s[to:])
	if q != '\'' && q != '’' {
		return to
	}
	at := to + size
	for range 2 {
		r, size := utf8.DecodeRuneInString(s[at:])
		if !unicode.IsLetter(r) {
			return to
		}
		at += size
	}
	return at + word(s[at:], maxName/2)
}

// Addr is the address a line gives for whom it is about, as logs of
// requests write it: the one it calls an address ("IP Address: …", "from
// …"), else the first public one, else the first. "" for none. Logs whose
// addresses are hidden have labels in place of them, and it is that.
func Addr(line string) string {
	if len(line) > maxLine {
		line = line[:maxLine]
	}
	if strings.Contains(line, "ip-") {
		if m := labelRe.FindString(line); m != "" {
			return m
		}
	}
	var public, first string
	for from, to, n := 0, 0, 0; n < 200; n++ {
		if from, to = token(line, to); from < 0 {
			break
		}
		// 1.2.3.4 in v1.2.3.4, or in Chrome/1.2.3.4, is a version.
		if from > 0 && (alnum(line[from-1]) || line[from-1] == '-' || line[from-1] == '/' && from > 1 && alnum(line[from-2])) || to < len(line) && (alnum(line[to]) || line[to] == '-') {
			continue
		}
		a, ok := parse(line[from:to])
		if !ok {
			continue
		}
		s := a.String()
		if isGiven(line[max(0, from-24):from]) {
			return s
		}
		if public == "" && isPublic(a) {
			public = s
		}
		// a::b is an address too, but hardly meant as one.
		if first == "" && (a.Is4() || isPublic(a) || a.IsPrivate() || a.IsLinkLocalUnicast()) {
			first = s
		}
	}
	if public != "" {
		return public
	}
	return first
}

// isGiven tells whether s, what is before an address, ends by calling it the
// client's: `IP Address: `, `"client_ip":"`, `from `.
func isGiven(s string) bool {
	s = cutLast(s, "\"'[")
	s = cutLast(strings.TrimRight(s, " \t"), ":=")
	s = cutLast(strings.TrimRight(s, " \t"), "\"'")
	i := len(s)
	for i > 0 && s[i-1] != '_' && alnum(s[i-1]) {
		i--
	}
	return given[lower(s[i:])]
}

// cutLast is s without its last byte, if that is one of these.
func cutLast(s, these string) string {
	if s != "" && strings.IndexByte(these, s[len(s)-1]) >= 0 {
		return s[:len(s)-1]
	}
	return s
}

// token is where the next thing that can be an address is in line, from at
// on: a run of hex digits, dots and colons with enough of the last two. from
// is -1 when there is none.
func token(line string, at int) (from, to int) {
	for at < len(line) {
		if !addrByte(line[at]) {
			at++
			continue
		}
		from = at
		dots, colons := 0, 0
		for ; at < len(line) && addrByte(line[at]); at++ {
			switch line[at] {
			case '.':
				dots++
			case ':':
				colons++
			}
		}
		if at-from <= 64 && (dots >= 3 || colons >= 2) {
			return from, at
		}
	}
	return -1, at
}

func addrByte(c byte) bool {
	return c >= '0' && c <= ':' || c == '.' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// parse reads an address, with a port after it or the sentence's end.
func parse(s string) (netip.Addr, bool) {
	s = strings.TrimRight(s, ".")
	a, err := netip.ParseAddr(s)
	if err != nil {
		if a, err = netip.ParseAddr(strings.TrimSuffix(s, ":")); err != nil {
			ap, err := netip.ParseAddrPort(s)
			if err != nil {
				return a, false
			}
			a = ap.Addr()
		}
	}
	a = a.Unmap()
	return a, !a.IsUnspecified()
}

func isPublic(a netip.Addr) bool {
	if a.Is4() {
		return a.IsGlobalUnicast() && !a.IsPrivate()
	}
	return global6.Contains(a)
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}
