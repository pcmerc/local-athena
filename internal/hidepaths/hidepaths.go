// Package hidepaths hides request paths that may hold personal or health
// data, such as /patients/123, before local-athena stores them. A file
// (--hide-paths) names them, a pattern a line:
//
//	# hides /patients and everything under it
//	/patients/*
//	/orgs/{org}/members/{id}     {name} is any one segment
//	/**/ssn/*                    ** in front: at any depth
//	strict                       show only the paths --routes names
//
// A path a pattern matches reads as the pattern, with {hidden} for each
// part of it that varies: /patients/{hidden}. A pattern covers what is
// beneath it too, and matches however the path is written: in any case,
// percent-encoded (once or more), with doubled slashes or with dots. One
// with nothing that varies (/reports/smith) hides its last part.
//
// It errs on the side of hiding: a pattern that could match does.
package hidepaths

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/routes"
)

// Hidden is what stands for a hidden part of a path.
const Hidden = "{hidden}"

// all is a path nothing of is shown.
const all = "/" + Hidden

// Limits on what a file may hold, so a mistaken file fails fast.
const (
	MaxBytes   = 256 << 10
	MaxRules   = 1000
	maxPattern = 1024 // bytes in one pattern
	maxErrors  = 5
)

// version changes when what the same rules hide does: caches made before
// are made again.
const version = "1"

// Rules are what a file says to hide. A nil Rules, or one with nothing in
// it, hides nothing.
type Rules struct {
	// Strict shows only the paths the app's routes match, as the routes.
	Strict bool
	rules  []*rule
	routes *routes.Set

	// first finds rules by the start of their first segment, for the ones
	// that start at the path's; other lists the rest, tried on every path.
	first map[string][]*rule
	other []*rule
	// inText is first for text, where a path can start anywhere: every
	// rule whose first segment is written out.
	inText  map[string][]*rule
	textAny []*rule // the others
	sum     string
}

// A rule is one line's pattern.
type rule struct {
	text string // as written
	line int
	segs []seg
	rest bool // a * at the end: whatever follows
	deep bool // ** in front: at any depth
}

type seg struct {
	lit  string         // lower case; "" when the segment varies
	show string         // the literal as written; "" is hidden
	re   *regexp.Regexp // a segment such as report-{id}.pdf
}

// Rule is one rule, for listing them.
type Rule struct {
	Line    int    `json:"line"`
	Pattern string `json:"pattern"`
	// Shown is what the paths it hides read as.
	Shown string `json:"shown"`
}

// Parse reads the contents of a file. strict in it needs rs, the app's
// routes.
func Parse(b []byte, rs *routes.Set) (*Rules, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not text (UTF-8)")
	}
	r := &Rules{first: map[string][]*rule{}, inText: map[string][]*rule{}, routes: rs}
	var errs []string
	more := 0
	fail := func(line int, msg string) {
		if len(errs) < maxErrors {
			errs = append(errs, fmt.Sprintf("line %d: %s", line, msg))
		} else {
			more++
		}
	}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(bytes.TrimPrefix(b, []byte("\uFEFF"))), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 1 && !strings.HasPrefix(fields[1], "#") {
			fail(i+1, "one pattern per line, with no spaces in it (after the pattern, only a # comment)")
			continue
		}
		if strings.EqualFold(fields[0], "strict") {
			r.Strict = true
			continue
		}
		ru, err := parseRule(fields[0])
		if err != nil {
			fail(i+1, err.Error())
			continue
		}
		ru.line = i + 1
		if seen[ru.key()] {
			continue
		}
		seen[ru.key()] = true
		if len(r.rules) == MaxRules {
			return nil, fmt.Errorf("line %d: more than %d patterns", i+1, MaxRules)
		}
		r.rules = append(r.rules, ru)
	}
	if len(errs) > 0 {
		if more > 0 {
			errs = append(errs, fmt.Sprintf("and %d more", more))
		}
		return nil, errors.New(strings.Join(errs, "; "))
	}
	if r.Strict && rs == nil {
		return nil, errors.New("it says strict, which shows only the paths your app's routes match: pass them with --routes FILE")
	}
	for _, ru := range r.rules {
		lit := ru.segs[0].lit
		plain := lit != "" && wordRun(lit) == len(lit)
		if plain && !ru.deep {
			r.first[lit] = append(r.first[lit], ru)
		} else {
			r.other = append(r.other, ru)
		}
		if plain {
			r.inText[lit] = append(r.inText[lit], ru)
		} else {
			r.textAny = append(r.textAny, ru)
		}
	}
	r.sum = r.signature()
	return r, nil
}

// signature tells rules that hide the same from ones that don't.
func (r *Rules) signature() string {
	if !r.Active() {
		return ""
	}
	keys := make([]string, 0, len(r.rules)+2)
	for _, ru := range r.rules {
		keys = append(keys, ru.key())
	}
	slices.Sort(keys)
	if r.Strict {
		keys = append(keys, "strict", r.routes.Signature())
	}
	h := sha256.Sum256([]byte(version + "\n" + strings.Join(keys, "\n")))
	return hex.EncodeToString(h[:12])
}

// Signature is "" when nothing is hidden, and changes when what is does.
func (r *Rules) Signature() string {
	if r == nil {
		return ""
	}
	return r.sum
}

// Active is whether anything is hidden.
func (r *Rules) Active() bool { return r != nil && (r.Strict || len(r.rules) > 0) }

// Len is how many patterns there are.
func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.rules)
}

// Shown is what paths that pattern hides read as; "" when it isn't one.
func Shown(pattern string) string {
	ru, err := parseRule(strings.TrimSpace(pattern))
	if err != nil {
		return ""
	}
	l := ru.label()
	return l.String()
}

// List is the rules, in the file's order.
func (r *Rules) List() []Rule {
	if r == nil {
		return nil
	}
	out := make([]Rule, len(r.rules))
	for i, ru := range r.rules {
		l := ru.label()
		out[i] = Rule{ru.line, ru.text, l.String()}
	}
	return out
}

var paramName = regexp.MustCompile(`\{[^{}/]{1,128}\}`)

// CheckPattern is why p can't be a rule, or nil.
func CheckPattern(p string) error {
	_, err := parseRule(p)
	return err
}

func parseRule(p string) (*rule, error) {
	switch {
	case len(p) > maxPattern:
		return nil, fmt.Errorf("a pattern is at most %d bytes", maxPattern)
	case !strings.HasPrefix(p, "/"):
		return nil, fmt.Errorf("%q: a pattern starts with /", short(p))
	case strings.ContainsAny(p, "?#"):
		return nil, fmt.Errorf("%q: a pattern is a path, without ? or #: the query string is hidden with the path", short(p))
	case strings.IndexFunc(p, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0:
		return nil, fmt.Errorf("%q: a pattern has no spaces or control characters (write a space as %%20)", short(p))
	}
	ru := &rule{text: p}
	var parts []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) > 1 && parts[0] == "**" {
		ru.deep, parts = true, parts[1:]
	}
	varies := false
	for i, s := range parts {
		switch {
		case s == "**":
			return nil, fmt.Errorf("%q: ** goes in front only, as in /**/patients/*", short(p))
		case s == "*" && i == len(parts)-1:
			ru.rest, varies = true, true
		case s == "*" || paramName.FindString(s) == s:
			ru.segs, varies = append(ru.segs, seg{}), true
		case strings.ContainsAny(s, "{}*"):
			re, err := mixed(s)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", short(p), err)
			}
			ru.segs, varies = append(ru.segs, seg{re: re}), true
		default:
			d, ok := decode(s)
			if !ok || strings.ContainsAny(d, "/") || d == "." || d == ".." {
				return nil, fmt.Errorf("%q: can't be read as a path", short(p))
			}
			ru.segs = append(ru.segs, seg{lit: strings.ToLower(d), show: s})
		}
	}
	switch {
	case len(ru.segs) == 0 && !ru.rest:
		return nil, fmt.Errorf("%q: hides nothing; /* hides every path", short(p))
	case len(ru.segs) == 0:
		// /*: any first segment, and what follows it.
		ru.segs, ru.rest = []seg{{}}, false
	case !varies:
		// Nothing in it varies: what it names is what is to be hidden.
		ru.segs[len(ru.segs)-1].show = ""
	}
	return ru, nil
}

// mixed reads a segment with {name} in it, such as report-{id}.pdf.
func mixed(s string) (*regexp.Regexp, error) {
	if strings.Contains(s, "*") {
		return nil, errors.New("* stands for a whole segment, not part of one; use {name}, as in report-{id}.pdf")
	}
	var re strings.Builder
	re.WriteString(`(?is)^`)
	at := 0
	lit := func(l string) error {
		if strings.ContainsAny(l, "{}") {
			return errors.New("a { without its }, or a } without its {")
		}
		re.WriteString(regexp.QuoteMeta(l))
		return nil
	}
	for _, m := range paramName.FindAllStringIndex(s, -1) {
		if err := lit(s[at:m[0]]); err != nil {
			return nil, err
		}
		re.WriteString(`.+?`)
		at = m[1]
	}
	if err := lit(s[at:]); err != nil {
		return nil, err
	}
	re.WriteString(`(?:$|[^\pL\pN_.~-])`)
	return regexp.Compile(re.String())
}

// key is the same for rules that hide the same.
func (ru *rule) key() string {
	var b strings.Builder
	if ru.deep {
		b.WriteString("/**")
	}
	for _, s := range ru.segs {
		b.WriteByte('/')
		switch {
		case s.re != nil:
			b.WriteString(strings.ToLower(s.re.String()))
		case s.lit != "":
			b.WriteString(s.lit)
			if s.show == "" {
				b.WriteString("{}") // hidden, though written out
			}
		default:
			b.WriteString("{}")
		}
	}
	if ru.rest {
		b.WriteString("/*")
	}
	return b.String()
}

func (ru *rule) label() label {
	var l label
	for _, s := range ru.segs {
		l.segs = append(l.segs, s.show)
	}
	l.more = ru.rest
	return l
}

func short(s string) string {
	if utf8.RuneCountInString(s) > 80 {
		return string([]rune(s)[:79]) + "…"
	}
	return s
}

// ---- matching -----------------------------------------------------------

// A label is how a hidden path reads: its segments, "" for a hidden one,
// and whether more of them follow.
type label struct {
	segs []string
	more bool
}

func (l label) String() string {
	var b strings.Builder
	for _, s := range l.segs {
		b.WriteByte('/')
		if s == "" {
			s = Hidden
		}
		b.WriteString(s)
	}
	if l.more && (len(l.segs) == 0 || l.segs[len(l.segs)-1] != "") {
		b.WriteString(all)
	}
	return b.String()
}

// merge hides what either of two labels for one path does.
func merge(a, b label) label {
	n := min(len(a.segs), len(b.segs))
	out := label{segs: make([]string, n), more: a.more || b.more || len(a.segs) != len(b.segs)}
	for i := range n {
		if a.segs[i] != "" && b.segs[i] != "" {
			out.segs[i] = a.segs[i]
		}
	}
	return out
}

// isWord is whether c can be in a name that a literal segment is matched
// whole against: after patients, ( ; and , end the name, and s doesn't.
func isWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c == '.' || c == '~' || c >= 0x80
}

// wordRun is how much of s, from its start, is one such name.
func wordRun(s string) int {
	for i := 0; i < len(s); i++ {
		if !isWord(s[i]) {
			return i
		}
	}
	return len(s)
}

// litMatch is whether a path's segment is lit, and whether something
// follows it: patients;v=1 and patients('123') are patients.
func litMatch(s, lit string) (ok, more bool) {
	if !strings.HasPrefix(s, lit) {
		return false, false
	}
	if len(s) == len(lit) {
		return true, false
	}
	return !isWord(s[len(lit)]), true
}

// match is how the path reads if the rule matches it from its start.
func (ru *rule) match(segs []string) (label, bool) {
	var l label
	return l, matchSegs(ru.segs, segs, ru.rest, &l)
}

func matchSegs(want []seg, segs []string, rest bool, l *label) bool {
	if len(want) == 0 {
		l.more = len(segs) > 0
		return true
	}
	if len(segs) == 0 {
		return false
	}
	w := want[0]
	at := len(l.segs)
	switch {
	case w.lit != "":
		ok, more := litMatch(segs[0], w.lit)
		// What this rule hid before it still hides.
		ok = ok || w.show == "" && segs[0] == Hidden
		if !ok {
			return false
		}
		l.segs = append(l.segs, w.show)
		if matchSegs(want[1:], segs[1:], rest, l) {
			// patients('123'): what follows the name is hidden too.
			if more && len(l.segs) == at+1 {
				l.more = true
			}
			return true
		}
		l.segs = l.segs[:at+1]
		// /patients('123') is /patients/{id} to an OData service.
		if more && len(want) > 1 && want[1].lit == "" {
			l.segs = append(l.segs, "")
			if matchSegs(want[2:], segs[1:], rest, l) {
				return true
			}
		}
		l.segs = l.segs[:at]
		return false
	case w.re != nil && segs[0] != Hidden && !w.re.MatchString(segs[0]):
		return false
	}
	l.segs = append(l.segs, "")
	if matchSegs(want[1:], segs[1:], rest, l) {
		return true
	}
	l.segs = l.segs[:at]
	return false
}

// decode undoes percent-encoding, however many times over, and the ways
// logs escape characters (\x2f, \u002f, \/). It reports false when there
// is still some left after a few rounds, which no real client sends.
func decode(s string) (string, bool) {
	for range 5 {
		if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '\\') < 0 {
			return s, true
		}
		d := decodeOnce(s)
		if d == s {
			return s, true
		}
		s = d
	}
	return s, decodeOnce(s) == s
}

func decodeOnce(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		case (c == '%' || c == '\\') && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]):
			r := rune(unhex(s[i+2]))<<12 | rune(unhex(s[i+3]))<<8 | rune(unhex(s[i+4]))<<4 | rune(unhex(s[i+5]))
			b = utf8.AppendRune(b, r)
			i += 5
			continue
		case c == '\\' && i+3 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') && isHex(s[i+2]) && isHex(s[i+3]):
			b = append(b, unhex(s[i+2])<<4|unhex(s[i+3]))
			i += 3
			continue
		case c == '\\' && i+1 < len(s) && s[i+1] == '/':
			b = append(b, '/')
			i++
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// A parsed path: its segments decoded, as they are and in lower case.
type parsed struct {
	segs, low []string
	// loose: it has .. or a URL in it, or could not be decoded whole, so a
	// rule may match from any segment on.
	loose, broken bool
}

func parsePath(p string) parsed {
	d, ok := decode(p)
	out := parsed{broken: !ok}
	d = strings.ReplaceAll(d, `\`, "/")
	for _, s := range strings.Split(d, "/") {
		switch {
		case s == "" || s == ".":
			continue
		case s == "..":
			out.loose = true
			continue
		case strings.HasSuffix(s, ":"):
			out.loose = true
		}
		out.segs = append(out.segs, s)
		out.low = append(out.low, strings.ToLower(s))
	}
	return out
}

// plain is whether p can be matched by its first segment as it is.
func plain(p string) bool {
	return strings.IndexByte(p, '%') < 0 && strings.IndexByte(p, '\\') < 0 &&
		!strings.Contains(p, "//") && !strings.Contains(p, "/.") && !strings.Contains(p, ":/")
}

// path is how a path reads that a rule hides; false when none does.
func (r *Rules) path(p string) (string, bool) {
	if len(r.rules) == 0 {
		return "", false
	}
	if len(r.other) == 0 && plain(p) {
		// Most paths: no rule starts as this one does.
		f := strings.TrimPrefix(p, "/")
		if r.first[strings.ToLower(f[:wordRun(f)])] == nil {
			return "", false
		}
	}
	pp := parsePath(p)
	if pp.broken {
		return all, true
	}
	if len(pp.low) == 0 {
		return "", false
	}
	var l label
	found := false
	hit := func(m label) {
		if found {
			l = merge(l, m)
		} else {
			l, found = m, true
		}
	}
	for _, ru := range r.first[pp.low[0][:wordRun(pp.low[0])]] {
		if m, ok := ru.match(pp.low); ok {
			hit(m)
		}
	}
	for _, ru := range r.other {
		if !ru.deep {
			if m, ok := ru.match(pp.low); ok {
				hit(m)
			}
			continue
		}
		for i := range pp.low {
			if m, ok := ru.match(pp.low[i:]); ok {
				front := make([]string, i, i+len(m.segs))
				for j := range front {
					front[j] = clean(pp.segs[j])
				}
				hit(label{append(front, m.segs...), m.more})
				break
			}
		}
	}
	if !found && pp.loose {
		// /x/../patients/1, or a proxy's /fetch/https://host/patients/1.
		for i := 1; i < len(pp.low) && !found; i++ {
			for _, ru := range r.rules {
				if m, ok := ru.match(pp.low[i:]); ok {
					hit(m)
				}
			}
		}
	}
	if !found {
		return "", false
	}
	return l.String(), true
}

// clean makes a decoded piece safe to show in a path: nothing in it can
// be read as more of the path, or as more than one word.
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if c == utf8.RuneError || unicode.IsSpace(c) || !unicode.IsPrint(c) || strings.ContainsRune(`/\?#"<>`+"`", c) {
			return '_'
		}
		return c
	}, s)
}

// Label is how a request to raw, a path or a URL, reads: "" when it isn't
// hidden. With Strict every request's is something: the route it matches,
// or /{hidden}.
func (r *Rules) Label(raw string) string {
	if !r.Active() {
		return ""
	}
	u := split(raw)
	if u.path != "" {
		if l, ok := r.path(u.path); ok {
			return l
		}
	}
	if !r.Strict {
		return ""
	}
	return r.route(u.path)
}

// route is how a path no rule hides reads with Strict.
func (r *Rules) route(p string) string {
	switch {
	case p == "" || p == "/":
		return "/"
	case p == "*": // OPTIONS *
		return "*"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if m, ok := r.routes.Match(p); ok {
		return m
	}
	return all
}

// ---- suggestions --------------------------------------------------------

// Suggest is patterns that would hide path, as the dashboard shows it, the
// likeliest first: everything under what comes before its first part that
// looks like it varies. A last part that could be a name isn't put in one,
// as the patterns are kept as they are written.
func Suggest(path string) []string {
	u := split(path)
	pp := parsePath(u.path)
	if pp.broken || len(pp.segs) == 0 {
		return nil
	}
	esc := make([]string, 0, len(pp.segs))
	varies := -1
	for i, s := range pp.segs {
		e := escape(s)
		if varies < 0 && looksVaried(s) {
			varies = i
		}
		esc = append(esc, e)
	}
	n := len(esc)
	cut := varies
	if cut < 0 {
		cut = max(n-1, 1)
	}
	var out []string
	add := func(p string) {
		if CheckPattern(p) == nil && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	under := func(k int) string { return "/" + strings.Join(esc[:k], "/") + "/*" }
	if cut > 0 { // else only a pattern that hides every path has no ID in it
		add(under(cut))
	}
	if varies >= 0 && varies < n-1 {
		// /patients/{id}/notes: only the notes.
		segs := slices.Clone(esc)
		for i := varies; i < n; i++ {
			if looksVaried(pp.segs[i]) {
				segs[i] = "{id}"
			}
		}
		add("/" + strings.Join(segs, "/"))
	}
	for k := cut - 1; k > 0; k-- {
		add(under(k))
	}
	if n == 1 && varies < 0 {
		add("/" + esc[0])
	}
	return out
}

// looksVaried is whether a segment looks like an ID or a name rather than
// a part of the app's own paths.
func looksVaried(s string) bool {
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		return true // {n}, {uuid} and routes' {name}
	}
	digits := 0
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '@' || c == ' ' || c == ',' || c == '=':
			return true
		}
	}
	version := len(s) <= 3 && (s[0] == 'v' || s[0] == 'V') && digits == len(s)-1
	return digits > 0 && !version
}

// escape writes a decoded segment as a pattern has it.
func escape(s string) string {
	if paramName.FindString(s) == s && s != "" {
		return "{id}"
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f || strings.IndexByte(`%?#{}*\/`, c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
