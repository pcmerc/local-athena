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
//
// The file can also say to hide a path's query string alone, and text that
// is in no path (loose.go):
//
//	/search?*                    the query string of /search
//	/search?name&dob             the values of these parameters
//	text MRN-\d+                 what a regular expression matches, anywhere
//	text patient ({name})        only what is in the brackets
//	field patient_name mrn       the values under these names
//	files                        the names of files people upload
//	names                        people's names, also Zelda_Quimby in a path
//	addresses                    public IP addresses, as labels
//	strict messages              of log messages only the wording (wording.go)
//	words orbitdb shards         words of the app's own that it shows, and
//	                             that names doesn't hide
package hidepaths

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/filenames"
	"github.com/pcmerc/local-athena/internal/people"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/unescape"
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

	// queries are the rules for a query string alone; texts, fields (by
	// name) and addrs are for text that is in no path.
	queries []*rule
	texts   []*textRule
	fields  map[string]bool
	addrs   addrs
	files   bool // the names of files, too
	names   bool // and people's
	// Messages shows only the wording of what programs log; own are the
	// words the file adds to the ones it knows.
	Messages bool
	own      map[string]bool
	// label is what an address reads as; key says with which key.
	label func(netip.Addr) string
	key   string
	// code is what a hidden record reads as, to count them by; codeKey says
	// with which key (records.go).
	code    func(client, day, record string) int
	codeKey string
	// lines are the file's rules, in its order.
	lines []*entry
	// ear is told of the words strict messages hides, and hears is it
	// listening to one message (hear.go).
	ear   *Ear
	hears *hearing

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
	// query is what of the query string a rule for that alone hides; "" for
	// one that hides the path.
	query string
	every bool // /*: every path there is
	segs  []seg
	rest  bool // a * at the end: whatever follows
	deep  bool // ** in front: at any depth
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
	r.fields = map[string]bool{}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(bytes.TrimPrefix(b, []byte(bom))), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if word, rest := cutWord(line); strings.EqualFold(word, "strict") && (rest == "" || strings.EqualFold(rest, "paths")) {
			r.Strict = true
			continue
		}
		en, err := parseLine(line)
		if err != nil {
			fail(i+1, err.Error())
			continue
		}
		en.line = i + 1
		if seen[en.key()] {
			continue
		}
		seen[en.key()] = true
		if len(r.lines) == MaxRules {
			return nil, fmt.Errorf("line %d: more than %d patterns", i+1, MaxRules)
		}
		r.lines = append(r.lines, en)
		switch {
		case en.path != nil && en.path.query != "":
			r.queries = append(r.queries, en.path)
		case en.path != nil:
			r.rules = append(r.rules, en.path)
		case en.re != nil:
			r.texts = append(r.texts, en.re)
		case en.addrs != noAddrs:
			r.addrs = max(r.addrs, en.addrs)
		case en.files:
			r.files = true
		case en.names:
			r.names = true
		case en.messages:
			r.Messages = true
		}
		for _, w := range en.words {
			if r.own == nil {
				r.own = map[string]bool{}
			}
			r.own[strings.ToLower(w)] = true
		}
		for _, n := range en.fields {
			r.fields[name(n)] = true
		}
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
	keys := make([]string, 0, len(r.lines)+3)
	for _, en := range r.lines {
		if len(en.words) == 0 || r.Messages || r.names {
			keys = append(keys, en.key())
		}
	}
	slices.Sort(keys)
	if r.Strict {
		keys = append(keys, "strict", r.routes.Signature())
	}
	if r.key != "" {
		keys = append(keys, "labels "+r.key)
	}
	if r.codeKey != "" {
		keys = append(keys, "records "+r.codeKey)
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

// Active is whether anything is hidden. A words line alone hides nothing.
func (r *Rules) Active() bool {
	return r != nil && (r.Strict || slices.ContainsFunc(r.lines, func(en *entry) bool { return len(en.words) == 0 }))
}

// Paths is whether any path is hidden, or part of one's URL.
func (r *Rules) Paths() bool {
	return r != nil && (r.Strict || len(r.rules) > 0 || len(r.queries) > 0)
}

// OnlyQueries is whether of URLs only query strings are hidden.
func (r *Rules) OnlyQueries() bool {
	return r != nil && !r.Strict && len(r.rules) == 0 && len(r.queries) > 0
}

// Len is how many patterns there are.
func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.lines)
}

// Shown is what the text that a line of the file hides reads as; "" when
// it isn't one.
func Shown(line string) string {
	en, err := parseLine(strings.TrimSpace(line))
	if err != nil {
		return ""
	}
	return en.shown()
}

// List is the rules, in the file's order.
func (r *Rules) List() []Rule {
	if r == nil {
		return nil
	}
	out := make([]Rule, len(r.lines))
	for i, en := range r.lines {
		out[i] = Rule{en.line, en.text, en.shown()}
	}
	return out
}

var paramName = regexp.MustCompile(`\{[^{}/]{1,128}\}`)

// CheckPattern is why line can't be a line of the file, or nil.
func CheckPattern(line string) error {
	_, err := parseLine(line)
	return err
}

// parsePattern reads a path's pattern, or that of a query string alone:
// /search?* or /search?name&dob.
func parsePattern(p string) (*rule, error) {
	path, q, ok := strings.Cut(p, "?")
	if !ok || len(p) > maxPattern {
		return parseRule(p)
	}
	ru, err := parseRule(path)
	if err != nil {
		return nil, err
	}
	ru.text = p
	for i := range ru.segs { // nothing of the path is hidden
		if s := &ru.segs[i]; s.lit != "" && s.show == "" {
			s.show = escape(s.lit)
		}
	}
	names := map[string]bool{}
	for _, n := range strings.FieldsFunc(q, func(c rune) bool { return c == '&' || c == ',' }) {
		k, v, _ := strings.Cut(n, "=")
		if v != "" && v != "*" && paramName.FindString(v) != v || k != "*" && (name(k) == "" || strings.ContainsAny(k, "?#%")) {
			names = nil
			break
		}
		if k == "*" {
			k = ""
		}
		names[name(k)] = true
	}
	switch {
	case len(names) == 0:
		return nil, fmt.Errorf("%q: after the ? goes * for the whole query string, or the names of the parameters to hide, as in /search?name&dob", short(p))
	case names[""]:
		ru.query = "*"
	default:
		ru.query = strings.Join(slices.Sorted(maps.Keys(names)), ",")
	}
	return ru, nil
}

func parseRule(p string) (*rule, error) {
	switch {
	case len(p) > maxPattern:
		return nil, fmt.Errorf("a pattern is at most %d bytes", maxPattern)
	case !strings.HasPrefix(p, "/"):
		return nil, fmt.Errorf("%q: a pattern starts with /", short(p))
	case strings.ContainsAny(p, "?#"):
		return nil, fmt.Errorf("%q: a pattern has no # in it, and one ? at most", short(p))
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
		ru.segs, ru.rest, ru.every = []seg{{}}, false, !ru.deep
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
	if ru.query != "" {
		b.WriteString("?" + ru.query)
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

// decode undoes percent-encoding, however many times over, and logs'
// escapes. It reports false when there is still some left.
func decode(s string) (string, bool) { return unescape.All(s) }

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
	if r.Strict {
		return r.route(u.path)
	}
	if p := r.loosePart(u.path, false); p != u.path {
		return p
	}
	return ""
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
	vary := make([]bool, len(pp.segs))
	for i, s := range pp.segs {
		e := escape(s)
		_, file := filenames.Part(before(pp.segs, i), s)
		_, person := people.Lists{}.Part(s)
		if vary[i] = file || person || looksVaried(s); varies < 0 && vary[i] {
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
			if vary[i] {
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

// before is the part of a path in front of part i.
func before(segs []string, i int) string {
	if i == 0 {
		return ""
	}
	return segs[i-1]
}

// SuggestFiles is the line that hides the names of files, for a path that
// has one, or else "".
func SuggestFiles(path string) string {
	pp := parsePath(split(path).path)
	for i, s := range pp.segs {
		if _, ok := filenames.Part(before(pp.segs, i), s); ok {
			return "files"
		}
	}
	return ""
}

// SuggestNames is the line that hides people's names, for a path that has
// one, or else "".
func SuggestNames(path string) string {
	if p := parsePath(split(path).path); len(p.segs) > 0 {
		if s := strings.Join(p.segs, "/"); (people.Lists{}).Path(s, Hidden) != s {
			return "names"
		}
	}
	return ""
}

// SuggestQuery is the pattern that hides the query string of the requests
// to path, and to the others Suggest's first would hide; "" for none.
func SuggestQuery(path string) string {
	s := Suggest(path)
	switch {
	case len(s) == 0:
		return ""
	case len(s) == 2 && s[0] == s[1]+"/*": // /search
		return s[1] + "?*"
	}
	return s[0] + "?*"
}

// looksVaried is whether a segment looks like an ID or a name rather than
// a part of the app's own paths.
func looksVaried(s string) bool {
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") || strings.Contains(s, Hidden) {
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
