package hidepaths

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/filenames"
	"github.com/pcmerc/local-athena/internal/people"
	"github.com/pcmerc/local-athena/internal/redact"
)

// Text that is in no path: what a regular expression matches (text), the
// values under a name (field), the names of files (files) and of people
// (names), and IP addresses.

// An entry is a line of the file: one of these.
type entry struct {
	line   int
	text   string // as written, without its comment
	path   *rule
	re     *textRule
	fields []string
	addrs  addrs
	files  bool
	names  bool
	// messages is strict messages; words are ones it and names show.
	messages bool
	words    []string
}

type addrs int

const (
	noAddrs addrs = iota
	publicAddrs
	allAddrs
)

// A textRule hides what re matches; with groups in it, only those.
type textRule struct{ re *regexp.Regexp }

// maxFields is how many names one field line takes.
const maxFields = 100

// textKinds are the ready-made parts of a text pattern, by the name they
// are written with: {email}.
var textKinds = map[string]string{
	"email": `[\pL\pN_.%+'-]+(?:@|%40)[\pL\pN-]+(?:\.[\pL\pN-]+)+`,
	"ssn":   `\b\d{3}[- ]\d{2}[- ]\d{4}\b`,
	"phone": `(?:\+\d{10,15}\b|(?:\+?\b\d{1,3}[ .-])?(?:\(\d{3}\) ?|\b\d{3}[ .-])\d{3}[ .-]\d{4}\b)`,
	// Two digits for the year not after dots, as an IP address has.
	"date": `\b(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}|\d{1,2}[-/]\d{1,2}[-/]\d{2})\b`,
	"name": `(?-i:\p{Lu}[\pL'’-]+(?:,? +\p{Lu}[\pL'’.-]*){1,3})`,
}

// kindRe finds {email} in a pattern; \p{Lu} isn't one.
var kindRe = regexp.MustCompile(`(\\[pPx])?\{([A-Za-z_]+)\}`)

func parseText(p string) (*textRule, error) {
	switch {
	case p == "":
		return nil, errors.New("text: write what to hide after it, a regular expression or one of " + kindNames())
	case len(p) > maxPattern:
		return nil, fmt.Errorf("a pattern is at most %d bytes", maxPattern)
	}
	unknown := ""
	src := kindRe.ReplaceAllStringFunc(p, func(m string) string {
		if m[0] == '\\' {
			return m
		}
		k, ok := textKinds[strings.ToLower(m[1:len(m)-1])]
		if !ok {
			unknown = m
		}
		return "(?:" + k + ")"
	})
	if unknown != "" {
		return nil, fmt.Errorf("text %q: %s isn't one of %s", short(p), short(unknown), kindNames())
	}
	re, err := regexp.Compile("(?i)" + src)
	if err != nil {
		var se interface{ Error() string } = err
		return nil, fmt.Errorf("text %q isn't a regular expression: %s", short(p), strings.TrimPrefix(se.Error(), "error parsing regexp: "))
	}
	if re.MatchString("") {
		return nil, fmt.Errorf("text %q matches nothing at all, so it would match everywhere", short(p))
	}
	return &textRule{re}, nil
}

func kindNames() string {
	var n []string
	for k := range textKinds {
		n = append(n, "{"+k+"}")
	}
	slices.Sort(n)
	return strings.Join(n, ", ")
}

// cutWord is a line's first word, and what is after it without a comment:
// a # after a space starts one, \# doesn't.
func cutWord(line string) (string, string) {
	line = strings.TrimSpace(line)
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = strings.TrimSpace(line[:i])
			break
		}
	}
	i := strings.IndexAny(line, " \t")
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimSpace(line[i:])
}

func oneWord(line string) (string, error) {
	w, rest := cutWord(line)
	if rest != "" {
		return "", errors.New("one pattern per line, with no spaces in it (after the pattern, only a # comment)")
	}
	return w, nil
}

// parseLine reads one line of the file, but for strict.
func parseLine(line string) (*entry, error) {
	word, rest := cutWord(line)
	if strings.ContainsAny(line, "\r\n") || !utf8.ValidString(line) {
		return nil, errors.New("one line of text at a time")
	}
	switch strings.ToLower(word) {
	case "text":
		re, err := parseText(rest)
		if err != nil {
			return nil, err
		}
		return &entry{text: "text " + rest, re: re}, nil
	case "field":
		names := strings.FieldsFunc(rest, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' })
		if len(names) == 0 {
			return nil, errors.New("field: write the names after it, as in field patient_name mrn")
		}
		if len(names) > maxFields {
			return nil, fmt.Errorf("field takes at most %d names", maxFields)
		}
		for _, n := range names {
			if name(n) == "" || len(n) > 128 || strings.IndexFunc(n, func(c rune) bool { return !fieldChar(c) }) >= 0 {
				return nil, fmt.Errorf("field %q: a name is letters, digits, _ and -", short(n))
			}
		}
		return &entry{text: "field " + strings.Join(names, " "), fields: names}, nil
	case "addresses":
		switch strings.ToLower(rest) {
		case "":
			return &entry{text: "addresses", addrs: publicAddrs}, nil
		case "all":
			return &entry{text: "addresses all", addrs: allAddrs}, nil
		}
		return nil, fmt.Errorf("addresses %q: write addresses for the public ones, or addresses all", short(rest))
	case "files":
		if rest != "" {
			return nil, fmt.Errorf("files %q: files stands alone, for the names of all documents, scans and the like; for one kind of file write a pattern, such as /**/{name}.xyz", short(rest))
		}
		return &entry{text: "files", files: true}, nil
	case "names":
		if rest != "" {
			return nil, fmt.Errorf("names %q: names stands alone, for people's names in paths and text; for the values under a name write field, as in field patient_name", short(rest))
		}
		return &entry{text: "names", names: true}, nil
	case "strict":
		switch strings.ToLower(rest) {
		case "messages":
			return &entry{text: "strict messages", messages: true}, nil
		case "", "paths":
			return nil, errors.New("strict shows only the paths --routes names: write it in the file yourself. For what programs log, it is strict messages")
		}
		return nil, fmt.Errorf("strict %q: write strict for paths, or strict messages for what programs log", short(rest))
	case "words":
		words := strings.FieldsFunc(rest, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' })
		if len(words) == 0 {
			return nil, errors.New("words: write the words after it that strict messages is to show, and names isn't to hide, as in words orbitdb shards")
		}
		if len(words) > maxFields {
			return nil, fmt.Errorf("words takes at most %d words", maxFields)
		}
		for _, w := range words {
			if len(w) > maxWord || strings.IndexFunc(w, func(c rune) bool { return !fieldChar(c) || c == '_' || c == '-' }) >= 0 || strings.Trim(w, "0123456789") == "" {
				return nil, fmt.Errorf("words %q: a word is up to %d letters and digits, and not only digits", short(w), maxWord)
			}
		}
		return &entry{text: "words " + strings.Join(words, " "), words: words}, nil
	}
	p, err := oneWord(line)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(p, "/") && len(p) <= maxPattern {
		return nil, fmt.Errorf("%q: a path's pattern starts with /; the other lines start with text, field, files, names, addresses, strict or words", short(p))
	}
	ru, err := parsePattern(p)
	if err != nil {
		return nil, err
	}
	return &entry{text: p, path: ru}, nil
}

func fieldChar(c rune) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-'
}

// key is the same for lines that hide the same.
func (en *entry) key() string {
	switch {
	case en.path != nil:
		return en.path.key()
	case en.re != nil:
		return "text " + en.re.re.String()
	case en.addrs != noAddrs:
		return en.text
	case en.files:
		return en.text + " " + filenames.Version
	case en.names:
		return en.text + " " + people.Version()
	case en.messages:
		return en.text + " " + vocabularySum()
	}
	kind, list := "field ", en.fields
	if len(en.words) > 0 {
		kind, list = "words ", en.words
	}
	names := make([]string, len(list))
	for i, n := range list {
		names[i] = name(n)
	}
	slices.Sort(names)
	return kind + strings.Join(slices.Compact(names), " ")
}

func (en *entry) shown() string {
	switch {
	case en.path != nil:
		l := en.path.label()
		switch s := l.String(); en.path.query {
		case "":
			return s
		case "*":
			return s + "?" + Hidden
		default:
			return s + "?" + strings.ReplaceAll(en.path.query, ",", "="+Hidden+"&") + "=" + Hidden
		}
	case en.addrs != noAddrs:
		return "ip-7f3a9c21b04d"
	case en.files:
		return "/documents/" + Hidden + ".pdf"
	case en.names:
		return "/clinics/" + Hidden + "/scans"
	case en.re != nil:
		return Hidden
	case en.messages:
		return "Error: order " + Hidden + " not found"
	case len(en.words) > 0:
		return strings.Join(en.words, " ")
	}
	return en.fields[0] + ": " + Hidden
}

// ---- what is hidden -----------------------------------------------------

// Loose is whether there is text to hide that is in no path; Addresses,
// whether addresses are.
func (r *Rules) Loose() bool {
	return r != nil && (len(r.texts) > 0 || len(r.fields) > 0 || r.files || r.names || r.addrs != noAddrs)
}

// InText is whether anything is hidden that is in no path.
func (r *Rules) InText() bool { return r.Loose() || r != nil && r.Messages }

func (r *Rules) Addresses() bool { return r != nil && r.addrs != noAddrs }

// WithLabels is r writing addresses as label does, with the key that id
// tells from others.
func (r *Rules) WithLabels(label func(netip.Addr) string, id string) *Rules {
	if !r.Addresses() {
		return r
	}
	c := *r
	c.label, c.key = label, id
	c.sum = c.signature()
	return &c
}

// Named says whether the values under a column's or a field's name are
// hidden.
func (r *Rules) Named(n string) bool { return r != nil && len(r.fields) > 0 && r.fields[name(n)] }

// named is Named for a name as a request has it: patient[name],
// patient.name.
func (r *Rules) named(n string) bool {
	if len(r.fields) == 0 {
		return false
	}
	if r.fields[name(n)] {
		return true
	}
	if !strings.ContainsAny(n, ".[") {
		return false
	}
	for _, p := range strings.FieldsFunc(n, func(c rune) bool { return c == '.' || c == '[' || c == ']' }) {
		if p = name(p); p != "" && r.fields[p] {
			return true
		}
	}
	return false
}

// Public is whether an address is one the internet knows its holder by,
// rather than one inside a network.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a) && a != broadcast
}

var (
	shared    = netip.MustParsePrefix("100.64.0.0/10") // carriers', and EKS pods'
	broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// addresses writes the labels of the addresses in v.
func (r *Rules) addresses(v string, agent bool) string {
	if r.addrs == noAddrs {
		return v
	}
	return redact.Addresses(v, agent, func(a netip.Addr) (string, bool) {
		if r.addrs != allAddrs && !Public(a) {
			return "", false
		}
		if b := a.Unmap(); b.Is4() && b.As4() == [4]byte{b.As4()[0]} {
			return "", false // a version, Chrome/120.0.0.0: no host has it
		}
		if r.label == nil {
			return Hidden, true
		}
		return r.label(a), true
	})
}

// spans are the parts of s the rule hides, in order.
func (t *textRule) spans(s string) [][2]int {
	var out [][2]int
	for _, m := range t.re.FindAllStringSubmatchIndex(s, -1) {
		some := false
		for i := 2; i < len(m); i += 2 {
			if m[i] >= 0 && m[i+1] > m[i] {
				out, some = append(out, [2]int{m[i], m[i+1]}), true
			}
		}
		if !some && m[1] > m[0] {
			out = append(out, [2]int{m[0], m[1]})
		}
	}
	return out
}

// hide writes {hidden} over them. A part that touches a {hidden} there
// already takes all of it.
func (t *textRule) hide(s string) string {
	spans := t.spans(s)
	if len(spans) == 0 {
		return s
	}
	for i := 0; ; {
		j := strings.Index(s[i:], Hidden)
		if j < 0 {
			break
		}
		from, to := i+j, i+j+len(Hidden)
		for k := range spans {
			if sp := &spans[k]; sp[0] < to && sp[1] > from {
				sp[0], sp[1] = min(sp[0], from), max(sp[1], to)
			}
		}
		i = to
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var b strings.Builder
	done := 0
	for i := 0; i < len(spans); {
		from, to := spans[i][0], spans[i][1]
		for i++; i < len(spans) && spans[i][0] <= to; i++ {
			to = max(to, spans[i][1])
		}
		b.WriteString(s[done:from])
		b.WriteString(Hidden)
		done = to
	}
	b.WriteString(s[done:])
	return b.String()
}

// crosses is whether a rule matches from before at in pair, a name and its
// value as they are written, into the value: "mrn":123 with mrn\W+(\d+).
func (r *Rules) crosses(pair string, at int) bool {
	for _, t := range r.texts {
		for _, m := range t.re.FindAllStringSubmatchIndex(pair, -1) {
			if m[0] >= at || m[1] <= at {
				continue
			}
			some, in := false, false
			for i := 2; i < len(m); i += 2 {
				if m[i] >= 0 && m[i+1] > m[i] {
					some, in = true, in || m[i+1] > at
				}
			}
			if in || !some {
				return true
			}
		}
	}
	return false
}

// hideFile is what a file's name reads as.
func hideFile(f filenames.File) string { return f.As(Hidden) }

// words1 hides what the rules do in text as it is, with nothing decoded.
func (r *Rules) words1(s string, agent bool) string {
	if r.files {
		s = filenames.Text(s, hideFile)
	}
	if r.names {
		s = r.people().Text(s, Hidden, agent)
	}
	return r.words0(s, agent)
}

// people finds people's names, but for the file's own words.
func (r *Rules) people() people.Lists { return people.Lists{Own: r.own} }

// words0 is words1 for all but the names of files and of people.
func (r *Rules) words0(s string, agent bool) string {
	if len(r.fields) > 0 {
		s = r.named1(s)
	}
	for _, t := range r.texts {
		s = t.hide(s)
	}
	return r.addresses(s, agent)
}

// maxDeep is how many texts within texts are looked into: JSON in a
// string in JSON.
const maxDeep = 4

// loose hides what is to be hidden in free text, whatever is in it.
func (r *Rules) loose(s string, agent bool, deep int) string {
	if s == "" || s == Hidden {
		return s
	}
	if t := strings.TrimSpace(s); len(t) > 1 && (t[0] == '{' || t[0] == '[') && deep < maxDeep && json.Valid([]byte(t)) {
		return r.data(s, deep)
	}
	if deep < maxDeep && (strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0) {
		s = r.encoded(s, agent)
	}
	return r.words1(s, agent)
}

// encoded hides in the words of s that are percent-encoded or escaped
// what is to be hidden in them once they aren't.
func (r *Rules) encoded(s string, agent bool) string {
	var b strings.Builder
	done, from, enc := 0, 0, false
	flush := func(to int) {
		if enc {
			w := s[from:to]
			if d, whole := decode(w); !whole {
				b.WriteString(s[done:from])
				b.WriteString(Hidden)
				done = to
			} else if d != w {
				m := d
				if i := strings.IndexByte(d, '/'); i >= 0 {
					p := d[i:]
					if r.files {
						p = filenames.Path(p, hideFile)
					}
					if r.names {
						p = r.people().Path(p, Hidden)
					}
					m = d[:i] + p
				}
				if m = r.words1(m, agent); m != d {
					b.WriteString(s[done:from])
					b.WriteString(printable(m))
					done = to
				}
			}
		}
		enc = false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%' || c == '\\':
			enc = true
		case c <= ' ' || c == '"' || c == '<' || c == '>' || c == '&' || c == '?':
			flush(i)
			from = i + 1
		}
	}
	flush(len(s))
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

// ---- names and values in text -------------------------------------------

// named1 hides the values in text under a name that is to be: mrn=123,
// "patient": "Jane Doe", Patient name: Jane Doe.
func (r *Rules) named1(s string) string {
	var b strings.Builder
	done := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '=' && s[i] != ':' {
			continue
		}
		start, ok := r.nameBefore(s, i)
		if !ok {
			continue
		}
		v := i + 1
		if v < len(s) && (s[v] == '>' || s[i] == ':' && s[v] == '=') { // => and :=
			v++
		}
		for v < len(s) && (s[v] == ' ' || s[v] == '\t') {
			v++
		}
		inURL := s[i] == '=' && start > 0 && (s[start-1] == '?' || s[start-1] == '&')
		from, to := valueAt(s, v, inURL)
		if to <= from {
			continue
		}
		if t := s[from:to]; t != Hidden && t != "null" && t != "-" {
			b.WriteString(s[done:from])
			b.WriteString(Hidden)
			done = to
		}
		i = to - 1
	}
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

// nameBefore is whether the name before the = or : at i is one whose value
// is hidden, and where it starts. A name can be of up to four words.
func (r *Rules) nameBefore(s string, i int) (int, bool) {
	end := i
	for n := 0; end > 0 && n < 6 && strings.IndexByte(` "'\]`, s[end-1]) >= 0; n++ {
		end--
	}
	at := end
	for words := 0; words < 4; words++ {
		j := at
		for j > 0 && (fieldChar(rune(s[j-1])) || s[j-1] == '.' || s[j-1] == '[' || s[j-1] == ']') && end-j < 128 {
			j--
		}
		if j == at {
			return 0, false
		}
		if r.named(s[j:end]) {
			return j, true
		}
		if j == 0 || s[j-1] != ' ' {
			return 0, false
		}
		at = j - 1
	}
	return 0, false
}

// nextName is where another name and its value start, after a space.
var nextName = regexp.MustCompile(`^\s+["'\\]*[A-Za-z_][\w.-]*["'\\]*\s?(?:=|:[^/])`)

// valueAt is the value that starts at i: what is in the quotes or
// brackets there, or up to what ends one. When nothing does, it is all
// the rest.
func valueAt(s string, i int, inURL bool) (from, to int) {
	if i >= len(s) {
		return i, i
	}
	q := i
	for q < len(s) && s[q] == '\\' {
		q++
	}
	if q < len(s) && (s[q] == '"' || s[q] == '\'' || s[q] == '`') {
		mark := s[i : q+1]
		from = q + 1
		for j := from; j < len(s); j++ {
			if s[j] == '\\' && !strings.HasPrefix(s[j:], mark) {
				j++
				continue
			}
			if strings.HasPrefix(s[j:], mark) {
				return from, j
			}
		}
		return from, len(s)
	}
	if c := strings.IndexByte("{[(", s[i]); c >= 0 && !strings.HasPrefix(s[i:], Hidden) {
		open, shut := "{[("[c], "}])"[c]
		n := 0
		for j := i; j < len(s); j++ {
			switch s[j] {
			case open:
				n++
			case shut:
				if n--; n == 0 {
					return i, j + 1
				}
			}
		}
		return i, len(s)
	}
	for j := i; j < len(s); j++ {
		if strings.HasPrefix(s[j:], Hidden) {
			j += len(Hidden) - 1
			continue
		}
		switch c := s[j]; {
		case strings.IndexByte(",;&|\n\r\t)]}\"<>", c) >= 0:
			return i, j
		case c == ' ' && (inURL || nextName.MatchString(s[j:min(len(s), j+140)])):
			return i, j
		}
	}
	return i, len(s)
}

// ---- JSON ---------------------------------------------------------------

// data hides what is to be hidden in JSON, which stays JSON: the values
// under a name, and what is in its strings and numbers. Text that isn't
// JSON is hidden whole.
func (r *Rules) data(v string, deep int) string {
	if !json.Valid([]byte(v)) {
		return hiddenJSON
	}
	var b strings.Builder
	done := 0
	put := func(from, to int, s string) {
		b.WriteString(v[done:from])
		b.WriteString(s)
		done = to
	}
	quoted := func(s string) string {
		q, err := json.Marshal(s)
		if err != nil {
			return hiddenJSON
		}
		return string(q)
	}
	keyAt := -1 // where the name of the value that is next starts
	for i := 0; i < len(v); {
		switch c := v[i]; {
		case c == '"':
			end := stringEnd(v, i)
			var s string
			if json.Unmarshal([]byte(v[i:end]), &s) != nil {
				return hiddenJSON
			}
			next := end
			for next < len(v) && strings.IndexByte(" \t\r\n", v[next]) >= 0 {
				next++
			}
			if next < len(v) && v[next] == ':' {
				if m := r.words1(s, false); m != s {
					put(i, end, quoted(m))
				}
				if r.named(s) {
					from := next + 1
					for strings.IndexByte(" \t\r\n", v[from]) >= 0 {
						from++
					}
					to := valueEnd(v, from)
					if t := v[from:to]; t != "null" && t != `""` && t != hiddenJSON {
						put(from, to, hiddenJSON)
					}
					i, keyAt = to, -1
					continue
				}
				keyAt, i = i, next+1
				continue
			}
			switch m := r.loose(s, false, deep+1); {
			case keyAt >= 0 && s != Hidden && r.crosses(v[keyAt:end], i-keyAt+1):
				put(i, end, hiddenJSON)
			case m != s:
				put(i, end, quoted(m))
			}
			i, keyAt = end, -1
		case c == '-' || c >= '0' && c <= '9':
			end := valueEnd(v, i)
			n := v[i:end]
			hide := keyAt >= 0 && r.crosses(v[keyAt:end], i-keyAt)
			for _, t := range r.texts {
				hide = hide || len(t.spans(n)) > 0
			}
			if hide {
				put(i, end, hiddenJSON)
			}
			i, keyAt = end, -1
		case c == '{' || c == '[':
			i, keyAt = i+1, -1
		default:
			i++
		}
	}
	if done == 0 {
		return v
	}
	b.WriteString(v[done:])
	return b.String()
}

// stringEnd is after the string that starts at i, in JSON that is valid.
func stringEnd(v string, i int) int {
	for i++; i < len(v) && v[i] != '"'; i++ {
		if v[i] == '\\' {
			i++
		}
	}
	return min(i+1, len(v))
}

// valueEnd is after the value that starts at i, in JSON that is valid.
func valueEnd(v string, i int) int {
	depth := 0
	for i < len(v) {
		switch c := v[i]; c {
		case '"':
			if i = stringEnd(v, i); depth == 0 {
				return i
			}
			continue
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i
			}
			if depth--; depth == 0 {
				return i + 1
			}
		case ',', ' ', '\t', '\r', '\n':
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return i
}

// ---- URLs ---------------------------------------------------------------

// loosePart hides what is to be hidden in a part of a URL, as it is once
// decoded.
func (r *Rules) loosePart(s string, query bool) string {
	if !r.Loose() || s == "" || s == Hidden {
		return s
	}
	in := s
	if query {
		in = strings.ReplaceAll(s, "+", " ")
	}
	d, whole := decode(in)
	if !whole {
		return Hidden
	}
	m := d
	switch {
	case r.files && query:
		m = filenames.Value(d, hideFile)
	case r.files:
		m = filenames.Path(d, hideFile)
	}
	if r.names {
		if query {
			m = r.people().Value(m, Hidden)
		} else {
			m = r.people().Path(m, Hidden)
		}
		m = r.people().Text(m, Hidden, false)
	}
	if m = r.words0(m, false); m != d {
		return safe(m, query)
	}
	return s
}

// safe is decoded text as a part of a URL again.
func safe(s string, query bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' && query {
			b.WriteByte('+')
		} else if c <= ' ' || c == 0x7f || strings.IndexByte(`%?#"<>\`, c) >= 0 || query && (c == '&' || c == '+') {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// looseURL hides in a URL what is to be hidden of its text.
func (r *Rules) looseURL(v string) string {
	if v == "-" || v == Hidden {
		return v
	}
	u := split(v)
	out := u.front
	if n := schemeEnd(u.front); n > 0 {
		host := u.front[n:]
		if r.names {
			host = r.people().Text(host, Hidden, false)
		}
		out = u.front[:n] + r.words0(host, false)
	}
	out += r.loosePart(u.path, false)
	if u.hasQuery {
		out += "?" + r.looseQuery(u.query)
	}
	if u.hasFrag {
		out += "#" + r.looseQuery(u.frag)
	}
	for _, t := range r.texts { // and what is in more than one part of it
		out = t.hide(out)
	}
	return out
}

// looseQuery is looseURL for a query string.
func (r *Rules) looseQuery(q string) string {
	if q == "" || q == Hidden || q == "-" {
		return q
	}
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			parts[i] = r.loosePart(p, true)
			continue
		}
		dk, _ := decode(strings.ReplaceAll(k, "+", " "))
		dv, _ := decode(strings.ReplaceAll(v, "+", " "))
		if v != "" && (r.named(dk) || r.crosses(dk+"="+dv, len(dk)+1)) {
			v = Hidden
		} else {
			v = r.loosePart(v, true)
		}
		parts[i] = r.loosePart(k, true) + "=" + v
	}
	q = strings.Join(parts, "&")
	for _, t := range r.texts {
		q = t.hide(q)
	}
	return q
}

// queryFor is what of the query string of a request to path is hidden:
// "*", the names of parameters, or "".
func (r *Rules) queryFor(path string) string {
	if len(r.queries) == 0 {
		return ""
	}
	pp := parsePath(path)
	if pp.broken {
		return "*"
	}
	var names []string
	for _, ru := range r.queries {
		ok := ru.every
		for i := 0; i < len(pp.low) && !ok; i++ {
			if i > 0 && !ru.deep && !pp.loose {
				break
			}
			_, ok = ru.match(pp.low[i:])
		}
		if !ok {
			continue
		}
		if ru.query == "*" {
			return "*"
		}
		names = append(names, ru.query)
	}
	return strings.Join(names, ",")
}

// hideQuery hides what of a query string queryFor says.
func hideQuery(q, what string) string {
	if q == "" || q == "-" || what == "" {
		return q
	}
	if what == "*" {
		return Hidden
	}
	names := strings.Split(what, ",")
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, v, _ := strings.Cut(p, "=")
		d, whole := decode(strings.ReplaceAll(k, "+", " "))
		if !whole {
			return Hidden
		}
		hit := slices.Contains(names, name(d))
		for _, n := range strings.FieldsFunc(d, func(c rune) bool { return c == '[' || c == ']' || c == '.' || c == ';' }) {
			hit = hit || slices.Contains(names, name(n))
		}
		if hit && v != "" {
			parts[i] = k + "=" + Hidden
		}
	}
	return strings.Join(parts, "&")
}
