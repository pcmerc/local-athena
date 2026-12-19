// Package useragent tells what sent a request from its User-Agent header:
// the browser, app, bot or tool and its version, the operating system and
// the device, and what kind of client that is (a browser, a phone, a bot,
// a script). It needs no network: the rules are ua-parser's
// (https://github.com/ua-parser/uap-core, Apache License 2.0), bundled as
// regexes.yaml, unchanged, with their licence in LICENSE-uap-core.
package useragent

import (
	_ "embed"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode/utf8"
)

// RulesVersion is the uap-core release regexes.yaml comes from.
const RulesVersion = "uap-core v0.18.0"

//go:embed regexes.yaml
var rulesYAML string

// UA is what a User-Agent header says.
type UA struct {
	Family  string // Chrome, Googlebot, curl…; "Other" if not known
	Version string // the family's version, such as 120.0.6099
	OS      string // Windows, Mac OS X, iOS, Android…; "Other" if not known
	Device  string // iPhone, Spider (bots), Mac…; "Other" if not known
	Brand   string // Apple, Samsung…; "" if not known
	Model   string
	Kind    string // one of Kinds
}

// Kinds are what kind of client sent a request.
var Kinds = []string{"browser", "mobile", "bot", "script", "other", "none"}

// KindDocs says what each of Kinds means.
var KindDocs = map[string]string{
	"browser": "a browser (or an app that names itself) on a desktop or laptop",
	"mobile":  "a browser or app on a phone or tablet",
	"bot":     "a crawler, monitor or other bot that says it is one",
	"script":  "an HTTP library, command-line tool or scanner: curl, python-requests, Go, Java, the AWS SDKs, sqlmap, Nuclei…",
	"other":   "a user agent the rules don't know",
	"none":    "no user agent at all (empty or -)",
}

type rule struct {
	re   *regexp.Regexp
	repl [5]string // what each part becomes; $1-$9 are the regex's groups
	// need is text of which every match contains at least one piece, in
	// lower case, if that is known: a header that holds none of it, in any
	// case, is not tried against re, which is far slower than looking.
	// needIDs is the same as numbers in the matcher.
	need    []string
	needIDs []int32
}

type rules struct {
	ua, os, device []rule
	m              *matcher
}

var (
	loadOnce sync.Once
	loaded   *rules
	loadErr  error
)

// load compiles the rules, once: about 1,200 regular expressions.
func load() (*rules, error) {
	loadOnce.Do(func() { loaded, loadErr = parseRules(rulesYAML) })
	return loaded, loadErr
}

// The parts each list's entries fill, and the default for each: a group.
var parts = map[string]struct {
	keys     []string
	defaults []string
}{
	"user_agent_parsers": {[]string{"family_replacement", "v1_replacement", "v2_replacement", "v3_replacement"}, []string{"$1", "$2", "$3", "$4"}},
	"os_parsers":         {[]string{"os_replacement", "os_v1_replacement", "os_v2_replacement", "os_v3_replacement", "os_v4_replacement"}, []string{"$1", "$2", "$3", "$4", "$5"}},
	"device_parsers":     {[]string{"device_replacement", "brand_replacement", "model_replacement"}, []string{"$1", "", "$1"}},
}

// parseRules reads regexes.yaml. It reads only the YAML that file uses: three
// lists of entries whose values are single-quoted strings. Anything else is
// an error, so a new release that uses more of YAML fails the tests rather
// than being read wrong.
func parseRules(src string) (*rules, error) {
	out := &rules{}
	var list *[]rule
	var keys, defaults []string
	var entry map[string]string
	flush := func(line int) error {
		if entry == nil {
			return nil
		}
		expr, ok := entry["regex"]
		if !ok {
			return fmt.Errorf("regexes.yaml:%d: an entry without a regex", line)
		}
		switch f := entry["regex_flag"]; f {
		case "":
		case "i":
			expr = "(?i)" + expr
		default:
			return fmt.Errorf("regexes.yaml:%d: regex_flag %q", line, f)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("regexes.yaml:%d: %w", line, err)
		}
		r := rule{re: re}
		if tree, err := syntax.Parse(expr, syntax.Perl); err == nil {
			r.need = required(tree)
		}
		for i, k := range keys {
			r.repl[i] = defaults[i]
			if v, ok := entry[k]; ok {
				r.repl[i] = v
			}
		}
		for k := range entry {
			if k != "regex" && k != "regex_flag" && !contains(keys, k) {
				return fmt.Errorf("regexes.yaml:%d: unknown key %q", line, k)
			}
		}
		*list = append(*list, r)
		entry = nil
		return nil
	}
	for n, line := range strings.Split(src, "\n") {
		n++
		// A Windows checkout may have turned the file's line ends into CRLF.
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case !strings.HasPrefix(line, " ") && strings.HasSuffix(line, ":"):
			if err := flush(n); err != nil {
				return nil, err
			}
			name := strings.TrimSuffix(line, ":")
			p, ok := parts[name]
			if !ok {
				return nil, fmt.Errorf("regexes.yaml:%d: unknown list %q", n, name)
			}
			list = map[string]*[]rule{"user_agent_parsers": &out.ua, "os_parsers": &out.os, "device_parsers": &out.device}[name]
			keys, defaults = p.keys, p.defaults
		case strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "    "):
			if list == nil {
				return nil, fmt.Errorf("regexes.yaml:%d: an entry outside a list", n)
			}
			if strings.HasPrefix(line, "  - ") {
				if err := flush(n); err != nil {
					return nil, err
				}
				entry = map[string]string{}
			} else if entry == nil {
				return nil, fmt.Errorf("regexes.yaml:%d: a key outside an entry", n)
			}
			k, v, ok := strings.Cut(trimmed[strings.IndexFunc(trimmed, func(r rune) bool { return r != '-' && r != ' ' }):], ": ")
			if !ok {
				return nil, fmt.Errorf("regexes.yaml:%d: not key: 'value'", n)
			}
			s, err := singleQuoted(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("regexes.yaml:%d: %w", n, err)
			}
			if _, dup := entry[k]; dup {
				return nil, fmt.Errorf("regexes.yaml:%d: %s twice", n, k)
			}
			entry[k] = s
		default:
			return nil, fmt.Errorf("regexes.yaml:%d: unexpected line", n)
		}
	}
	if err := flush(0); err != nil {
		return nil, err
	}
	if len(out.ua) == 0 || len(out.os) == 0 || len(out.device) == 0 {
		return nil, fmt.Errorf("regexes.yaml: a list is missing")
	}
	ids := map[string]int32{}
	var all []string
	for _, l := range [][]rule{out.ua, out.os, out.device} {
		for i := range l {
			for _, p := range l[i].need {
				id, ok := ids[p]
				if !ok {
					id = int32(len(all))
					ids[p] = id
					all = append(all, p)
				}
				l[i].needIDs = append(l[i].needIDs, id)
			}
		}
	}
	out.m = newMatcher(all)
	return out, nil
}

// singleQuoted is the text of a YAML single-quoted scalar, in which two
// single quotes stand for one and nothing else is special.
func singleQuoted(v string) (string, error) {
	if len(v) < 2 || v[0] != '\'' || v[len(v)-1] != '\'' {
		return "", fmt.Errorf("value %s is not single-quoted", v)
	}
	inner := v[1 : len(v)-1]
	if strings.ReplaceAll(inner, "''", "") != strings.ReplaceAll(inner, "'", "") {
		return "", fmt.Errorf("value %s has a lone quote", v)
	}
	return strings.ReplaceAll(inner, "''", "'"), nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// expand fills $1-$9 in tmpl from match m of s, as ua-parser does, and
// trims the result.
func expand(tmpl, s string, m []int) string {
	if !strings.Contains(tmpl, "$") {
		return strings.TrimSpace(tmpl)
	}
	var b strings.Builder
	for i := 0; i < len(tmpl); i++ {
		if c := tmpl[i]; c == '$' && i+1 < len(tmpl) && tmpl[i+1] >= '1' && tmpl[i+1] <= '9' {
			if g := int(tmpl[i+1] - '0'); 2*g+1 < len(m) && m[2*g] >= 0 {
				b.WriteString(s[m[2*g]:m[2*g+1]])
			}
			i++
			continue
		}
		b.WriteByte(tmpl[i])
	}
	return strings.TrimSpace(b.String())
}

// maxNeed bounds the pieces of text looked for before trying a rule.
const maxNeed = 400

// pieces is what required works out for part of a regular expression:
// text of which every match holds one piece (lower case). With exact, a
// match is one of the pieces and nothing else, so pieces next to each
// other can be joined. nil set: can't be told.
type pieces struct {
	set   []string
	exact bool
}

// required is the text of which every match of re holds a piece, in
// lower case, or nil. Case is ignored: the test it feeds may let through
// a header the rule then doesn't match, never the reverse.
func required(re *syntax.Regexp) []string {
	p := analyse(re)
	if len(p.set) == 0 || shortest(p.set) == 0 {
		return nil
	}
	return p.set
}

func analyse(re *syntax.Regexp) pieces {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return pieces{} // only ASCII: see first
			}
		}
		return pieces{[]string{strings.ToLower(string(re.Rune))}, true}
	case syntax.OpCharClass:
		// A few ASCII characters, such as [Ss] or [;:].
		seen := map[string]bool{}
		var set []string
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if hi >= utf8.RuneSelf || hi-lo > 8 {
				return pieces{}
			}
			for r := lo; r <= hi; r++ {
				if c := strings.ToLower(string(r)); !seen[c] {
					seen[c] = true
					set = append(set, c)
				}
			}
			if len(set) > 8 {
				return pieces{}
			}
		}
		return pieces{set, true}
	case syntax.OpCapture:
		return analyse(re.Sub[0])
	case syntax.OpPlus:
		return pieces{analyse(re.Sub[0]).set, false}
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return pieces{analyse(re.Sub[0]).set, false}
		}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return pieces{[]string{""}, true} // matches no text
	case syntax.OpConcat:
		// Runs of exact parts joined, and the other parts: the most telling
		// set (the longest shortest piece, then the fewest pieces).
		var best []string
		consider := func(set []string) {
			if set != nil && (best == nil || shortest(set) > shortest(best) || shortest(set) == shortest(best) && len(set) < len(best)) {
				best = set
			}
		}
		run, inRun, allExact := []string{""}, false, true
		for _, sub := range re.Sub {
			p := analyse(sub)
			if p.exact {
				if run = join(run, p.set); run == nil {
					run, inRun, allExact = []string{""}, false, false
					continue
				}
				inRun = true
				continue
			}
			allExact = false
			if inRun {
				consider(run)
			}
			run, inRun = []string{""}, false
			consider(p.set)
		}
		if allExact {
			return pieces{run, true}
		}
		if inRun {
			consider(run)
		}
		return pieces{best, false}
	case syntax.OpAlternate:
		var all []string
		exact := true
		for _, sub := range re.Sub {
			p := analyse(sub)
			if p.set == nil || len(all)+len(p.set) > maxNeed {
				return pieces{} // a branch that may match anything, or too many
			}
			all = append(all, p.set...)
			exact = exact && p.exact
		}
		return pieces{all, exact}
	}
	return pieces{}
}

// join is every piece of a followed by one of b, or nil past maxNeed.
func join(a, b []string) []string {
	if len(a)*len(b) > maxNeed {
		return nil
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

func shortest(set []string) int {
	n := -1
	for _, x := range set {
		if n < 0 || len(x) < n {
			n = len(x)
		}
	}
	return n
}

// mayMatch reports whether a piece of r's is present.
func (r *rule) mayMatch(present []bool) bool {
	for _, id := range r.needIDs {
		if present[id] {
			return true
		}
	}
	return false
}

// first is the parts the first rule in rs that matches s fills, or nil.
// present marks the pieces s holds (see matcher), or is nil to try every
// rule (s is not all ASCII, where case folding goes beyond ASCII).
func first(rs []rule, s string, n int, present []bool) []string {
	for i := range rs {
		r := &rs[i]
		if present != nil && r.needIDs != nil && !r.mayMatch(present) {
			continue
		}
		if m := r.re.FindStringSubmatchIndex(s); m != nil {
			out := make([]string, n)
			for i := range out {
				out[i] = expand(r.repl[i], s, m)
			}
			return out
		}
	}
	return nil
}

// MaxLen is the longest header read: past it, the rest is left out.
const MaxLen = 2048

// Parse says what the User-Agent header ua is. Results are kept: a log
// has far fewer user agents than requests.
func Parse(ua string) (UA, error) {
	if len(ua) > MaxLen {
		ua = ua[:MaxLen]
	}
	if u, ok := cache.get(ua); ok {
		return u, nil
	}
	rs, err := load()
	if err != nil {
		return UA{}, err
	}
	u := parse(rs, ua)
	cache.put(ua, u)
	return u, nil
}

func parse(rs *rules, ua string) UA {
	u := UA{Family: "Other", OS: "Other", Device: "Other"}
	s := strings.TrimSpace(ua)
	if s == "" || s == "-" {
		u.Kind = "none"
		return u
	}
	var present []bool
	if isASCII(s) {
		present = make([]bool, rs.m.pieces)
		rs.m.find(strings.ToLower(s), present)
	}
	if p := first(rs.ua, s, 4, present); p != nil && p[0] != "" {
		u.Family = p[0]
		u.Version = joinVersion(p[1:])
	}
	if p := first(rs.os, s, 1, present); p != nil && p[0] != "" {
		u.OS = p[0]
	}
	if p := first(rs.device, s, 3, present); p != nil && p[0] != "" {
		u.Device, u.Brand, u.Model = p[0], p[1], p[2]
	}
	u.Kind = kind(u, s)
	return u
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func joinVersion(vs []string) string {
	var out []string
	for _, v := range vs {
		if v == "" {
			break
		}
		out = append(out, v)
	}
	return strings.Join(out, ".")
}
