// Package routes groups request paths the way an app names its routes,
// such as /users/{id}/orders, from a file of patterns or an OpenAPI
// description. A path no route matches is grouped as the dashboard always
// has: numeric segments as {n} and UUIDs as {uuid}.
//
// A routes file has one pattern per line; blank lines and lines starting
// with # are skipped, and so is anything after a # that follows a space.
// In a pattern:
//
//   - a segment {name} is any one segment, such as 123 or alice;
//   - a segment with {name} in it, such as report.{format}, is a segment of
//     that shape;
//   - a segment * is any one segment, and as the last segment, the rest of
//     the path (one segment or more): /static/* matches /static/js/app.js;
//   - anything else must be the segment as it is (case matters).
//
// A trailing slash doesn't matter: /users/{id} matches /users/7/. When
// several routes match a path, the most specific wins: at each segment,
// one written out (/users/me) before one with {name} in it, then {name}
// or *, then a trailing *.
package routes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/plainfile"
)

// Limits on what a file may hold, so a mistaken file (a log, say) fails
// fast instead of filling memory.
const (
	MaxFile    = 4 << 20 // bytes
	MaxRoutes  = 10_000
	maxPattern = 1024 // bytes in one pattern
	maxWarn    = 20   // warnings kept; the rest are counted
)

// A Set is a file's routes, ready to match paths against.
type Set struct {
	root     *node
	patterns []string // as written (trailing slash dropped), in file order
	kind     string   // "routes file" or "OpenAPI description"
	warnings []string
	more     int // warnings past maxWarn
}

type node struct {
	lit   map[string]*node
	mixed []*mixedEdge
	param *node // {name} or * as a segment
	end   string
	rest  string // a trailing * here
}

// A mixedEdge is a segment with {name} in it, such as report.{format}.
type mixedEdge struct {
	shape string // the segment with each {name} as {}, telling duplicates apart
	re    *regexp.Regexp
	lits  int // characters written out: more is more specific
	next  *node
}

// Load reads a routes file or an OpenAPI description (JSON or YAML).
func Load(name string) (*Set, error) {
	b, err := plainfile.ReadFile(name, MaxFile)
	if err != nil {
		return nil, err
	}
	s, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return s, nil
}

// Parse reads routes from the contents of a routes file or an OpenAPI
// description.
func Parse(b []byte) (*Set, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not text (UTF-8)")
	}
	b = bytes.TrimPrefix(b, []byte("\uFEFF"))
	s := &Set{root: &node{}}
	var err error
	switch t := bytes.TrimSpace(b); {
	case len(t) > 0 && t[0] == '{':
		s.kind = "OpenAPI description"
		err = s.openAPIJSON(t)
	case yamlOpenAPI(b):
		s.kind = "OpenAPI description"
		err = s.openAPIYAML(b)
	default:
		s.kind = "routes file"
		err = s.lines(b)
	}
	if err != nil {
		return nil, err
	}
	if len(s.patterns) == 0 {
		return nil, fmt.Errorf("no routes in this %s", s.kind)
	}
	return s, nil
}

// lines reads a routes file: an error names the line.
func (s *Set) lines(b []byte) error {
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 1 && !strings.HasPrefix(fields[1], "#") {
			return fmt.Errorf("line %d: one pattern per line, with no spaces in it (after the pattern, only a # comment)", i+1)
		}
		dup, err := s.add(fields[0])
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		if dup != "" {
			s.warn(fmt.Sprintf("line %d: %s matches the same paths as %s, before it, and is left out", i+1, fields[0], dup))
		}
	}
	return nil
}

func (s *Set) warn(w string) {
	if len(s.warnings) < maxWarn {
		s.warnings = append(s.warnings, w)
	} else {
		s.more++
	}
}

// Warnings are what was left out of the file, and why.
func (s *Set) Warnings() []string {
	w := slices.Clone(s.warnings)
	if s.more > 0 {
		w = append(w, fmt.Sprintf("and %d more", s.more))
	}
	return w
}

// Len is how many routes there are.
func (s *Set) Len() int { return len(s.patterns) }

// Kind is what the routes were read from: a routes file or an OpenAPI
// description.
func (s *Set) Kind() string { return s.kind }

// Patterns are the routes, as written.
func (s *Set) Patterns() []string { return slices.Clone(s.patterns) }

// Signature changes when the routes do: summaries kept by route are built
// again then.
func (s *Set) Signature() string {
	if s == nil {
		return ""
	}
	p := slices.Clone(s.patterns)
	slices.Sort(p)
	h := sha256.Sum256([]byte(strings.Join(p, "\n")))
	return hex.EncodeToString(h[:12])
}

var paramName = regexp.MustCompile(`\{[^{}/]{1,128}\}`)

// add puts one pattern in the set. It returns the earlier route that
// matches the same paths, if there is one, instead of adding it again.
func (s *Set) add(p string) (dup string, err error) {
	switch {
	case len(p) > maxPattern:
		return "", fmt.Errorf("a pattern is at most %d bytes", maxPattern)
	case !strings.HasPrefix(p, "/"):
		return "", fmt.Errorf("%q: a pattern starts with /", short(p))
	case strings.ContainsAny(p, "?#"):
		return "", fmt.Errorf("%q: a pattern is a path, without ? or #: query strings are not matched", short(p))
	case strings.IndexFunc(p, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return "", fmt.Errorf("%q: a pattern has no spaces or control characters", short(p))
	}
	if len(s.patterns) >= MaxRoutes {
		return "", fmt.Errorf("at most %d routes", MaxRoutes)
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	segs := split(p)
	n := s.root
	for i, seg := range segs {
		last := i == len(segs)-1
		switch {
		case seg == "*" && last:
			if n.rest != "" {
				return n.rest, nil
			}
			n.rest = p
			s.patterns = append(s.patterns, p)
			return "", nil
		case seg == "*" || paramName.FindString(seg) == seg:
			if n.param == nil {
				n.param = &node{}
			}
			n = n.param
		case strings.ContainsAny(seg, "{}*"):
			e, err := mixed(seg)
			if err != nil {
				return "", fmt.Errorf("%q: %w", short(p), err)
			}
			found := false
			for _, m := range n.mixed {
				if m.shape == e.shape {
					n, found = m.next, true
					break
				}
			}
			if !found {
				n.mixed = append(n.mixed, e)
				// More written out first: report.{format} before {name}.{format}.
				slices.SortStableFunc(n.mixed, func(a, b *mixedEdge) int { return b.lits - a.lits })
				n = e.next
			}
		default:
			if n.lit == nil {
				n.lit = map[string]*node{}
			}
			c := n.lit[seg]
			if c == nil {
				c = &node{}
				n.lit[seg] = c
			}
			n = c
		}
	}
	if n.end != "" {
		return n.end, nil
	}
	n.end = p
	s.patterns = append(s.patterns, p)
	return "", nil
}

// mixed reads a segment with {name} in it.
func mixed(seg string) (*mixedEdge, error) {
	if strings.Contains(seg, "*") {
		return nil, errors.New("* stands for a whole segment, not part of one")
	}
	var re, shape strings.Builder
	re.WriteString(`^`)
	lits, at := 0, 0
	for _, m := range paramName.FindAllStringIndex(seg, -1) {
		lit := seg[at:m[0]]
		if strings.ContainsAny(lit, "{}") {
			return nil, errors.New("a { without its }, or a } without its {")
		}
		re.WriteString(regexp.QuoteMeta(lit) + `(?:.+?)`)
		shape.WriteString(lit + "{}")
		lits += len(lit)
		at = m[1]
	}
	lit := seg[at:]
	if strings.ContainsAny(lit, "{}") {
		return nil, errors.New("a { without its }, or a } without its {")
	}
	re.WriteString(regexp.QuoteMeta(lit) + `$`)
	shape.WriteString(lit)
	lits += len(lit)
	r, err := regexp.Compile(re.String())
	if err != nil {
		return nil, err
	}
	return &mixedEdge{shape: shape.String(), re: r, lits: lits, next: &node{}}, nil
}

// split is a path's segments: none for "/".
func split(p string) []string {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func short(s string) string {
	if utf8.RuneCountInString(s) > 80 {
		return string([]rune(s)[:79]) + "…"
	}
	return s
}

// Match is the route path belongs to, if any.
func (s *Set) Match(path string) (string, bool) {
	if s == nil || !strings.HasPrefix(path, "/") {
		return "", false
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	r := s.root.match(split(path))
	return r, r != ""
}

// match walks the segments, most specific first. A node is reached by one
// way only, so each is visited at most once.
func (n *node) match(segs []string) string {
	if len(segs) == 0 {
		return n.end
	}
	seg, more := segs[0], segs[1:]
	if c := n.lit[seg]; c != nil {
		if r := c.match(more); r != "" {
			return r
		}
	}
	if seg == "" {
		return ""
	}
	for _, m := range n.mixed {
		if m.re.MatchString(seg) {
			if r := m.next.match(more); r != "" {
				return r
			}
		}
	}
	if n.param != nil {
		if r := n.param.match(more); r != "" {
			return r
		}
	}
	return n.rest
}

// Group is path as the dashboard groups it: its route, or with none,
// Fold's {n} and {uuid}. A nil Set has no routes.
func (s *Set) Group(path string) string {
	if r, ok := s.Match(path); ok {
		return r
	}
	return Fold(path)
}

// Fold groups a path as the dashboard's SQL does without routes, to the
// character: a UUID segment as {uuid}, then a numeric one as {n}. It
// follows that SQL's regexp_replace passes, which don't overlap: a match
// takes the / after it, so of two UUID segments in a row only the first is
// replaced (and digits get two passes, which reach them all).
func Fold(path string) string {
	parts := strings.Split(path, "/")
	pass(parts, isUUID, "{uuid}")
	pass(parts, isDigits, "{n}")
	pass(parts, isDigits, "{n}")
	return strings.Join(parts, "/")
}

// pass replaces the segments ok matches, as one regexp_replace(..., 'g')
// of '/X(/|$)' does. parts[0], before the first /, is never one.
func pass(parts []string, ok func(string) bool, with string) {
	taken := true // the / before parts[i] was taken by the match before
	for i, p := range parts {
		if i > 0 && !taken && ok(p) {
			parts[i] = with
			taken = i < len(parts)-1
			continue
		}
		taken = false
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// addAPI adds an OpenAPI path under each base path: one that doesn't fit
// is left out with a warning.
func (s *Set) addAPI(bases []string, p string) error {
	for _, b := range bases {
		full := b + p
		if b != "" && p == "/" {
			full = b
		}
		if _, err := s.add(full); err != nil {
			if len(s.patterns) >= MaxRoutes {
				return err
			}
			s.warn(err.Error())
		}
	}
	return nil
}

// basePaths are the paths of an OpenAPI description's servers (or a
// Swagger 2 basePath): its paths are under them. A server URL's variables
// stand for any segment there, as {name} does in a route.
func basePaths(urls []string) []string {
	var out []string
	for _, u := range urls {
		u = strings.TrimSpace(u)
		p := u
		if i := strings.Index(u, "://"); i >= 0 {
			// The host may be a {variable}: only the path matters here.
			rest := u[i+3:]
			j := strings.IndexByte(rest, '/')
			if j < 0 {
				p = ""
			} else {
				p = rest[j:]
			}
		}
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
		if !strings.HasPrefix(p, "/") {
			p = ""
		}
		p = strings.TrimRight(p, "/")
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

// openAPIJSON reads an OpenAPI (or Swagger 2) description in JSON.
func (s *Set) openAPIJSON(b []byte) error {
	var doc struct {
		OpenAPI  string `json:"openapi"`
		Swagger  string `json:"swagger"`
		BasePath string `json:"basePath"`
		Servers  []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("not an OpenAPI description, nor a routes file: %w", err)
	}
	if doc.OpenAPI == "" && doc.Swagger == "" {
		return errors.New(`not an OpenAPI description (no "openapi" or "swagger" field), nor a routes file`)
	}
	var urls []string
	for _, sv := range doc.Servers {
		urls = append(urls, sv.URL)
	}
	if doc.BasePath != "" {
		urls = append(urls, doc.BasePath)
	}
	bases := basePaths(urls)
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		if strings.HasPrefix(p, "/") { // not x- extensions
			paths = append(paths, p)
		}
	}
	slices.Sort(paths) // the same routes, in the same order, every time
	for _, p := range paths {
		if err := s.addAPI(bases, p); err != nil {
			return err
		}
	}
	return nil
}

// yamlOpenAPI says whether b looks like an OpenAPI description in YAML:
// an openapi: or swagger: key at the top level.
func yamlOpenAPI(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "openapi:") || strings.HasPrefix(line, "swagger:") {
			return true
		}
	}
	return false
}

// yamlKey is a mapping key on a line of its own block, quoted or not.
var yamlKey = regexp.MustCompile(`^( +)(?:'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"|([^\s'"#][^#]*?))\s*:(?:\s|$)`)

// openAPIYAML reads the parts of an OpenAPI description in YAML that hold
// routes: the keys of its top-level paths, and its servers' URLs (or
// basePath). Only those are read, so this is no general YAML reader: the
// block style the tools write is, flow style ({...}) at the top is not.
func (s *Set) openAPIYAML(b []byte) error {
	var urls, paths []string
	section, indent := "", 0
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '-' {
			// A top-level key.
			key, val, _ := strings.Cut(line, ":")
			section, indent = strings.TrimSpace(key), 0
			if section == "basePath" {
				urls = append(urls, yamlScalar(val))
			}
			if section == "paths" && strings.HasPrefix(strings.TrimSpace(val), "{") {
				return errors.New("paths: {...} (flow style) can't be read here; write the description in block style, or as JSON")
			}
			continue
		}
		switch section {
		case "paths":
			m := yamlKey.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if indent == 0 {
				indent = len(m[1])
			}
			if len(m[1]) != indent {
				continue // inside a path item
			}
			key := m[4]
			switch {
			case m[2] != "":
				key = strings.ReplaceAll(m[2], "''", "'")
			case m[3] != "":
				if u, err := unquoteJSON(m[3]); err == nil {
					key = u
				}
			}
			if strings.HasPrefix(key, "/") {
				paths = append(paths, key)
			}
		case "servers":
			if v, ok := strings.CutPrefix(strings.TrimLeft(trim, "- "), "url:"); ok {
				urls = append(urls, yamlScalar(v))
			}
		}
	}
	bases := basePaths(urls)
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		if err := s.addAPI(bases, p); err != nil {
			return err
		}
	}
	return nil
}

// yamlScalar is a plain or quoted scalar's value.
func yamlScalar(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'") && len(v) >= 2:
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'")
	case strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) && len(v) >= 2:
		if u, err := unquoteJSON(v[1 : len(v)-1]); err == nil {
			return u
		}
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

func unquoteJSON(s string) (string, error) {
	var out string
	err := json.Unmarshal([]byte(`"`+s+`"`), &out)
	return out, err
}
