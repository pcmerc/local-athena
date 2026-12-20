package routes

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Suggesting routes: a draft routes file from the paths in the logs, for a
// person to read through rather than write from scratch.
//
// The paths go into a tree, a segment a level. At each level, from the top
// down, the segments that look like an ID (digits, a UUID, a hash, a
// token, a date, an email address) become one {name}, and so do the rest
// when there are many of them and most are rare (slugs, file names); the
// subtrees under them are merged, so /users/7/orders and /users/8/orders
// are one /users/{user_id}/orders. The top level is never folded: a
// scanner's thousands of probes are not a route.
//
// What comes out is the patterns with a {name} in them, and the paths
// written out beside one that it would otherwise swallow (/users/me beside
// /users/{user_id}). Paths that are only ever themselves need no route.
// No path from the logs is copied into the file, only its shape: a token
// or an email address in a path stays out of it.

// PathCount is a request path (without its query string) and how many
// requests it had.
type PathCount struct {
	Path     string
	Requests int64
}

// A Suggestion is one pattern of the draft, with the requests and the
// distinct paths it covers.
type Suggestion struct {
	Pattern  string `json:"pattern"`
	Requests int64  `json:"requests"`
	Paths    int    `json:"paths"`
}

// SuggestStats say what the draft was made from.
type SuggestStats struct {
	Paths    int   `json:"paths"`    // distinct paths read
	Requests int64 `json:"requests"` // their requests
	// Covered: paths the routes already had a route for, left out.
	Covered int `json:"covered"`
	// Skipped: paths no pattern can be made of (characters a path doesn't
	// have, too long or too deep).
	Skipped int `json:"skipped"`
	// Dropped: patterns past MaxSuggestions, the ones with fewest requests.
	Dropped int `json:"dropped"`
}

const (
	// MaxSuggestions is the most patterns a draft holds.
	MaxSuggestions = 2000
	// manyChildren is how many different segments at one place, most of
	// them rare, make them one {name}.
	manyChildren = 25
	maxDepth     = 32
)

type tnode struct {
	kids  map[string]*tnode
	param *tnode // the segments folded here
	name  string // the param's {name}, without braces
	// end: requests to the path that ends here; paths: distinct such paths.
	end   int64
	paths int
	total int64 // requests through here
}

func newTNode() *tnode { return &tnode{kids: map[string]*tnode{}} }

// Suggest drafts routes for paths. Paths have routes for them already are
// left out (have may be nil).
func Suggest(paths []PathCount, have *Set) ([]Suggestion, SuggestStats) {
	var st SuggestStats
	root := newTNode()
	for _, p := range paths {
		if p.Requests <= 0 {
			continue
		}
		st.Paths++
		st.Requests += p.Requests
		if _, ok := have.Match(p.Path); ok {
			st.Covered++
			continue
		}
		segs, ok := pathSegments(p.Path)
		if !ok {
			st.Skipped++
			continue
		}
		n := root
		n.total += p.Requests
		for _, s := range segs {
			c := n.kids[s]
			if c == nil {
				c = newTNode()
				n.kids[s] = c
			}
			c.total += p.Requests
			n = c
		}
		n.end += p.Requests
		n.paths++
	}
	root.fold(0, "")

	var out []Suggestion
	var literals []Suggestion // written-out paths that may be shadowed
	var walk func(n *tnode, prefix string, params map[string]int, hasParam bool)
	walk = func(n *tnode, prefix string, params map[string]int, hasParam bool) {
		if n.paths > 0 {
			pat := prefix
			if pat == "" {
				pat = "/"
			}
			s := Suggestion{Pattern: pat, Requests: n.end, Paths: n.paths}
			if hasParam {
				out = append(out, s)
			} else {
				literals = append(literals, s)
			}
		}
		keys := make([]string, 0, len(n.kids))
		for k := range n.kids {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walk(n.kids[k], prefix+"/"+k, params, hasParam)
		}
		if n.param != nil {
			// The same name twice in a pattern reads badly: {id}, {id2}.
			name := n.param.name
			used := map[string]int{}
			for k, v := range params {
				used[k] = v
			}
			used[name]++
			if used[name] > 1 {
				name += strconv.Itoa(used[name])
			}
			walk(n.param, prefix+"/{"+name+"}", used, true)
		}
	}
	walk(root, "", map[string]int{}, false)

	// A path written out stays in the file only where a pattern would
	// otherwise take it (/users/me beside /users/{user_id}), and only if it
	// is used enough not to be a one-off.
	if len(out) > 0 {
		set := &Set{root: &node{}}
		for _, s := range out {
			_, _ = set.add(s.Pattern)
		}
		for _, l := range literals {
			if _, ok := set.Match(l.Pattern); ok && l.Requests >= 10 {
				out = append(out, l)
			}
		}
	}
	if len(out) > MaxSuggestions {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Requests > out[j].Requests })
		st.Dropped = len(out) - MaxSuggestions
		out = out[:MaxSuggestions]
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out, st
}

// pathSegments splits a path, or says no pattern can be made of it: it
// must be a plain path of the characters RFC 3986 allows in one, which
// keeps {, }, *, #, spaces and line breaks out of the file.
func pathSegments(p string) ([]string, bool) {
	if !strings.HasPrefix(p, "/") || len(p) > maxPattern {
		return nil, false
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	segs := split(p)
	if len(segs) > maxDepth {
		return nil, false
	}
	for _, s := range segs {
		if s == "" || !pchar.MatchString(s) {
			return nil, false
		}
	}
	return segs, true
}

var pchar = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()+,;=:@%-]+$`)

// fold folds n's children, then theirs.
func (n *tnode) fold(depth int, parent string) {
	if depth > 0 {
		var ids []string
		kinds := map[string]int{}
		for k := range n.kids {
			if kind := idKind(k); kind != "" {
				ids = append(ids, k)
				kinds[kind]++
			}
		}
		if len(ids) > 0 {
			n.foldInto(ids, paramFor(parent, majority(kinds)))
		}
		// Many different segments here, most of them rare: slugs or file
		// names, one each.
		if len(n.kids) >= manyChildren {
			rare, files := 0, 0
			limit := max(2, n.total/100)
			for k, c := range n.kids {
				if c.total <= limit {
					rare++
				}
				if fileName.MatchString(k) {
					files++
				}
			}
			if rare*5 >= len(n.kids)*4 {
				all := make([]string, 0, len(n.kids))
				for k := range n.kids {
					all = append(all, k)
				}
				name := "slug"
				if files*5 >= len(n.kids)*4 {
					name = "file"
				}
				if n.param != nil {
					name = n.param.name
				}
				n.foldInto(all, name)
			}
		}
	}
	for k, c := range n.kids {
		c.fold(depth+1, k)
	}
	if n.param != nil {
		n.param.fold(depth+1, "{"+n.param.name+"}")
	}
}

// foldInto merges the children named keys into n's param.
func (n *tnode) foldInto(keys []string, name string) {
	if n.param == nil {
		n.param = newTNode()
		n.param.name = name
	}
	for _, k := range keys {
		n.param.merge(n.kids[k])
		delete(n.kids, k)
	}
}

func (n *tnode) merge(o *tnode) {
	n.end += o.end
	n.paths += o.paths
	n.total += o.total
	for k, c := range o.kids {
		if m := n.kids[k]; m != nil {
			m.merge(c)
		} else {
			n.kids[k] = c
		}
	}
	if o.param != nil {
		if n.param == nil {
			n.param = o.param
		} else {
			n.param.merge(o.param)
		}
	}
}

var (
	dateSeg  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	hexSeg   = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	tokenSeg = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
	// cus_9s6XKzkN, ord-8f7a6b9c: a short prefix, then an ID.
	prefixedID = regexp.MustCompile(`^[A-Za-z]{2,8}[_-][A-Za-z0-9]{6,}$`)
	fileName   = regexp.MustCompile(`^[^.]+(\.[A-Za-z0-9]{1,8})+$`)
	letters    = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{0,31}$`)
)

// idKind says what kind of ID a segment looks like, "" if it looks like a
// word.
func idKind(s string) string {
	digits, alpha := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case '0' <= c && c <= '9':
			digits++
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
			alpha++
		}
	}
	switch {
	case isDigits(s), isUUID(s):
		return "id"
	case dateSeg.MatchString(s):
		return "date"
	case strings.Contains(s, "@") && strings.Contains(s, "."):
		return "email"
	case hexSeg.MatchString(s) && digits > 0 && alpha > 0:
		return "id"
	case tokenSeg.MatchString(s) && digits > 0 && alpha > 0:
		return "id"
	case prefixedID.MatchString(s) && digits > 0:
		return "id"
	case len(s) >= 6 && digits*2 >= len(s) && !strings.Contains(s, "."):
		return "id" // A1234567
	}
	return ""
}

func majority(kinds map[string]int) string {
	best, n := "id", -1
	for _, k := range []string{"id", "date", "email"} {
		if kinds[k] > n {
			best, n = k, kinds[k]
		}
	}
	return best
}

// paramFor names a param of kind under the segment parent: an ID under
// /users is {user_id}.
func paramFor(parent, kind string) string {
	if kind != "id" || !letters.MatchString(parent) {
		return kind
	}
	w := strings.ToLower(strings.ReplaceAll(parent, "-", "_"))
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 4:
		w = w[:len(w)-3] + "y"
	case strings.HasSuffix(w, "sses"), strings.HasSuffix(w, "xes"), strings.HasSuffix(w, "ches"), strings.HasSuffix(w, "shes"):
		w = w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is") && len(w) > 3:
		w = w[:len(w)-1]
	}
	return w + "_id"
}

// FormatSuggestions writes a draft as a routes file: a pattern a line,
// with what it covers after a #, and a header saying where it came from.
func FormatSuggestions(sugs []Suggestion, st SuggestStats, from string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Routes drafted by local-athena from %s:\n", oneLine(from))
	fmt.Fprintf(&b, "# %s distinct paths, %s requests.", groupInt(int64(st.Paths)), groupInt(st.Requests))
	if st.Covered > 0 {
		fmt.Fprintf(&b, " %s paths your routes already cover are left out: add these to them.", groupInt(int64(st.Covered)))
	}
	b.WriteString("\n# Read it through before you use it: rename a {name}, or write a segment\n")
	b.WriteString("# out where a pattern lumps different things together. Then:\n")
	b.WriteString("#   local-athena --routes this-file ...\n")
	if st.Dropped > 0 {
		fmt.Fprintf(&b, "# %d patterns with the fewest requests are left out.\n", st.Dropped)
	}
	if len(sugs) == 0 {
		b.WriteString("#\n# No path here has a part that varies: there is nothing to group.\n")
		return b.String()
	}
	b.WriteString("\n")
	w := 0
	for _, s := range sugs {
		w = max(w, len(s.Pattern))
	}
	w = min(w, 60)
	for _, s := range sugs {
		fmt.Fprintf(&b, "%-*s  # %s requests, %s\n", w, s.Pattern, groupInt(s.Requests), plural(s.Paths, "path"))
	}
	return b.String()
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return ' '
		}
		return r
	}, s)
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return groupInt(int64(n)) + " " + what + "s"
}

func groupInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var out []byte
	for i := range len(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, s[i])
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}
