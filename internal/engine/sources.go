package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/alb"
)

// openSources checks the sources and works out their roots and names.
func openSources(opts Options) ([]*source, error) {
	given := opts.Sources
	if len(given) == 0 {
		given = []Source{{Path: opts.Source, Label: opts.SourceLabel, NamePrefix: opts.NamePrefix}}
	}
	var out []*source
	byPath := map[string]*source{}
	for _, g := range given {
		if strings.TrimSpace(g.Path) == "" {
			return nil, fmt.Errorf("a source has no path")
		}
		if err := checkSourceName(g.Name); err != nil {
			return nil, err
		}
		if g.Remote != nil {
			s, err := remoteSource(g, len(out))
			if err != nil {
				return nil, err
			}
			if opts.Lazy {
				return nil, fmt.Errorf("%s is read in place, which --lazy can't do: it reads every file again on each query", s.label)
			}
			if prev := byPath[s.path]; prev != nil {
				if prev.remote == nil {
					return nil, fmt.Errorf("%s is given twice", s.label)
				}
				if prev.name != s.name {
					return nil, fmt.Errorf("%s is given twice, named %s and %s", s.label, nameText(prev.name), nameText(s.name))
				}
				mergePrefixes(prev, g.NamePrefix)
				continue
			}
			byPath[s.path] = s
			out = append(out, s)
			continue
		}
		abs, err := filepath.Abs(g.Path)
		if err != nil {
			return nil, err
		}
		st, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		root := abs
		if !st.IsDir() {
			root = filepath.Dir(abs)
		}
		s := &source{path: abs, dir: st.IsDir(), root: strings.TrimSuffix(filepath.ToSlash(root), "/"), mirror: g.Mirror, fetched: g.Fetched,
			name: g.Name, named: g.Name != "", account: g.Account}
		s.real = abs
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			s.real = r
		}
		s.label = strings.TrimSuffix(g.Label, "/")
		if g.Label == "" {
			s.label = s.root
		}
		if prev := byPath[abs]; prev != nil {
			// The same folder twice, say two days of one S3 prefix: one
			// source that reads what either would.
			if prev.label != s.label {
				return nil, fmt.Errorf("%s is given twice, as %s and as %s", abs, prev.label, s.label)
			}
			if prev.name != s.name {
				return nil, fmt.Errorf("%s is given twice, named %s and %s", s.label+s.rel(), nameText(prev.name), nameText(s.name))
			}
			prev.mirror = prev.mirror && g.Mirror
			if g.Fetched == nil {
				prev.fetched = nil
			}
			mergePrefixes(prev, g.NamePrefix)
			continue
		}
		if g.NamePrefix != "" {
			s.prefixes = []string{g.NamePrefix}
		}
		byPath[abs] = s
		out = append(out, s)
	}
	for _, a := range out {
		for _, b := range out {
			if a == b {
				continue
			}
			// A file in two sources would be read twice, or counted to one
			// of them by chance.
			if a.remote != nil || b.remote != nil {
				if a.remote != nil && b.remote != nil && strings.HasPrefix(a.root+"/", b.root+"/") {
					return nil, fmt.Errorf("%s is inside %s, which is read already: give one or the other", a.label, b.label)
				}
				continue
			}
			if b.dir && (within(b.path, a.path) || within(b.real, a.real)) {
				return nil, fmt.Errorf("%s is inside %s, which is read already: give one or the other", a.label+a.rel(), b.label)
			}
			if a.root == b.root && a.label != b.label {
				return nil, fmt.Errorf("%s and %s are the same folder", a.label, b.label)
			}
		}
	}
	nameSources(out)
	return out, nil
}

// remoteSource is a Source read in place, the i'th source.
func remoteSource(g Source, i int) (*source, error) {
	root := strings.TrimSuffix(g.Path, "/")
	scheme, rest, ok := strings.Cut(root, "://")
	if !ok || scheme == "" || rest == "" || strings.ContainsAny(root, "*?[\\'") {
		return nil, fmt.Errorf("%q is not a URI that can be read in place", g.Path)
	}
	s := &source{path: root, real: root, dir: true, root: root, label: root, remote: g.Remote,
		secret: fmt.Sprintf("local_athena_%d", i), name: g.Name, named: g.Name != "", account: g.Account}
	if l := strings.TrimSuffix(g.Label, "/"); l != "" {
		// What source_file says in place of the URI (cloudwatch:GROUP).
		s.label = l
	}
	if g.NamePrefix != "" {
		s.prefixes = []string{g.NamePrefix}
	}
	return s, nil
}

// mergePrefixes widens s to also read the files under prefix: none, all.
func mergePrefixes(s *source, prefix string) {
	if len(s.prefixes) > 0 && prefix != "" {
		s.prefixes = append(s.prefixes, prefix)
	} else {
		s.prefixes = nil
	}
}

// rel is the part of path after root: "" for a folder, /name for a file.
func (s *source) rel() string {
	return strings.TrimPrefix(filepath.ToSlash(s.path), s.root)
}

// keeps reports whether a file the source found passes its NamePrefixes.
func (s *source) keeps(file string) bool {
	if len(s.prefixes) == 0 {
		return true
	}
	rel := strings.TrimPrefix(filepath.ToSlash(file), s.root+"/")
	for _, p := range s.prefixes {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// checkSourceName refuses a Source.Name that would not read as one.
func checkSourceName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 128 || !utf8.ValidString(name) || strings.TrimSpace(name) != name ||
		strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }) {
		return fmt.Errorf("%q can't name a source: names are up to 128 characters, with no control characters or spaces around them", name)
	}
	return nil
}

func nameText(name string) string {
	if name == "" {
		return "by its path"
	}
	return name
}

// nameSources gives each source a short name: the one it was given, or the
// S3 URI it was synced from, or else its folder's name, with as many
// folders above it as tell it apart from the others (and from the names
// given). Sources in one folder (single files side by side) share a name.
func nameSources(all []*source) {
	var list []*source
	byRoot := map[string][]*source{}
	taken := map[string]bool{}
	for _, s := range all {
		if s.named {
			taken[s.name] = true
			continue
		}
		if byRoot[s.root] == nil {
			list = append(list, s)
		}
		byRoot[s.root] = append(byRoot[s.root], s)
	}
	parts := func(s *source) []string {
		if s.label != s.root || s.remote != nil {
			return []string{s.label}
		}
		var p []string
		for _, x := range strings.Split(s.root, "/") {
			if x != "" {
				p = append(p, x)
			}
		}
		if len(p) == 0 {
			return []string{"/"}
		}
		return p
	}
	for n := 1; ; n++ {
		seen := map[string]int{}
		for _, s := range list {
			p := parts(s)
			s.name = strings.Join(p[max(len(p)-n, 0):], "/")
			seen[s.name]++
		}
		clash := false
		for _, s := range list {
			if (seen[s.name] > 1 || taken[s.name]) && len(parts(s)) > n {
				clash = true
			}
		}
		if !clash {
			break
		}
	}
	for _, s := range list {
		for _, o := range byRoot[s.root] {
			o.name = s.name
		}
	}
}

// origins are the sources with distinct roots, in order: single files in
// one folder are one origin.
func (e *Engine) origins() []*source {
	var out []*source
	seen := map[string]bool{}
	for _, s := range e.sources {
		if !seen[s.root] {
			seen[s.root] = true
			out = append(out, s)
		}
	}
	return out
}

// sourceFor maps a local file path to its source_file value.
func (e *Engine) sourceFor(local string) string {
	p := filepath.ToSlash(local)
	for _, s := range e.byRoot {
		if strings.HasPrefix(p, s.root+"/") {
			return s.label + strings.TrimPrefix(p, s.root)
		}
	}
	return p
}

// sourceExpr is the SQL for source_file. It must agree with sourceFor, which
// finds the rows of a changed file: both use forward slashes, so on Windows
// the backslashes DuckDB reports in filename are turned around.
func (e *Engine) sourceExpr() string { return e.sourceExprFor("filename") }

// sourceExprFor is sourceExpr over another column of file names (col is a
// constant of this package, never data).
func (e *Engine) sourceExprFor(col string) string {
	name := col
	if runtime.GOOS == "windows" {
		name = "replace(" + col + `, '\', '/')`
	}
	relabel := func(s *source) string {
		if s.label == s.root {
			return name
		}
		return fmt.Sprintf("concat(%s, substr(%s, %d))", alb.SQLString(s.label), name, utf8.RuneCountInString(s.root)+1)
	}
	if len(e.byRoot) == 1 {
		// One source: every file is under its root.
		return relabel(e.byRoot[0])
	}
	var whens []string
	same := true
	for _, s := range e.byRoot {
		same = same && s.label == s.root
		whens = append(whens, fmt.Sprintf("WHEN starts_with(%s, %s) THEN %s", name, alb.SQLString(s.root+"/"), relabel(s)))
	}
	if same {
		return name
	}
	// Longest root first, so a folder inside another's root is its own.
	return "CASE " + strings.Join(whens, " ") + " ELSE " + name + " END"
}

// logSourceMacro defines log_source(source_file): the short name of the
// source a row came from.
func (e *Engine) logSourceMacro() string {
	list := append([]*source(nil), e.sources...)
	sort.SliceStable(list, func(i, j int) bool { return len(list[i].label) > len(list[j].label) })
	var whens []string
	for _, s := range list {
		whens = append(whens, fmt.Sprintf("WHEN starts_with(f, %s) THEN %s", alb.SQLString(s.label+"/"), alb.SQLString(s.name)))
	}
	return "log_source(f) AS CASE " + strings.Join(whens, " ") + " END"
}

// awsLogsAccount finds the account in a path AWS wrote logs to S3 under:
// AWSLogs/ACCOUNT/, or AWSLogs/ORGANIZATION/ACCOUNT/ for an organization's
// CloudTrail trail.
const awsLogsAccount = `'(?:^|/)AWSLogs/(?:o-[a-z0-9]{10,32}/)?([0-9]{12})/'`

// logAccountMacro defines log_account(source_file): the AWS account a row's
// logs are from, as their path says (AWSLogs/ACCOUNT/), or as the source
// knows (log groups); NULL when neither does, as for a folder of logs
// copied out of their AWSLogs folders.
func (e *Engine) logAccountMacro() string {
	list := append([]*source(nil), e.sources...)
	sort.SliceStable(list, func(i, j int) bool { return len(list[i].label) > len(list[j].label) })
	var whens []string
	for _, s := range list {
		if s.account != "" {
			whens = append(whens, fmt.Sprintf("WHEN starts_with(f, %s) THEN %s", alb.SQLString(s.label+"/"), alb.SQLString(s.account)))
		}
	}
	path := "nullif(regexp_extract(f, " + awsLogsAccount + ", 1), '')"
	if len(whens) == 0 {
		return "log_account(f) AS " + path
	}
	return "log_account(f) AS CASE " + strings.Join(whens, " ") + " ELSE " + path + " END"
}

// SourceInfo describes one source.
type SourceInfo struct {
	Name  string `json:"name"`  // what log_source returns, and the filter takes
	Label string `json:"label"` // what its source_file values start with
}

// SourceList lists the sources by name: single files in one folder count
// once, and so do sources given the same name (with the first's label).
func (e *Engine) SourceList() []SourceInfo {
	var out []SourceInfo
	seen := map[string]bool{}
	for _, s := range e.origins() {
		if !seen[s.name] {
			seen[s.name] = true
			out = append(out, SourceInfo{Name: s.name, Label: s.label})
		}
	}
	return out
}

// severalSources reports whether rows can come from more than one source,
// by name: if not, a breakdown by source has nothing to tell.
func (e *Engine) severalSources() bool { return len(e.SourceList()) > 1 }

// sourceWhere is the condition for rows from the source called name.
func (e *Engine) sourceWhere(name string, lit func(string) string) (string, error) {
	var names []string
	for _, s := range e.SourceList() {
		if s.Name == name {
			return "log_source(source_file) = " + lit(name), nil
		}
		names = append(names, s.Name)
	}
	return "", fmt.Errorf("no source %q: the sources are %s", name, strings.Join(names, ", "))
}

// sourcesText names the sources in messages.
func (e *Engine) sourcesText() string {
	var l []string
	for _, s := range e.sources {
		l = append(l, s.label+s.rel())
	}
	return strings.Join(l, ", ")
}
