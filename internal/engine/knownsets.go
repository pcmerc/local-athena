package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The IP sets of known-good addresses that a rule on countries leaves alone
// (countryspare.go), as they are in AWS: what the AWS CLI prints of them, one
// after another, a Terraform file with them, or just their addresses. They are
// given by whoever runs this, as local-athena never asks AWS.
//
// The rule itself can be among them. It alone says which networks it leaves
// alone by their number, as no IP set holds those.

// KnownSet is one of the IP sets.
type KnownSet struct {
	// Name, ID and Scope are "" for what isn't said, or isn't written as AWS
	// writes it, and so is Version, which is IPV4 or IPV6.
	Name    string `json:"name,omitempty"`
	ID      string `json:"id,omitempty"`
	Scope   string `json:"scope,omitempty"`
	Version string `json:"version,omitempty"`
	Count   int    `json:"count"`
	addrs   []netip.Prefix
}

// knownSets are the IP sets that were given together.
type knownSets struct {
	sets []KnownSet
	// terraform: a Terraform file has them, which is text if it is at hand.
	terraform bool
	text      string
	// rule is the rule on countries if that was given too, and asns the
	// networks it leaves alone; ruled: some rule was given, which says so.
	rule  *countryList
	asns  []int64
	ruled bool
	// unread is how much in them is no address.
	unread int
}

var (
	errNoSets      = errors.New("there is no IP set in that: give what aws wafv2 get-ip-set prints of each that your country rule leaves alone, the Terraform file with them, or just their addresses")
	errSetsNamed   = errors.New("that has the names of IP sets and not what is in them: give what aws wafv2 get-ip-set prints of each")
	errOnlyRule    = errors.New("that is the rule, which names its IP sets and doesn't have what is in them: give what aws wafv2 get-ip-set prints of each; the rule can come after them")
	errSetsCut     = errors.New("that isn't all of what was printed of the IP sets: it is JSON that ends too early, or has something else in it")
	errSetsElse    = errors.New("the addresses of an IP set in that Terraform file are elsewhere, in a variable or the like: give what aws wafv2 get-ip-set prints of it")
	errSetsCloud   = errors.New("this is for the IP sets of an AWS WAF rule. Cloudflare's has the addresses in it: make it again from the map, and it has those that are on the allowlist now")
	errSetsTooMany = errors.New("that is more than the IP sets of one rule: give only those of your known-good addresses")
)

const (
	maxKnownSets  = 50 // as many as a web ACL can name
	maxKnownAddrs = 4 * MaxBlocklist
)

var (
	tfSetName    = regexp.MustCompile(`^[ \t]*name[ \t]*=[ \t]*"([^"]*)"`)
	tfSetVersion = regexp.MustCompile(`^[ \t]*ip_address_version[ \t]*=[ \t]*"(IPV4|IPV6)"`)
	tfSetList    = regexp.MustCompile(`^([ \t]*)addresses[ \t]*=[ \t]*(?:toset\([ \t]*)?\[`)
	tfString     = regexp.MustCompile(`"[^"$]*"`)
	tfASNs       = regexp.MustCompile(`\basn_list\s*=\s*\[([0-9,\s]*)\]`)
)

// parseKnownSets reads the IP sets out of s. Where some are called as those
// made here are, the others are of something else, such as a block list.
func parseKnownSets(s string) (*knownSets, error) {
	k := &knownSets{text: s}
	if j := strings.TrimSpace(s); strings.HasPrefix(j, "{") || strings.HasPrefix(j, "[") {
		rule := &countryList{kind: "waf"}
		named := false
		dec := json.NewDecoder(strings.NewReader(j)) // the two sets are often in one file
		for {
			var v any
			if err := dec.Decode(&v); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, errSetsCut
			}
			if m, ok := v.(map[string]any); ok && m["IPSets"] != nil {
				named = true
			}
			if n := len(k.sets); !k.walk(v) && n == len(k.sets) {
				_ = rule.walk(v, false, false)
				asns, ruled := ruleASNs(v, false)
				k.asns, k.ruled = append(k.asns, asns...), k.ruled || ruled || len(rule.codes) > 0
			}
		}
		if len(rule.codes) > 0 && rule.both == nil {
			k.rule = rule
		}
		switch {
		case len(k.sets) > 0:
		case named:
			return nil, errSetsNamed
		case k.ruled:
			return nil, errOnlyRule
		default:
			return nil, errNoSets
		}
	} else if tf := parseTerraform(s); tf != nil && tf.kind == "waf" {
		k.terraform = true
		for _, b := range tf.ours() {
			if b.list < 0 || elsewhere(tf.lines[b.list:b.to]) {
				return nil, errSetsElse
			}
			k.sets, k.unread = append(k.sets, b.KnownSet), k.unread+b.unread
		}
		if rule, err := parseCountryRule(s); err == nil {
			k.rule = rule
		}
		for _, n := range tfNots(s) {
			if part := s[n[0]:n[1]]; !tfCountries.MatchString(part) && tfSpare.MatchString(part) {
				k.ruled = true
				for _, m := range tfASNs.FindAllStringSubmatch(part, -1) {
					for _, n := range strings.FieldsFunc(m[1], func(r rune) bool { return r < '0' || r > '9' }) {
						k.asns = append(k.asns, asNumber(json.Number(n)))
					}
				}
			}
		}
		k.ruled = k.ruled || k.rule != nil
	} else {
		if c, err := parseCountryRule(s); c != nil && c.kind == blockCloudflare {
			return nil, errSetsCloud
		} else if c != nil || err != nil {
			return nil, errOnlyRule
		}
		var set KnownSet
		for _, line := range strings.Split(s, "\n") {
			line, _, _ = strings.Cut(line, "#")
			for _, w := range strings.FieldsFunc(line, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF.:/", r) }) {
				if p, ok := blockedPrefix(w); ok && p.Bits() > 0 {
					set.addrs = append(set.addrs, p)
				} else if looksLike(w) {
					k.unread++
				}
			}
		}
		if len(set.addrs) == 0 {
			return nil, errNoSets
		}
		k.sets = []KnownSet{set}
	}
	if ours := func(s KnownSet) bool { return spareNamed.MatchString(s.Name) }; slices.ContainsFunc(k.sets, ours) {
		k.sets = slices.DeleteFunc(k.sets, func(s KnownSet) bool { return !ours(s) })
	}
	all := 0
	for i := range k.sets {
		x := &k.sets[i]
		slices.SortFunc(x.addrs, comparePrefix)
		x.addrs = slices.Compact(x.addrs)
		x.Count = len(x.addrs)
		all += x.Count
	}
	k.asns = slices.DeleteFunc(k.asns, func(n int64) bool { return n <= 0 })
	slices.Sort(k.asns)
	k.asns = slices.Compact(k.asns)
	if len(k.sets) > maxKnownSets || all > maxKnownAddrs || len(k.asns) > maxKnownSets*100 {
		return nil, errSetsTooMany
	}
	return k, nil
}

// CheckKnownSets says what is wrong with IP sets that were given, or nil.
func CheckKnownSets(s string) error {
	_, err := parseKnownSets(s)
	return err
}

func comparePrefix(x, y netip.Prefix) int {
	return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
}

// walk takes the IP sets out of a JSON value, and says whether there were any.
func (k *knownSets) walk(v any) bool {
	switch v := v.(type) {
	case []any:
		found := false
		var set KnownSet
		for _, x := range v {
			if s, ok := x.(string); ok {
				k.take(&set, s)
				found = true
			} else {
				found = k.walk(x) || found
			}
		}
		if len(set.addrs) > 0 { // just the addresses, as --query prints them
			k.sets = append(k.sets, set)
		}
		return found && (len(set.addrs) > 0 || len(k.sets) > 0)
	case map[string]any:
		if in, ok := v["IPSet"].(map[string]any); ok {
			v = in
		}
		list, ok := v["Addresses"].([]any)
		if !ok {
			return false
		}
		// What a block list says of its IP set is read the same way.
		about := blockedList{}
		about.about(map[string]any{"IPSet": v})
		set := KnownSet{Name: about.name, ID: about.id, Scope: about.scope}
		if s, _ := v["Scope"].(string); set.Scope == "" && (s == wafRegional || s == wafCloudFront) { // what it was made from has it
			set.Scope = s
		}
		if s, _ := v["IPAddressVersion"].(string); s == "IPV4" || s == "IPV6" {
			set.Version = s
		}
		for _, x := range list {
			s, _ := x.(string)
			k.take(&set, s)
		}
		k.sets = append(k.sets, set)
		return true
	}
	return false
}

func (k *knownSets) take(set *KnownSet, s string) {
	if p, ok := blockedPrefix(strings.TrimSpace(s)); ok && p.Bits() > 0 {
		set.addrs = append(set.addrs, p)
	} else {
		k.unread++
	}
}

// ruleASNs are the networks that a rule, or a web ACL, leaves alone by number,
// and whether it leaves anybody alone. not: v mustn't match.
func ruleASNs(v any, not bool) (asns []int64, spares bool) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			a, s := ruleASNs(x, not)
			asns, spares = append(asns, a...), spares || s
		}
	case map[string]any:
		if a, ok := v["AsnMatchStatement"].(map[string]any); ok && not {
			list, _ := a["AsnList"].([]any)
			for _, n := range list {
				if n, ok := n.(float64); ok && n > 0 && n < 1<<32 {
					asns = append(asns, int64(n))
				}
			}
			spares = true
		}
		if _, ok := v["IPSetReferenceStatement"]; ok && not {
			spares = true
		}
		for name, x := range v {
			a, s := ruleASNs(x, not != (name == "NotStatement"))
			asns, spares = append(asns, a...), spares || s
		}
	}
	return asns, spares
}

func asNumber(n json.Number) int64 {
	if i, err := n.Int64(); err == nil && i > 0 && i < 1<<32 {
		return i
	}
	return 0
}

// holds says whether there is a set for addresses of a version. One that
// doesn't say is for those that it has.
func (k *knownSets) holds(version string) bool {
	return slices.ContainsFunc(k.sets, func(s KnownSet) bool { return s.takes(version) })
}

func (s KnownSet) takes(version string) bool {
	return s.Version == version || s.Version == "" && slices.ContainsFunc(s.addrs, func(p netip.Prefix) bool { return versionOf(p) == version })
}

func versionOf(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "IPV4"
	}
	return "IPV6"
}

// ----------------------------------------------------- in a Terraform file

// tfSet is an IP set of a Terraform file: the lines it is in, and the one its
// addresses start in, or -1.
type tfSet struct {
	KnownSet
	from, to, list int
	unread         int
}

// sets are the IP sets of a Terraform file.
func (l *tfList) sets() (out []tfSet) {
	for i := 0; i < len(l.lines); i++ {
		m := tfBlock.FindStringSubmatch(l.lines[i])
		if !l.in[i] || m == nil {
			continue
		}
		end := i + 1 // to the next one: what is between two isn't in either
		for end < len(l.lines) && l.in[end] && tfBlock.FindStringSubmatch(l.lines[end]) == nil {
			end++
		}
		if m[1] == "aws_wafv2_ip_set" {
			s := tfSet{from: i, to: end, list: -1}
			for n, line := range l.lines[i:end] {
				if m := tfSetName.FindStringSubmatch(line); m != nil && ipSetName.MatchString(m[1]) {
					s.Name = m[1]
				}
				if m := tfScope.FindStringSubmatch(line); m != nil {
					s.Scope = m[1]
				}
				if m := tfSetVersion.FindStringSubmatch(line); m != nil {
					s.Version = m[1]
				}
				if s.list < 0 && tfSetList.MatchString(line) {
					s.list = i + n
				}
				if at := tfComment(line); at >= 0 {
					line = line[:at]
				}
				for _, m := range tfAddr.FindAllStringSubmatch(line, -1) {
					if p, ok := blockedPrefix(m[1]); ok && p.Bits() > 0 {
						s.addrs = append(s.addrs, p)
					} else if looksLike(m[1]) {
						s.unread++
					}
				}
			}
			s.Count = len(s.addrs)
			out = append(out, s)
		}
		i = end - 1
	}
	return out
}

// ours are the IP sets of a Terraform file that a knownSets has of it, and only
// their lines are in the list from then on.
func (l *tfList) ours() []tfSet {
	sets := l.sets()
	if ours := func(s tfSet) bool { return spareNamed.MatchString(s.Name) }; slices.ContainsFunc(sets, ours) {
		sets = slices.DeleteFunc(sets, func(s tfSet) bool { return !ours(s) })
	}
	clear(l.in)
	for _, s := range sets {
		for i := s.from; i < s.to; i++ {
			l.in[i] = true
		}
	}
	return sets
}

// elsewhere says whether any of an IP set's addresses are in a variable or the
// like: its list, in lines, has something other than what is in quotes.
func elsewhere(lines []string) bool {
	for i, line := range lines {
		if at := tfComment(line); at >= 0 {
			line = line[:at]
		}
		if i == 0 {
			line = line[len(tfSetList.FindString(line)):]
		}
		line = tfString.ReplaceAllString(line, "")
		line, _, end := strings.Cut(line, "]")
		if strings.Trim(line, ", \t\r\n") != "" {
			return true
		}
		if end {
			return false
		}
	}
	return true
}

// edited is the Terraform file with those of add in its IP sets and without
// those of off; all else stays as it is.
func (k *knownSets) edited(add []netip.Prefix, off map[netip.Prefix]bool) string {
	l := parseTerraform(k.text)
	to := map[string]int{} // which of them those of a version go in: the first
	for i, s := range l.ours() {
		for _, v := range []string{"IPV4", "IPV6"} {
			if _, ok := to[v]; !ok && s.takes(v) {
				to[v] = i
			}
		}
	}
	text, _ := l.without(off)
	l = parseTerraform(text)
	sets := l.ours()
	in := map[int]string{} // what a line becomes
	for v, i := range to {
		var addrs []string
		for _, p := range add {
			if versionOf(p) == v {
				addrs = append(addrs, hcl(p.String()))
			}
		}
		at := sets[i].list
		if len(addrs) == 0 || at < 0 {
			continue
		}
		line := cmp.Or(in[at], l.lines[at])
		m := tfSetList.FindStringSubmatchIndex(line)
		head, tail := line[:m[1]], line[m[1]:]
		code := tail
		if c := tfComment(tail); c >= 0 {
			code = tail[:c]
		}
		switch code = strings.TrimSpace(code); {
		case code == "": // one to a line
			for _, a := range addrs {
				line += line[m[2]:m[3]] + "  " + a + ",\n"
			}
			in[at] = line
		case strings.HasPrefix(code, "]"):
			in[at] = head + strings.Join(addrs, ", ") + strings.TrimLeft(tail, " \t")
		default:
			in[at] = head + strings.Join(addrs, ", ") + ", " + strings.TrimLeft(tail, " \t")
		}
	}
	var b strings.Builder
	for i, line := range l.lines {
		b.WriteString(cmp.Or(in[i], line))
	}
	return b.String()
}
