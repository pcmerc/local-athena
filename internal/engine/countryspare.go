package engine

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pcmerc/local-athena/internal/allowlist"
)

// A rule on countries knows nobody: a payment provider's calls, an uptime
// check or a partner's server are turned away as anyone else from there is.
// The ones you know are on the allowlist, so the rule can leave those alone.
//
// That is part of the rule itself, and not one before it that lets them in:
// AWS WAF and Cloudflare look no further once a rule has, so their addresses
// would be past every other rule as well, those against attacks too.
//
// Only what says an address is taken over. An entry for a path alone says
// nothing of who sends the request.

const (
	// SpareName is what the IP sets with the known-good addresses are called,
	// with -ipv4 or -ipv6 after it. A rule that names them is known by it
	// again when it is checked.
	SpareName       = "local-athena-known-good"
	spareARN        = "ARN_OF_" // stands for an IP set's in the rule, until there is one
	spareTerraform  = SpareName + ".tf"
	spareCloudCSV   = SpareName + "-cloudflare.csv"
	spareCloudList  = "local_athena_known_good"
	maxSpareASNs    = 100  // as many as a statement takes
	maxCloudflareIn = 4096 // characters of an expression
)

// CountrySpare is what of the allowlist a rule on countries leaves alone.
type CountrySpare struct {
	// On: the rule does.
	On bool `json:"on"`
	// Entries are those of the allowlist that say an address, and Paths those
	// that don't, and so can't be in the rule. Until is how many of the first
	// run out: the rule doesn't know of that.
	Entries int `json:"entries"`
	Paths   int `json:"paths,omitempty"`
	Until   int `json:"until,omitempty"`
	// Requests are those the rule would match but for this, of the range, and
	// Addresses how many they are from.
	Requests  int64 `json:"requests"`
	Addresses int64 `json:"addresses"`
	// Files are the IP sets that the rule names, and Steps how to get from
	// them to the rule.
	Files []BlocklistFile `json:"files"`
	Steps []BlockStep     `json:"steps"`
}

// spareList is the addresses of the allowlist, as a rule takes them.
type spareList struct {
	ipv4, ipv6 []string
	asns       []int64
	CountrySpare
}

// spareOf reads the addresses out of the allowlist: nil if it has none.
func (e *Engine) spareOf(l *allowlist.List) (*spareList, error) {
	if l == nil {
		return nil, nil
	}
	s := &spareList{CountrySpare: CountrySpare{Files: []BlocklistFile{}, Steps: []BlockStep{}}}
	var nets []netip.Prefix
	ranges := e.ranges()
	for _, en := range l.Entries {
		if !en.HasAddress() {
			s.Paths++
			continue
		}
		s.Entries++
		if !en.Until.IsZero() {
			s.Until++
		}
		switch {
		case en.List != "":
			nets = append(nets, ranges.Prefixes(en.List)...)
		case en.ASN != 0:
			if n := int64(en.ASN); !slices.Contains(s.asns, n) {
				s.asns = append(s.asns, n)
			}
		default:
			nets = append(nets, en.Prefix)
		}
	}
	if s.Entries == 0 {
		return nil, nil
	}
	for _, p := range outermost(nets) {
		if p.Addr().Is4() {
			s.ipv4 = append(s.ipv4, p.String())
		} else {
			s.ipv6 = append(s.ipv6, p.String())
		}
	}
	slices.Sort(s.asns)
	return s, nil
}

// fits says why a rule can't leave all of them alone, or nil.
func (s *spareList) fits() error {
	if n := max(len(s.ipv4), len(s.ipv6)); n > MaxBlocklist {
		return fmt.Errorf("the allowlist has %d addresses and ranges, with the crawlers' lists it names, and an IP set takes %d", n, MaxBlocklist)
	}
	if n := len(s.asns); n > maxSpareASNs {
		return fmt.Errorf("the allowlist has %d networks by number (asn:), and a rule takes %d", n, maxSpareASNs)
	}
	return nil
}

// outermost are the networks that are in no other one, each once and in order.
func outermost(nets []netip.Prefix) (out []netip.Prefix) {
	on := map[netip.Prefix]bool{}
	for _, p := range nets {
		on[p.Masked()] = true
	}
	for p := range on {
		in := false
		for bits := p.Bits() - 1; bits >= 0 && !in; bits-- {
			wider, err := p.Addr().Prefix(bits)
			in = err == nil && on[wider]
		}
		if !in {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
	})
	return out
}

// spared is SQL, true for a client whose address is on the allowlist, for all
// of its requests or for some: a rule on countries tells no more of a request.
func (e *Engine) spared(client string) (string, error) {
	l, err := e.allowList()
	if err != nil {
		return "", fmt.Errorf("the allowlist has a problem, so which addresses the rule leaves alone can't be told; fix it first: %w", err)
	}
	if l == nil || !l.HasClientEntries() {
		return "false", nil
	}
	return fmt.Sprintf("(%s(CAST(%s AS VARCHAR), %d) IS NOT NULL)", allowFunc, client, l.Version), nil
}

// ruleWhere is a condition on code, a country, and client_ip, an address
// there, for what the rule blocks, with its args.
func (e *Engine) ruleWhere(l *countryList) (sql string, args []any, err error) {
	sql, args = l.where()
	if !l.spares {
		return sql, args, nil
	}
	known, err := e.spared("client_ip")
	return "(" + sql + " AND NOT " + known + ")", args, err
}

// statement is st, and none of the addresses.
func (s *spareList) statement(st wafStatement) wafStatement {
	all := []wafStatement{st}
	not := func(x wafStatement) { all = append(all, wafStatement{NotStatement: &wafNot{x}}) }
	for _, v := range s.sets() {
		not(wafStatement{IPSetReferenceStatement: &wafIPSet{ARN: spareARN + v.name}})
	}
	if len(s.asns) > 0 {
		not(wafStatement{AsnMatchStatement: &wafASN{s.asns}})
	}
	return wafStatement{AndStatement: &wafAnd{all}}
}

type spareSet struct {
	name, version, label string
	addrs                []string
}

// sets are the IP sets it takes: one holds addresses of one version.
func (s *spareList) sets() (out []spareSet) {
	for _, v := range []spareSet{{SpareName + "-ipv4", "IPV4", "IPv4", s.ipv4}, {SpareName + "-ipv6", "IPV6", "IPv6", s.ipv6}} {
		if len(v.addrs) > 0 {
			out = append(out, v)
		}
	}
	return out
}

// wafFiles adds the IP sets, and how the rule in the file named rule gets to
// name them.
func (s *spareList) wafFiles(scope, rule string) error {
	const desc = "Known-good addresses, from the allowlist of local-athena"
	sets := s.sets()
	if len(sets) == 0 {
		return nil
	}
	var run, arns []string
	var tf hclText
	for _, v := range sets {
		j, err := ipSetJSON(v.name, scope, v.version, desc, v.addrs)
		if err != nil {
			return err
		}
		what := "The " + map[bool]string{true: v.label + " address or range", false: counted(int64(len(v.addrs)), "", v.label+" addresses and ranges")}[len(v.addrs) == 1] + " of your allowlist, as an IP set"
		s.Files = append(s.Files, BlocklistFile{Name: v.name + ".json", Type: "application/json", What: what + " for aws wafv2 create-ip-set --cli-input-json", Text: string(j)})
		run = append(run, "aws wafv2 create-ip-set "+map[bool]string{true: "--region us-east-1 "}[scope == wafCloudFront]+"--cli-input-json file://"+v.name+".json --query Summary.ARN --output text")
		arns = append(arns, spareARN+v.name)
		tf.line("")
		tf.block(`resource "aws_wafv2_ip_set" `+hcl(hclLabel(v.name)), func() {
			tf.args("name", hcl(v.name), "description", hcl(desc), "scope", hcl(scope), "ip_address_version", hcl(v.version))
			tf.list("addresses", v.addrs)
		})
	}
	head := "# The known-good addresses that the rule on countries leaves alone: save it next\n# to your other Terraform files. Made by local-athena from its allowlist.\n"
	if scope == wafCloudFront {
		head += terraformCloudEdge
	}
	s.Files = append(s.Files, BlocklistFile{Name: spareTerraform, Type: "text/plain", What: "The same for Terraform, whose rule names them as they are here", Text: head + tf.b.String()})
	one := len(sets) == 1
	s.Steps = append(s.Steps,
		BlockStep{map[bool]string{true: "Make an IP set of your known-good addresses. It prints its ARN", false: "Make two IP sets of your known-good addresses. Each prints its ARN"}[one], run},
		BlockStep{"In " + rule + ", put " + map[bool]string{true: "that ARN in place of", false: "those ARNs in place of"}[one], arns})
	return nil
}

// cloudflare is the expression of a rule that matches expr and none of the
// addresses: with those in it, or with the name of a list of them if it would
// get too long.
func (s *spareList) cloudflare(expr string) string {
	var addrs []string
	for _, a := range slices.Concat(s.ipv4, s.ipv6) {
		addrs = append(addrs, bare(a))
	}
	with := func(in string) string {
		out := expr
		if in != "" {
			out += " and not ip.src in " + in
		}
		if len(s.asns) > 0 {
			nums := make([]string, len(s.asns))
			for i, n := range s.asns {
				nums[i] = strconv.FormatInt(n, 10)
			}
			out += " and not ip.src.asnum in {" + strings.Join(nums, " ") + "}"
		}
		return "(" + out + ")"
	}
	if len(addrs) == 0 {
		return with("")
	}
	if all := with("{" + strings.Join(addrs, " ") + "}"); len(all) <= maxCloudflareIn {
		return all
	}
	var b strings.Builder
	for _, a := range addrs {
		b.WriteString(a + ",local-athena: known good\n")
	}
	s.Files = append(s.Files, BlocklistFile{Name: spareCloudCSV, Type: "text/csv", What: "The " + counted(int64(len(addrs)), "address or range", "addresses and ranges") + " of your allowlist, as an IP list to upload in Cloudflare's dashboard", Text: b.String()})
	s.Steps = append(s.Steps, BlockStep{"They are too many for the rule itself: in Cloudflare's dashboard, under your account's Configurations, Lists, make an IP list with this name, and upload " + spareCloudCSV + " to it", []string{spareCloudList}})
	return with("$" + spareCloudList)
}

// notes are what there is to know of it.
func (s *spareList) notes(aws bool) (out []string) {
	more := ""
	if aws { // whose IP sets can be compared with it (allowdrift.go)
		more = ": Compare with AWS… in the allowlist's Review… (block --check-known-good) says what differs"
	}
	out = append(out, "Your known-good addresses get past this rule only: every other rule still looks at them. When your allowlist changes, change them there too"+more+".")
	if s.Until > 0 {
		out = append(out, counted(int64(s.Until), "entry of the allowlist runs", "entries of the allowlist run")+" out on a day (until:). The rule doesn't: take "+map[bool]string{true: "it", false: "them"}[s.Until == 1]+" out there when that day has passed.")
	}
	if s.Paths > 0 {
		out = append(out, counted(int64(s.Paths), "entry of the allowlist is for a path and says", "entries of the allowlist are for paths and say")+" no address, so "+map[bool]string{true: "it isn't", false: "they aren't"}[s.Paths == 1]+" in the rule.")
	}
	return out
}

// ---------------------------------------------- reading such a rule again

var (
	// exceptWord ends the countries of a rule given as codes.
	exceptWord = regexp.MustCompile(`(?i)[\s,;]+(?:except|but)[\s:]+(?:the\s+|your\s+|my\s+)?(?:allowlist|known[ -]good)\s*$`)
	// tfSpare is a Terraform condition on our IP sets, or on networks.
	tfSpare = regexp.MustCompile(`(?s)\bip_set_reference_statement\s*\{[^}]*\blocal[-_]athena[-_]known[-_]good|\basn_match_statement\s*\{`)
	tfLeaf  = regexp.MustCompile(`\b[a-z_]+_statement\s*\{`)
	// cloudSpare is a condition of Cloudflare's that leaves out addresses.
	cloudSpare = regexp.MustCompile(`(?i)(?:\band\b|&&)\s*(?:not\b|!)\s*\(*\s*ip\.(?:src|src\.asnum|geoip\.asnum)\s+in\s+(?:\{[^}]*\}|\$[a-z0-9_]+)\s*\)*`)
)

// spares says whether a statement is one of ours that leaves addresses alone:
// it isn't of our IP sets, or not of some networks.
func spares(v any) bool {
	at := func(v any, keys ...string) any {
		for _, k := range keys {
			m, _ := v.(map[string]any)
			v = m[k]
		}
		return v
	}
	in := at(v, "NotStatement", "Statement")
	arn, _ := at(in, "IPSetReferenceStatement", "ARN").(string)
	return strings.Contains(arn, SpareName) || at(in, "AsnMatchStatement") != nil
}

// withoutSpares is the statements of an AndStatement without those that leave
// addresses alone, nil if it has none of those.
func withoutSpares(and any) []any {
	m, _ := and.(map[string]any)
	all, _ := m["Statements"].([]any)
	if !slices.ContainsFunc(all, spares) {
		return nil
	}
	rest := []any{}
	for _, x := range all {
		if !spares(x) {
			rest = append(rest, x)
		}
	}
	return rest
}

// tfSpares takes the not_statement blocks that leave addresses alone out of a
// Terraform rule. also says whether what is left has a condition besides its
// countries.
func tfSpares(s string) (rest string, spares, also bool) {
	nots := tfNots(s)
	slices.Reverse(nots)
	for _, n := range nots {
		if part := s[n[0]:n[1]]; tfSpare.MatchString(part) && !tfCountries.MatchString(part) {
			s, spares = s[:n[0]]+s[n[1]:], true
		}
	}
	for _, leaf := range tfLeaf.FindAllString(s, -1) {
		switch strings.TrimRight(leaf, " \t\r\n{") {
		case "and_statement", "or_statement", "not_statement", "geo_match_statement":
		default:
			also = true
		}
	}
	return s, spares, also && tfAlso.MatchString(s)
}

// spareNamed finds the name of our IP sets, or Cloudflare's list.
var spareNamed = regexp.MustCompile(`local[-_]athena[-_]known[-_]good`)

// ErrSpareList is for those addresses where a block list is asked for.
var ErrSpareList = errors.New("those are your known-good addresses, which the rule on countries leaves alone, and no block list: Compare with AWS… in the allowlist's Review… (block --check-known-good) says whether they are as they should be")

var errNothingKnown = errors.New("the allowlist has no address on it to leave alone: put those you know on it first")
