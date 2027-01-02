package engine

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// The block files for those who have AWS WAF or Network Firewall in
// Terraform. A script's change would be one that Terraform doesn't know of,
// and undoes the next time it runs, so with it the addresses belong in a
// file of its own: a new one here, or the one that was given as the list,
// without those that went quiet (unblock.go). Network ACLs are left to the
// scripts: a rule there needs a number that is free, which only AWS knows.

const (
	terraformRuleEnd   = ".tf.txt" // a part to paste: Terraform reads every .tf there is
	unblockTerraform   = "local-athena-unblock.tf"
	terraformScripts   = "With Terraform, use its file and not the scripts or the JSON: what those change in AWS, Terraform would take back the next time it runs."
	terraformStep      = "With Terraform, instead of all that: put " + terraformFile + " with your other files, name what is in it in your web ACL or your firewall's policy (the file says how), and look at the plan"
	terraformRuleWhat  = "the same rule for Terraform, to paste into your aws_wafv2_web_acl"
	terraformCloudEdge = `#
# CloudFront's IP sets are in us-east-1. If your provider is for another
# region, add region = "us-east-1" to each (AWS provider 6 or later), or
# provider = aws.NAME for one of yours that is.
`
)

// hcl is a string as Terraform's language has it, quoted.
func hcl(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case (r == '$' || r == '%') && strings.HasPrefix(s[i+1:], "{"): // or it is a template
			b.WriteRune(r)
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 || r == 0xfffd:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// hclText writes blocks and arguments, as terraform fmt would.
type hclText struct {
	b     strings.Builder
	depth int
}

func (t *hclText) line(s string) {
	t.b.WriteString(strings.Repeat("  ", t.depth) + s + "\n")
}

// block writes a block and what is in it; none: an empty one.
func (t *hclText) block(head string, in func()) {
	if in == nil {
		t.line(head + " {}")
		return
	}
	t.line(head + " {")
	t.depth++
	in()
	t.depth--
	t.line("}")
}

// args are arguments one after another, each a name and its value as it is
// written, with their = in one column.
func (t *hclText) args(pairs ...string) {
	most := 0
	for i := 0; i < len(pairs); i += 2 {
		most = max(most, len(pairs[i]))
	}
	for i := 0; i < len(pairs); i += 2 {
		t.line(fmt.Sprintf("%-*s = %s", most, pairs[i], pairs[i+1]))
	}
}

// list is an argument with addresses, one to a line.
func (t *hclText) list(name string, addrs []string) {
	t.line(name + " = [")
	t.depth++
	for _, a := range addrs {
		t.line(hcl(a) + ",")
	}
	t.depth--
	t.line("]")
}

// hclLabel is an AWS name as a resource's in Terraform.
func hclLabel(name string) string { return strings.ReplaceAll(name, "-", "_") }

// terraform adds the file with the blocklist's IP sets and rule group for
// Terraform.
func (b *Blocklist) terraform(w blockWords) {
	var res, use hclText
	what := []string{}
	n := 0
	if w.scope != "" {
		for _, v := range []struct {
			version, suffix string
			addrs           []string
		}{{"IPV4", "ipv4", b.IPv4}, {"IPV6", "ipv6", b.IPv6}} {
			if len(v.addrs) == 0 {
				continue
			}
			name := IPSetName + "-" + v.suffix
			res.line("")
			res.block(`resource "aws_wafv2_ip_set" `+hcl(hclLabel(name)), func() {
				res.args("name", hcl(name), "description", hcl(w.desc), "scope", hcl(w.scope), "ip_address_version", hcl(v.version))
				res.list("addresses", v.addrs)
			})
			use.block("rule", func() {
				use.args("name", hcl(name), "priority", fmt.Sprint(n))
				use.block("action", func() { use.block("block", nil) })
				use.block("statement", func() {
					use.block("ip_set_reference_statement", func() { use.args("arn", "aws_wafv2_ip_set."+hclLabel(name)+".arn") })
				})
				use.visibility(name)
			})
			n++
			what = append(what, "the IP set of "+b.those("IPv"+v.version[3:], v.addrs))
		}
	}
	intro := ""
	if use.b.Len() > 0 {
		intro = "#\n# An IP set blocks nobody by itself. A rule of your aws_wafv2_web_acl does,\n# with a priority of its own that is lower than those of the rules that let\n# people in:\n#\n" + commented(use.b.String())
		if w.scope == wafCloudFront {
			intro += terraformCloudEdge
		}
	}
	if len(b.Scanners) > 0 {
		label := hclLabel(FirewallGroup)
		res.line("")
		res.block(`resource "aws_networkfirewall_rule_group" `+hcl(label), func() {
			res.args("name", hcl(FirewallGroup), "description", hcl(w.desc), "type", hcl("STATEFUL"), "capacity", "10")
			res.block("rule_group", func() {
				res.block("rule_variables", func() {
					res.block("ip_sets", func() {
						res.args("key", hcl(firewallSet))
						res.block("ip_set", func() { res.list("definition", b.Scanners) })
					})
				})
				res.block("rules_source", func() { res.args("rules_string", hcl(firewallRule)) })
				res.block("stateful_rule_options", func() { res.args("rule_order", hcl("STRICT_ORDER")) })
			})
		})
		var ref hclText
		ref.block("stateful_rule_group_reference", func() {
			ref.args("priority", "1", "resource_arn", "aws_networkfirewall_rule_group."+label+".arn")
		})
		intro += "#\n# The rule group drops nothing by itself either: your\n# aws_networkfirewall_firewall_policy has to name it. This is for one with\n# strict rule order; for action order, change STRICT_ORDER below to\n# DEFAULT_ACTION_ORDER and leave out the priority:\n#\n" + commented(ref.b.String())
		what = append(what, "the rule group that drops "+counted(int64(len(b.Scanners)), "address", "addresses"))
	}
	if len(what) == 0 {
		return
	}
	b.Files = append(b.Files, BlocklistFile{Name: terraformFile, Type: "text/plain", What: "For Terraform, instead of the scripts: " + listAnd(what),
		Text: "# " + upperFirst(w.who) + ", for Terraform. Made by local-athena\n# " + w.from + ".\n#\n# Look at the evidence (" + w.evidence + ") first: " + w.warn + "\n" + intro + res.b.String()})
	b.Steps = append(b.Steps, BlockStep{terraformStep, []string{"terraform plan"}})
	b.Notes = append(b.Notes, terraformScripts)
}

func (t *hclText) visibility(metric string) {
	t.block("visibility_config", func() {
		t.args("cloudwatch_metrics_enabled", "true", "metric_name", hcl(metric), "sampled_requests_enabled", "true")
	})
}

// commented is a text as comments.
func commented(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		b.WriteString("#   " + l + "\n")
	}
	return b.String()
}

// terraform is the rule as a block of an aws_wafv2_web_acl.
func (r webACLRule) terraform(name string) *BlocklistFile {
	var t hclText
	t.block("rule", func() {
		t.args("name", hcl(r.Name), "priority", fmt.Sprint(r.Priority))
		t.block("action", func() { t.block("count", nil) })
		t.block("statement", func() { r.Statement.terraform(&t) })
		t.visibility(r.VisibilityConfig.MetricName)
	})
	return &BlocklistFile{Name: name, Type: "text/plain", What: terraformRuleWhat,
		Text: "# A rule for the aws_wafv2_web_acl you have in Terraform: paste it into that\n# resource, with a priority none of its other rules has. It only counts, until\n# you change count {} to block {}.\n" + t.b.String()}
}

func (s wafStatement) terraform(t *hclText) {
	match := func(field map[string]wafFallback, how []wafTransformation, more ...string) {
		t.args(more...)
		t.block("field_to_match", func() { hclField(t, field) })
		for _, h := range how {
			t.block("text_transformation", func() { t.args("priority", fmt.Sprint(h.Priority), "type", hcl(h.Type)) })
		}
	}
	switch {
	case s.ByteMatchStatement != nil:
		m := s.ByteMatchStatement
		t.block("byte_match_statement", func() {
			match(m.FieldToMatch, m.TextTransformations, "positional_constraint", hcl(m.PositionalConstraint), "search_string", hcl(m.SearchString))
		})
	case s.RegexMatchStatement != nil:
		m := s.RegexMatchStatement
		t.block("regex_match_statement", func() { match(m.FieldToMatch, m.TextTransformations, "regex_string", hcl(m.RegexString)) })
	case s.GeoMatchStatement != nil:
		t.block("geo_match_statement", func() {
			codes := make([]string, len(s.GeoMatchStatement.CountryCodes))
			for i, c := range s.GeoMatchStatement.CountryCodes {
				codes[i] = hcl(c)
			}
			t.args("country_codes", "["+strings.Join(codes, ", ")+"]")
		})
	case s.AndStatement != nil:
		t.block("and_statement", func() {
			for _, x := range s.AndStatement.Statements {
				t.block("statement", func() { x.terraform(t) })
			}
		})
	case s.IPSetReferenceStatement != nil:
		t.block("ip_set_reference_statement", func() {
			t.args("arn", "aws_wafv2_ip_set."+hclLabel(strings.TrimPrefix(s.IPSetReferenceStatement.ARN, spareARN))+".arn")
		})
	case s.AsnMatchStatement != nil:
		t.block("asn_match_statement", func() {
			nums := make([]string, len(s.AsnMatchStatement.AsnList))
			for i, n := range s.AsnMatchStatement.AsnList {
				nums[i] = fmt.Sprint(n)
			}
			t.args("asn_list", "["+strings.Join(nums, ", ")+"]")
		})
	case s.NotStatement != nil:
		t.block("not_statement", func() {
			t.block("statement", func() { s.NotStatement.Statement.terraform(t) })
		})
	case s.OrStatement != nil:
		t.block("or_statement", func() {
			for _, x := range s.OrStatement.Statements {
				t.block("statement", func() { x.terraform(t) })
			}
		})
	case s.RateBasedStatement != nil:
		m := s.RateBasedStatement
		t.block("rate_based_statement", func() {
			t.args("limit", fmt.Sprint(m.Limit), "evaluation_window_sec", fmt.Sprint(m.EvaluationWindowSec), "aggregate_key_type", hcl(m.AggregateKeyType))
			for _, k := range m.CustomKeys {
				t.block("custom_key", func() { hclField(t, k) })
			}
			t.block("scope_down_statement", func() { m.ScopeDownStatement.terraform(t) })
		})
	}
}

// hclFields are the parts of a request the rules here look at.
var hclFields = map[string]string{"UriPath": "uri_path", "JA3Fingerprint": "ja3_fingerprint", "JA4Fingerprint": "ja4_fingerprint"}

func hclField(t *hclText, field map[string]wafFallback) {
	for name, f := range field { // there is one
		if f.FallbackBehavior == "" {
			t.block(hclFields[name], nil)
			continue
		}
		t.block(hclFields[name], func() { t.args("fallback_behavior", hcl(f.FallbackBehavior)) })
	}
}

// A block list can be given as the Terraform file it is in.

var (
	tfBlock = regexp.MustCompile(`^[ \t]*resource[ \t]+"(aws_wafv2_ip_set|aws_networkfirewall_rule_group)"[^\n]*\{[ \t]*(?:#.*|//.*)?\r?\n?$`)
	tfScope = regexp.MustCompile(`^[ \t]*scope[ \t]*=[ \t]*"(REGIONAL|CLOUDFRONT)"`)
	tfAddr  = regexp.MustCompile(`"([0-9A-Fa-f:./]{2,64})"[ \t]*,?[ \t]*`)
)

// tfList is a Terraform file with IP sets or rule groups in it.
type tfList struct {
	lines []string // with their ends
	in    []bool   // which of them are of one
	kind  string   // waf or firewall
	scope string   // the IP sets', if they have one
}

// parseTerraform finds the IP sets and rule groups in a Terraform file; nil
// if it has none. One ends at the first } that is as far in as it starts, as
// terraform fmt has it.
func parseTerraform(s string) *tfList {
	l := &tfList{lines: strings.SplitAfter(s, "\n")}
	l.in = make([]bool, len(l.lines))
	scopes := map[string]bool{}
	start, end, scope := -1, "", ""
	for i, line := range l.lines {
		if start < 0 {
			if m := tfBlock.FindStringSubmatch(line); m != nil {
				start, end, scope = i, line[:len(line)-len(strings.TrimLeft(line, " \t"))]+"}", ""
			}
			continue
		}
		if m := tfScope.FindStringSubmatch(line); m != nil {
			scope = m[1]
		}
		if strings.TrimRight(line, " \t\r\n") != end {
			continue
		}
		for k := start; k <= i; k++ {
			l.in[k] = true
		}
		if tfBlock.FindStringSubmatch(l.lines[start])[1] == "aws_wafv2_ip_set" {
			l.kind = "waf"
			scopes[scope] = true
		} else if l.kind == "" {
			l.kind = "firewall"
		}
		start = -1
	}
	if l.kind == "" {
		return nil
	}
	if len(scopes) == 1 {
		for x := range scopes {
			l.scope = x
		}
	}
	return l
}

// lists are what is written as an address in the IP sets and rule groups.
func (l *tfList) lists() (words []string) {
	for i, line := range l.lines {
		if !l.in[i] {
			continue
		}
		if at := tfComment(line); at >= 0 {
			line = line[:at]
		}
		for _, m := range tfAddr.FindAllStringSubmatch(line, -1) {
			words = append(words, m[1])
		}
	}
	return words
}

// without is the file without some addresses in its IP sets and rule groups;
// all else stays as it is. n is how many of them were taken out.
func (l *tfList) without(off map[netip.Prefix]bool) (text string, n int) {
	var b strings.Builder
	gone := map[netip.Prefix]bool{}
	for i, line := range l.lines {
		if !l.in[i] {
			b.WriteString(line)
			continue
		}
		code, comment := line, ""
		if at := tfComment(line); at >= 0 {
			code, comment = line[:at], line[at:]
		}
		cut := false
		left := tfAddr.ReplaceAllStringFunc(code, func(m string) string {
			p, ok := blockedPrefix(tfAddr.FindStringSubmatch(m)[1])
			if !ok || !off[p] {
				return m
			}
			cut, gone[p] = true, true
			return ""
		})
		switch {
		case !cut:
			b.WriteString(line)
		case strings.TrimSpace(left) == "": // the line goes, with what was said of its address
		case comment != "":
			b.WriteString(left + comment)
		default:
			text := strings.TrimRight(left, " \t\r\n")
			b.WriteString(text + strings.TrimLeft(left[len(text):], " \t"))
		}
	}
	return b.String(), len(gone)
}

// tfComment is where a line's comment starts, -1 if it has none.
func tfComment(line string) int {
	in := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case in && c == '\\':
			i++
		case c == '"':
			in = !in
		case !in && (c == '#' || strings.HasPrefix(line[i:], "//")):
			return i
		}
	}
	return -1
}
