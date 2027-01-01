package engine

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHCL(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                 `"plain"`,
		`a "b" \c`:              `"a \"b\" \\c"`,
		"${file(\"/etc/x\")}":   `"$${file(\"/etc/x\")}"`,
		"%{ if true }":          `"%%{ if true }"`,
		"$ % $x $${":            `"$ % $x $$${"`,
		"a\nb\t\x00\u2028\xff":  `"a\u000ab\u0009\u0000\u2028\ufffd"`,
		"^/[a-z]+(/[^/]+)?$":    `"^/[a-z]+(/[^/]+)?$"`,
		"drop ip $SET any -> x": `"drop ip $SET any -> x"`,
	} {
		if got := hcl(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestTerraformFile(t *testing.T) {
	words := blockWords{evidence: "local-athena-suspects.csv", who: "suspicious clients' addresses", from: "from alb_logs", desc: "Suspicious clients", warn: "they are\n# leads.", scope: wafCloudFront}
	b := newBlocklist(blockAWS)
	b.IPv4, b.IPv6 = []string{"203.0.113.50/32", "198.51.100.7/32"}, []string{"2001:db8::7/128"}
	b.terraform(words)
	want := `# Suspicious clients' addresses, for Terraform. Made by local-athena
# from alb_logs.
#
# Look at the evidence (local-athena-suspects.csv) first: they are
# leads.
#
# An IP set blocks nobody by itself. A rule of your aws_wafv2_web_acl does,
# with a priority of its own that is lower than those of the rules that let
# people in:
#
#   rule {
#     name     = "local-athena-blocklist-ipv4"
#     priority = 0
#     action {
#       block {}
#     }
#     statement {
#       ip_set_reference_statement {
#         arn = aws_wafv2_ip_set.local_athena_blocklist_ipv4.arn
#       }
#     }
#     visibility_config {
#       cloudwatch_metrics_enabled = true
#       metric_name                = "local-athena-blocklist-ipv4"
#       sampled_requests_enabled   = true
#     }
#   }
#   rule {
#     name     = "local-athena-blocklist-ipv6"
#     priority = 1
#     action {
#       block {}
#     }
#     statement {
#       ip_set_reference_statement {
#         arn = aws_wafv2_ip_set.local_athena_blocklist_ipv6.arn
#       }
#     }
#     visibility_config {
#       cloudwatch_metrics_enabled = true
#       metric_name                = "local-athena-blocklist-ipv6"
#       sampled_requests_enabled   = true
#     }
#   }
#
# CloudFront's IP sets are in us-east-1. If your provider is for another
# region, add region = "us-east-1" to each (AWS provider 6 or later), or
# provider = aws.NAME for one of yours that is.

resource "aws_wafv2_ip_set" "local_athena_blocklist_ipv4" {
  name               = "local-athena-blocklist-ipv4"
  description        = "Suspicious clients"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses = [
    "203.0.113.50/32",
    "198.51.100.7/32",
  ]
}

resource "aws_wafv2_ip_set" "local_athena_blocklist_ipv6" {
  name               = "local-athena-blocklist-ipv6"
  description        = "Suspicious clients"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV6"
  addresses = [
    "2001:db8::7/128",
  ]
}
`
	if len(b.Files) != 1 || b.Files[0].Name != "local-athena-blocklist.tf" || b.Files[0].Text != want ||
		b.Files[0].What != "For Terraform, instead of the scripts: the IP set of the 2 IPv4 addresses and the IP set of the 1 IPv6 address" {
		t.Errorf("got %s\n%s\nwant\n%s", b.Files[0].What, b.Files[0].Text, want)
	}
	if len(b.Steps) != 1 || b.Steps[0].Run[0] != "terraform plan" || len(b.Notes) != 1 {
		t.Errorf("%+v %q", b.Steps, b.Notes)
	}

	// Scanners: the rule group, and nothing for the WAF where it can't see
	// them.
	b = newBlocklist(blockAWS)
	b.IPv4, b.Scanners = []string{"203.0.113.9/32"}, []string{"203.0.113.9/32"}
	words.scope = ""
	b.terraform(words)
	want = `resource "aws_networkfirewall_rule_group" "local_athena_blocklist" {
  name        = "local-athena-blocklist"
  description = "Suspicious clients"
  type        = "STATEFUL"
  capacity    = 10
  rule_group {
    rule_variables {
      ip_sets {
        key = "LOCAL_ATHENA_BLOCKLIST"
        ip_set {
          definition = [
            "203.0.113.9/32",
          ]
        }
      }
    }
    rules_source {
      rules_string = "drop ip $LOCAL_ATHENA_BLOCKLIST any -> any any (msg:\"on the local-athena blocklist\"; sid:1926001; rev:1;)"
    }
    stateful_rule_options {
      rule_order = "STRICT_ORDER"
    }
  }
}
`
	if len(b.Files) != 1 || !strings.HasSuffix(b.Files[0].Text, "\n\n"+want) || strings.Contains(b.Files[0].Text, "wafv2") ||
		!strings.Contains(b.Files[0].Text, "#     resource_arn = aws_networkfirewall_rule_group.local_athena_blocklist.arn\n") {
		t.Errorf("scanners: %+v", b.Files)
	}
	b = newBlocklist(blockAWS)
	b.terraform(words)
	if len(b.Files)+len(b.Steps)+len(b.Notes) != 0 {
		t.Errorf("nobody: %+v", b)
	}
}

func TestTerraformRules(t *testing.T) {
	const top = `# A rule for the aws_wafv2_web_acl you have in Terraform: paste it into that
# resource, with a priority none of its other rules has. It only counts, until
# you change count {} to block {}.
rule {
  name     = "NAME"
  priority = 1
  action {
    count {}
  }
  statement {
`
	const end = `  }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "NAME"
    sampled_requests_enabled   = true
  }
}
`
	check := func(what string, f *BlocklistFile, err error, name, file, want string) {
		t.Helper()
		if want = strings.ReplaceAll(top, "NAME", name) + want + strings.ReplaceAll(end, "NAME", name); err != nil || f == nil || f.Text != want || f.Name != file {
			t.Errorf("%s: %+v %v\nwant\n%s", what, f, err, want)
		}
	}
	print := func(kind, fp string) BotPrint { return BotPrint{Kind: kind, Fingerprint: fp, In: true} }
	const one = `    byte_match_statement {
      positional_constraint = "EXACTLY"
      search_string         = "t13d1713h1_cccccccccccc_000000000003"
      field_to_match {
        ja4_fingerprint {
          fallback_behavior = "NO_MATCH"
        }
      }
      text_transformation {
        priority = 0
        type     = "NONE"
      }
    }
`
	r := &BotRule{Name: "bots", Fingerprints: []BotPrint{print("JA4", "t13d1713h1_cccccccccccc_000000000003"), {Fingerprint: "not in it"}}}
	_, f, err := botRuleFiles(r)
	check("a bot", f, err, "bots", "local-athena-bot-rule.tf.txt", one)
	r.Fingerprints = append(r.Fingerprints, print("JA3", "773906b0efdefa24a7f2b8eb6985bf37"))
	_, f, err = botRuleFiles(r)
	in := func(s string) string {
		return "      " + strings.TrimSuffix(strings.ReplaceAll(s, "\n", "\n    "), "    ")
	}
	two := strings.NewReplacer("t13d1713h1_cccccccccccc_000000000003", "773906b0efdefa24a7f2b8eb6985bf37", "ja4_", "ja3_").Replace(one)
	check("two bots", f, err, "bots", "local-athena-bot-rule.tf.txt", "    or_statement {\n      statement {\n    "+strings.TrimPrefix(in(one), "      ")+"      }\n      statement {\n    "+strings.TrimPrefix(in(two), "      ")+"      }\n    }\n")

	_, f, err = rateRuleFiles(&RateLimit{Name: "rate", Limit: 300, Window: 300}, rateMatched{exact: `/a"${b}`})
	check("a page", f, err, "rate", "local-athena-rate-rule.tf.txt", `    rate_based_statement {
      limit                 = 300
      evaluation_window_sec = 300
      aggregate_key_type    = "IP"
      scope_down_statement {
        byte_match_statement {
          positional_constraint = "EXACTLY"
          search_string         = "/a\"$${b}"
          field_to_match {
            uri_path {}
          }
          text_transformation {
            priority = 0
            type     = "URL_DECODE"
          }
          text_transformation {
            priority = 1
            type     = "NORMALIZE_PATH"
          }
        }
      }
    }
`)
	_, f, err = rateRuleFiles(&RateLimit{Name: "rate", Limit: 100, Window: 60, By: rateByPrint, Print: "JA4"}, rateMatched{regex: `^/items/[0-9]+$`, plain: true})
	check("pages by fingerprint", f, err, "rate", "local-athena-rate-rule.tf.txt", `    rate_based_statement {
      limit                 = 100
      evaluation_window_sec = 60
      aggregate_key_type    = "CUSTOM_KEYS"
      custom_key {
        ja4_fingerprint {
          fallback_behavior = "NO_MATCH"
        }
      }
      scope_down_statement {
        regex_match_statement {
          regex_string = "^/items/[0-9]+$"
          field_to_match {
            uri_path {}
          }
          text_transformation {
            priority = 0
            type     = "NONE"
          }
        }
      }
    }
`)
}

const tfFile = `variable "office" { default = "192.0.2.1/32" }

resource "aws_wafv2_web_acl" "main" {
  description = "for 198.51.100.200/32"
}

resource "aws_wafv2_ip_set" "bad" { // 203.0.113.77/32
  name = "bad"
  scope = "CLOUDFRONT" # not "REGIONAL"
  addresses = [
    # the first ones, 203.0.113.99/32
    "203.0.113.50/32", // since May
    "203.0.113.51/32", "203.0.113.52/32",
    "2001:0db8:0000:0000:0000:0000:0000:0007/128"
  ]
  tags = { Note = "has // and 203.0.113.50/32 in it, and 203.0.113.98/32", Of = "203.0.113.999" }
}

  resource "aws_wafv2_ip_set" "one" {
    scope     = "CLOUDFRONT"
    addresses = ["198.51.100.7/32"]
  }

output "x" { value = "203.0.113.50/32" }
`

func TestParseTerraform(t *testing.T) {
	l, err := parseBlocked(tfFile)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range l.addrs {
		got = append(got, p.String())
	}
	if l.kind != "waf" || l.scope != wafCloudFront || l.tf == nil || l.unread != 1 || strings.Join(got, " ") != "203.0.113.50/32 203.0.113.51/32 203.0.113.52/32 2001:db8::7/128 198.51.100.7/32" {
		t.Errorf("%+v %q", l, got)
	}
	off := map[netip.Prefix]bool{}
	for _, p := range []string{"203.0.113.50/32", "203.0.113.52/32", "2001:db8::7/128", "198.51.100.7/32", "192.0.2.1/32", "203.0.113.99/32"} {
		off[netip.MustParsePrefix(p)] = true
	}
	text, n := l.tf.without(off)
	want := strings.NewReplacer(`    "203.0.113.50/32", // since May
`, "", `"203.0.113.51/32", "203.0.113.52/32",`, `"203.0.113.51/32",`, `    "2001:0db8:0000:0000:0000:0000:0000:0007/128"
`, "", `["198.51.100.7/32"]`, `[]`).Replace(tfFile)
	if n != 4 || text != want {
		t.Errorf("%d gone:\n%s\nwant\n%s", n, text, want)
	}

	// Its own file, a rule group, and the addresses elsewhere in it.
	b := newBlocklist(blockAWS)
	b.Scanners = []string{"203.0.113.9/32"}
	b.terraform(blockWords{who: "x", desc: "y"})
	if l, err = parseBlocked(b.Files[0].Text); err != nil || l.kind != "firewall" || l.scope != "" || len(l.addrs) != 1 || l.unread != 0 {
		t.Errorf("ours: %+v %v", l, err)
	}
	if text, n = l.tf.without(map[netip.Prefix]bool{netip.MustParsePrefix("203.0.113.9/32"): true}); n != 1 || strings.Contains(text, "203.0.113.9") || !strings.Contains(text, "definition = [\n          ]\n") {
		t.Errorf("ours without it: %d\n%s", n, text)
	}
	if l, err = parseBlocked("locals {\n  bad = [\"203.0.113.50/32\"]\n}\nresource \"aws_wafv2_ip_set\" \"x\" {\n  scope = \"REGIONAL\"\n  addresses = local.bad\n}\n"); err != nil || len(l.addrs) != 1 || l.tf != nil || l.kind != "waf" || l.scope != wafRegional {
		t.Errorf("a variable: %+v %v", l, err)
	}
	if l := parseTerraform("resource \"aws_wafv2_ip_set\" \"x\" {\n  addresses = [\"203.0.113.50/32\"]\n"); l != nil {
		t.Errorf("no end: %+v", l)
	}
}

func TestUnblockTerraform(t *testing.T) {
	e := unblockLogs(t, 40, Options{})
	u, err := e.Unblock(context.Background(), UnblockRequest{List: "resource \"aws_wafv2_ip_set\" \"bad\" {\n  scope = \"REGIONAL\"\n  addresses = [\n    \"192.0.2.77/32\", # never seen\n    \"192.0.2.78/32\",\n  ]\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Kind != "waf" || u.Quiet != 2 || len(u.Files) != 2 || u.Files[1].Name != "local-athena-unblock.tf" || u.Files[1].What != "Your Terraform file without 2 addresses that went quiet" ||
		u.Files[1].Text != "resource \"aws_wafv2_ip_set\" \"bad\" {\n  scope = \"REGIONAL\"\n  addresses = [\n  ]\n}\n" || len(u.Steps) != 1 || u.Steps[0].Run[0] != "terraform plan" {
		t.Errorf("%+v", u)
	}
	// Named and numbered by what AWS says of it.
	u, err = e.Unblock(context.Background(), UnblockRequest{List: `{"IPSet": {"Name": "bad", "Id": "11111111-2222-3333-4444-555555555555", "ARN": "arn:aws:wafv2:us-east-1:123456789012:global/ipset/bad/11111111-2222-3333-4444-555555555555", "Addresses": ["192.0.2.77/32"]}}`})
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Steps) != 1 || u.Steps[0].Run[0] != "sh local-athena-unblock.sh bad 11111111-2222-3333-4444-555555555555 CLOUDFRONT" || !strings.Contains(u.Files[1].Text, "scope=${3:-CLOUDFRONT}") {
		t.Errorf("%+v", u.Steps)
	}
}

// The files are for CloudFront where the logs are its, unless asked
// otherwise.
func TestBlocklistScope(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	lines := []string{"#Version: 1.0", "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status x-edge-result-type x-host-header"}
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php", "/backup.sql"} {
		lines = append(lines, "2026-12-15\t10:00:00\tIAD\t100\t203.0.113.1\tGET\td1.cloudfront.net\t"+p+"\t404\tError\twww.example.com")
	}
	writeGz(t, filepath.Join(dir, "cf/E1.2026-12-15-10.a1.gz"), lines...)
	only := load(t, Options{Source: dir})
	ask := func(e *Engine, table, scope, want string) *Blocklist {
		t.Helper()
		b, err := e.Blocklist(ctx, BlocklistRequest{DashboardRequest: DashboardRequest{Table: table, Last: -1}, Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		files := blockFiles(b)
		if b.Scope != want || !strings.Contains(files["local-athena-blocklist-ipv4.json"], `"Scope": "`+want+`"`) || !strings.Contains(files["local-athena-blocklist.sh"], "scope=${3:-"+want+"}") ||
			!strings.Contains(files["local-athena-blocklist.tf"], `scope              = "`+want+`"`) || b.Steps[1].Run[0] != "sh local-athena-blocklist.sh IP_SET_NAME IP_SET_ID "+want ||
			strings.Contains(b.Steps[0].Run[0], "--region us-east-1") != (want == wafCloudFront) || !strings.Contains(b.Notes[0], "(scope "+want+")") {
			t.Errorf("%s %s: %+v", table, scope, b)
		}
		return b
	}
	if b := ask(only, "cloudfront_logs", "", wafCloudFront); b.Steps[0].Run[0] != "aws wafv2 create-ip-set --region us-east-1 --cli-input-json file://local-athena-blocklist-ipv4.json" {
		t.Errorf("%+v", b.Steps)
	}
	ask(only, "cloudfront_logs", "regional", wafRegional)

	// Of what was reported, only if nothing else is here.
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for _, p := range []string{"/.env", "/.git/config", "/wp-login.php"} {
		lines = append(lines[:0:0], changeLine(at, "203.0.113.2", browser, "10.0.0.1:80", p, 404, 0.01))
	}
	if got := scopeOf(only.tablesNow()...); got != wafCloudFront {
		t.Errorf("only CloudFront: %s", got)
	}
	writeGz(t, filepath.Join(dir, "alb/a.log.gz"), lines...)
	both := load(t, Options{Source: dir})
	if got := scopeOf(both.tablesNow()...); got != wafRegional {
		t.Errorf("both: %s", got)
	}
	ask(both, "cloudfront_logs", "", wafCloudFront)
	if _, err := both.ReportedBlocklist(ctx, "", "elsewhere"); err == nil {
		t.Error("an odd scope accepted")
	}
}
