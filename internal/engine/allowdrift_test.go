package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// awsSet is an IP set as aws wafv2 get-ip-set prints it.
func awsSet(name, version string, addrs ...string) string {
	b, _ := json.MarshalIndent(map[string]any{"IPSet": map[string]any{
		"Name": name, "Id": "a1b2c3d4-0000-4000-8000-000000000001", "ARN": "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/" + name + "/a1b2c3d4-0000-4000-8000-000000000001",
		"Description": "", "IPAddressVersion": version, "Addresses": append([]string{}, addrs...)}, "LockToken": "x"}, "", "    ")
	return string(b) + "\n"
}

const driftRule = `{"Name":"countries","Priority":1,"Action":{"Count":{}},"Statement":{"AndStatement":{"Statements":[
 {"GeoMatchStatement":{"CountryCodes":["DE","BR"]}},
 {"NotStatement":{"Statement":{"IPSetReferenceStatement":{"ARN":"arn:aws:wafv2:us-east-1:123456789012:regional/ipset/local-athena-known-good-ipv4/x"}}}},
 {"NotStatement":{"Statement":{"AsnMatchStatement":{"AsnList":[64500,64501]}}}}]}}}`

const driftTF = `# ours
resource "aws_wafv2_ip_set" "known4" {
  name               = "local-athena-known-good-ipv4"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses = [
    "198.51.100.2/32", # the partner
    "203.0.113.9/32",
  ]
}

resource "aws_wafv2_ip_set" "known6" {
  name               = "local-athena-known-good-ipv6"
  scope              = "REGIONAL"
  ip_address_version = "IPV6"
  addresses          = []
}

resource "aws_wafv2_ip_set" "bad" {
  name               = "blocklist"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = ["203.0.113.9/32"]
}
`

// The IP sets are read as the AWS CLI prints them, several after each other,
// out of Terraform, and as plain addresses.
func TestKnownSets(t *testing.T) {
	v4 := awsSet("local-athena-known-good-ipv4", "IPV4", "198.51.100.2/32", "192.0.2.0/25")
	v6 := awsSet("local-athena-known-good-ipv6", "IPV6", "2001:0db8:0005:0000:0000:0000:0000:0000/48")
	about := func(k *knownSets) string {
		var s []string
		for _, x := range k.sets {
			s = append(s, strings.TrimSpace(fmt.Sprintf("%s %s %s %v", x.Name, x.Scope, x.Version, x.addrs)))
		}
		return fmt.Sprintf("%s; %v %v", strings.Join(s, ", "), k.ruled, k.asns)
	}
	const both = "local-athena-known-good-ipv4 REGIONAL IPV4 [192.0.2.0/25 198.51.100.2/32], local-athena-known-good-ipv6 REGIONAL IPV6 [2001:db8:5::/48]; "
	for _, c := range []struct{ in, want string }{
		{v4 + v6, both + "false []"},
		{"[" + v4 + "," + v6 + "]", both + "false []"},
		{v4 + v6 + driftRule, both + "true [64500 64501]"},
		{driftRule + v4, strings.Split(both, ", ")[0] + "; true [64500 64501]"},
		{v4 + awsSet("blocklist", "IPV4", "203.0.113.9/32"), strings.Split(both, ", ")[0] + "; false []"},
		{awsSet("partners", "IPV4", "203.0.113.9/32"), "partners REGIONAL IPV4 [203.0.113.9/32]; false []"},
		{awsSet("partners", "IPV4"), "partners REGIONAL IPV4 []; false []"},
		{`{"Name":"local-athena-known-good-ipv4","Scope":"CLOUDFRONT","IPAddressVersion":"IPV4","Addresses":["198.51.100.2/32"]}`, "local-athena-known-good-ipv4 CLOUDFRONT IPV4 [198.51.100.2/32]; false []"},
		{`["198.51.100.2/32","2001:db8:5::/48"]`, "[198.51.100.2/32 2001:db8:5::/48]; false []"},
		{"198.51.100.2 # us\n192.0.2.0/25, 192.0.2.0/25\n", "[192.0.2.0/25 198.51.100.2/32]; false []"},
		{strings.Replace(driftTF, `= ["203.0.113.9/32"]`, "= var.blocked", 1), "local-athena-known-good-ipv4 REGIONAL IPV4 [198.51.100.2/32 203.0.113.9/32], local-athena-known-good-ipv6 REGIONAL IPV6 []; false []"},
		{driftTF, "local-athena-known-good-ipv4 REGIONAL IPV4 [198.51.100.2/32 203.0.113.9/32], local-athena-known-good-ipv6 REGIONAL IPV6 []; false []"},
	} {
		k, err := parseKnownSets(c.in)
		if err != nil {
			t.Errorf("%.60s: %v", c.in, err)
		} else if got := about(k); got != c.want {
			t.Errorf("%.60s:\n got %s\nwant %s", c.in, got, c.want)
		}
	}
	for _, c := range []struct {
		in   string
		want error
	}{
		{"", errNoSets}, {"hello there", errNoSets}, {`{"a":1}`, errNoSets},
		{v4 + `{"IPSet": {"Na`, errSetsCut}, {v4 + "oops", errSetsCut},
		{`{"NextMarker":"x","IPSets":[{"Name":"local-athena-known-good-ipv4","Id":"x","ARN":"y"}]}`, errSetsNamed},
		{driftRule, errOnlyRule}, {"BR,VN", errOnlyRule},
		{`(ip.src.country in {"BR"}) and not (ip.src in {203.0.113.7})`, errSetsCloud},
		{strings.Replace(driftTF, "= []", "= var.known", 1), errSetsElse},
		{strings.Replace(driftTF, "= []", "= toset(concat(var.known, []))", 1), errSetsElse},
		{strings.Replace(driftTF, "= []", "= [for x in var.known : x]", 1), errSetsElse},
		{strings.Replace(driftTF, `"203.0.113.9/32",`, `var.more, # "203.0.113.9/32"`, 1), errSetsElse},
		{strings.Replace(driftTF, `"203.0.113.9/32",`, `"${var.more}/32",`, 1), errSetsElse},
		{strings.Repeat("198.51.100.2\n", 3) + manyAddresses(maxKnownAddrs+1), errSetsTooMany},
	} {
		if _, err := parseKnownSets(c.in); !errors.Is(err, c.want) {
			t.Errorf("%.60s: %v, not %v", c.in, err, c.want)
		}
	}
}

func manyAddresses(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "10.%d.%d.%d\n", i>>16, i>>8&255, i&255)
	}
	return b.String()
}

func TestNetSpans(t *testing.T) {
	nets := func(s string) (out []netip.Prefix) {
		for _, x := range strings.Fields(s) {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	s := spansOf(nets("10.0.1.0/24 10.0.0.0/24 10.0.0.7/32 192.0.2.9/32 255.255.255.255/32 2001:db8::/33 2001:db8:8000::/33 ::/128"))
	for _, c := range []struct {
		net          string
		has, touches bool
	}{
		{"10.0.0.0/23", true, true}, // two halves are all of it
		{"10.0.0.0/22", false, true},
		{"10.0.1.255/32", true, true},
		{"10.0.2.0/32", false, false},
		{"192.0.2.0/24", false, true},
		{"0.0.0.0/32", false, false},
		{"255.255.255.254/31", false, true},
		{"2001:db8::/32", true, true},
		{"2001:db9::/32", false, false},
		{"::/127", false, true},
	} {
		if p := netip.MustParsePrefix(c.net); s.has(p) != c.has || s.touches(p) != c.touches {
			t.Errorf("%s: %v %v", c.net, s.has(p), s.touches(p))
		}
	}
}

// driftText is a comparison in a few lines.
func driftText(d *AllowDrift) string {
	var b strings.Builder
	for _, x := range d.Missing {
		fmt.Fprintf(&b, "missing %s line %d", x.Address, x.Line)
		if x.Country != "" {
			fmt.Fprintf(&b, " %s %v", x.Country, x.Blocked)
		}
		if x.Of > 0 {
			fmt.Fprintf(&b, " %d of %d", x.Ranges, x.Of)
		}
		if x.Part {
			b.WriteString(" part")
		}
		if x.NoSet {
			b.WriteString(" no set")
		}
		if x.Stopped > 0 {
			fmt.Fprintf(&b, " stopped %d", x.Stopped)
		}
		b.WriteString("\n")
	}
	for _, x := range d.Left {
		fmt.Fprintf(&b, "left %s %s %s", x.Address, x.Set, x.Why)
		if x.Until != "" {
			fmt.Fprintf(&b, " line %d until %s", x.Line, x.Until)
		}
		if len(x.Known) > 0 {
			fmt.Fprintf(&b, " has %v", x.Known)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// What is on the allowlist and not in the IP sets, and the other way round.
func TestAllowDrift(t *testing.T) {
	ctx := context.Background()
	dir := mapLogs(t)
	list := allowOpen(t,
		"198.51.100.2                      # in the IP set",
		"203.0.113.1                       # not in it, and blocked twice",
		"192.0.2.7                         # not in it, in a country that is blocked",
		"198.51.100.64/26                  # half in it",
		"198.51.100.65                     # in the one before",
		"path:/health",
		"asn:64500",
		"asn:64502",
		"3.3.3.0/25                        # in one that is wider",
		"2001:db8:5::/48",
		"203.0.113.200 until:2026-01-31    # ran out",
		"203.0.113.128/25 until:2026-02-28 # and so did this, later",
		"asn:64501 until:2026-03-01")
	sets := awsSet("local-athena-known-good-ipv4", "IPV4", "198.51.100.2/32", "198.51.100.64/27", "3.3.3.0/24", "203.0.113.200/32", "203.0.113.77/32")
	e := load(t, Options{Source: dir, GeoIP: mapGeo(t), Allowlist: list})
	ask := func(req AllowDriftRequest) *AllowDrift {
		t.Helper()
		d, err := e.AllowDrift(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	files := func(d *AllowDrift) string {
		var s []string
		for _, f := range d.Files {
			s = append(s, strings.TrimPrefix(f.Name, SpareName))
		}
		return strings.Join(s, " ")
	}
	d := ask(AllowDriftRequest{Sets: sets, Last: -1})
	want := `missing 203.0.113.1 line 2 US false stopped 2
missing 192.0.2.7 line 3 BR false
missing 198.51.100.64/26 line 4 DE false part
missing 2001:db8:5::/48 line 10 no set
left 203.0.113.200 local-athena-known-good-ipv4 ended line 12 until 2026-02-28
left 203.0.113.77 local-athena-known-good-ipv4 gone
left 3.3.3.0/24 local-athena-known-good-ipv4 wider has [3.3.3.0/25]
`
	if got := driftText(d); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if d.Entries != 9 || d.Paths != 1 || d.Ended != 1 || d.Stopped != 2 || files(d) != "-add.sh -remove.sh -check.csv" {
		t.Errorf("%d entries, %d paths, %d ended, %d stopped, files %s", d.Entries, d.Paths, d.Ended, d.Stopped, files(d))
	}
	notes := strings.Join(d.Notes, "\n")
	for _, s := range []string{"no IP set for IPv6", "give it after the IP sets, and this says", "add first, and then take off", "networks by number (asn:)", "1 entry of the allowlist is for a path"} {
		if !strings.Contains(notes, s) {
			t.Errorf("no %q in\n%s", s, notes)
		}
	}
	if steps := fmt.Sprint(d.Steps); !strings.Contains(steps, "sh local-athena-known-good-add.sh local-athena-known-good-ipv4 a1b2c3d4-0000-4000-8000-000000000001 REGIONAL]") || strings.Contains(steps, "IPV6") {
		t.Errorf("%s", steps)
	}
	// With the rule, it says what that blocks, and compares its networks.
	d = ask(AllowDriftRequest{Sets: sets + driftRule, Last: -1})
	got := driftText(d)
	for _, s := range []string{"missing 192.0.2.7 line 3 BR true\n", "missing 198.51.100.64/26 line 4 DE true part\n", "missing 203.0.113.1 line 2 US false stopped 2\n", "missing asn:64502 line 8\n", "left asn:64501  ended line 13 until 2026-03-01\n"} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q in\n%s", s, got)
		}
	}
	if notes := strings.Join(d.Notes, "\n"); !strings.Contains(notes, "add 64502, and take off 64501 there") || strings.Contains(notes, "give the rule after") {
		t.Errorf("%s", notes)
	}
	// An hour in which nothing was blocked of them, and a table of it.
	d = ask(AllowDriftRequest{Sets: sets, From: "2026-12-10T10:30", To: "2026-12-10T10:40"})
	if d.Stopped != 0 || d.From != "2026-12-10T10:30:00Z" {
		t.Errorf("%d from %s", d.Stopped, d.From)
	}
	if table := d.Files[2].Text; !strings.Contains(table, "missing,192.0.2.7,,,3,192.0.2.7,,BR,,0,\n") || !strings.Contains(table, "left over,203.0.113.200,local-athena-known-good-ipv4,ended,12,203.0.113.128/25 until:2026-02-28,2026-02-28,,,,\n") {
		t.Errorf("%s", table)
	}
	// All is well.
	d = ask(AllowDriftRequest{Sets: awsSet("a", "IPV4", "198.51.100.2/32", "203.0.113.1/32", "192.0.2.7/32", "198.51.100.64/27", "198.51.100.96/27", "3.3.3.0/25") + awsSet("b", "IPV6", "2001:db8:5::/48"), Last: -1})
	if driftText(d) != "" || len(d.Files)+len(d.Steps) != 0 {
		t.Errorf("%s %v", driftText(d), d.Steps)
	}
	if _, err := load(t, Options{Source: dir}).AllowDrift(ctx, AllowDriftRequest{Sets: sets}); !errors.Is(err, ErrNoAllowlist) {
		t.Errorf("%v", err)
	}
	if _, err := e.AllowDrift(ctx, AllowDriftRequest{Kept: true}); err == nil {
		t.Error("compared with none that are kept")
	}
}

// Without logs that tell, or with hidden addresses, it is still compared.
func TestAllowDriftNoLogs(t *testing.T) {
	dir := t.TempDir()
	l := &loginLines{t: t}
	l.worked(2*time.Minute, "jane", "203.0.113.1")
	l.write(dir, "shop")
	e := load(t, Options{Source: dir, Allowlist: allowOpen(t, "203.0.113.1")})
	d, err := e.AllowDrift(context.Background(), AllowDriftRequest{Sets: awsSet("a", "IPV4"), Last: -1})
	if err != nil {
		t.Fatal(err)
	}
	if got := driftText(d); got != "missing 203.0.113.1 line 1\n" || d.To != "" || !strings.Contains(strings.Join(d.Notes, "\n"), "No log here tells") {
		t.Errorf("%s %+v", got, d)
	}
	if table := d.Files[len(d.Files)-1].Text; !strings.Contains(table, "missing,203.0.113.1,,,1,203.0.113.1,,,,,\n") {
		t.Errorf("%s", table)
	}
}

// The scripts do what it says, and leave the IP sets as the allowlist is.
func TestAllowDriftScripts(t *testing.T) {
	e := load(t, Options{Source: mapLogs(t), Allowlist: allowOpen(t, "198.51.100.2", "203.0.113.1", "3.3.3.0/25", "2001:db8:5::/48")})
	d, err := e.AllowDrift(context.Background(), AllowDriftRequest{Last: -1,
		Sets: awsSet("known", "IPV4", "198.51.100.2/32", "3.3.3.0/24", "203.0.113.77/32") + awsSet("known6", "IPV6")})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(d.Steps[0].Run); got != "[sh local-athena-known-good-add.sh known a1b2c3d4-0000-4000-8000-000000000001 REGIONAL sh local-athena-known-good-add.sh known6 a1b2c3d4-0000-4000-8000-000000000001 REGIONAL]" {
		t.Errorf("%s", got)
	}
	if got := fmt.Sprint(d.Steps[1].Run); got != "[sh local-athena-known-good-remove.sh known a1b2c3d4-0000-4000-8000-000000000001 REGIONAL]" {
		t.Errorf("%s", got)
	}
	for i, want := range []string{"\nipv4='3.3.3.0/25\n203.0.113.1/32'\nipv6='2001:db8:5::/48 2001:0db8:0005:0000:0000:0000:0000:0000/48'\n", "\nipv4='3.3.3.0/24\n203.0.113.77/32'\nipv6=''\n"} {
		f := d.Files[i]
		if !strings.Contains(f.Text, want) || !strings.Contains(f.Text, "# Usage: sh "+f.Name+" ") {
			t.Errorf("%s:\n%s", f.Name, f.Text[:700])
		}
	}

	// Run one after the other, as the steps say, they leave the IP sets with
	// what the allowlist has.
	const was, both, now = "198.51.100.2/32\t3.3.3.0/24\t203.0.113.77/32", "198.51.100.2/32\t203.0.113.1/32\t203.0.113.77/32\t3.3.3.0/24\t3.3.3.0/25", `sent: ["198.51.100.2/32","203.0.113.1/32","3.3.3.0/25"]`
	inShells(t, d.Files[0].Text, func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		out, calls, code := run([]string{"FAKE_CURRENT=" + was}, "--yes", "known", "a1", "REGIONAL")
		if code != 0 {
			t.Errorf("add: %d %s", code, out)
		}
		hasAll(t, "add", calls, `sent: ["`+strings.ReplaceAll(both, "\t", `","`)+`"]`)
		if _, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT="}, "--yes", "known6", "a2", "REGIONAL"); code != 0 || !strings.Contains(calls, `sent: ["2001:db8:5::/48"]`) {
			t.Errorf("add, ipv6: %d %s", code, calls)
		}
		if out, calls, code = run([]string{"FAKE_CURRENT=" + was}, "known", "a1"); code == 0 || strings.Contains(calls, "update-ip-set") {
			t.Errorf("add, no answer: %d %s %s", code, out, calls)
		}
	})
	inShells(t, d.Files[1].Text, func(t *testing.T, run func([]string, ...string) (string, string, int)) {
		out, calls, code := run([]string{"FAKE_CURRENT=" + both}, "--yes", "known", "a1", "REGIONAL")
		if code != 0 {
			t.Errorf("remove: %d %s", code, out)
		}
		hasAll(t, "remove", calls, now)
		if out, calls, code = run([]string{"FAKE_VERSION=IPV6", "FAKE_CURRENT=2001:0db8:0005:0000:0000:0000:0000:0000/48"}, "--yes", "known6", "a2"); code != 0 || strings.Contains(calls, "update-ip-set") {
			t.Errorf("remove, ipv6: %d %s %s", code, out, calls)
		}
	})
}

// A Terraform file is changed where its IP sets are, and nowhere else.
func TestAllowDriftTerraform(t *testing.T) {
	e := load(t, Options{Source: mapLogs(t), Allowlist: allowOpen(t, "198.51.100.2", "203.0.113.1", "2001:db8:5::/48", "2001:db8:6::7")})
	ask := func(tf string) *AllowDrift {
		t.Helper()
		d, err := e.AllowDrift(context.Background(), AllowDriftRequest{Sets: tf, Last: -1})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := ask(driftTF)
	want := strings.NewReplacer(`  addresses = [
    "198.51.100.2/32", # the partner
    "203.0.113.9/32",
  ]`, `  addresses = [
    "203.0.113.1/32",
    "198.51.100.2/32", # the partner
  ]`, `addresses          = []
`, `addresses          = ["2001:db8:5::/48", "2001:db8:6::7/128"]
`).Replace(driftTF)
	if f := d.Files[0]; f.Name != "local-athena-known-good-changed.tf" || f.Text != want || f.What != "Your Terraform file, with 3 addresses added and without 1 that shouldn't be in it" {
		t.Errorf("%s %s\n%s", f.Name, f.What, f.Text)
	}
	if len(d.Files) != 2 || len(d.Steps) != 1 || d.Steps[0].Run[0] != "terraform plan" {
		t.Errorf("%d files, %v", len(d.Files), d.Steps)
	}
	if again := ask(d.Files[0].Text); driftText(again) != "" {
		t.Errorf("%s", driftText(again))
	}
	// One line, and a set that doesn't say which version it is for.
	one := strings.Replace(driftTF, "  ip_address_version = \"IPV4\"\n", "  ip_address_version = local.four\n", 1)
	d = ask(strings.Replace(one, "[\n    \"198.51.100.2/32\", # the partner\n    \"203.0.113.9/32\",\n  ]", `["198.51.100.2/32", "203.0.113.9/32"] # two`, 1))
	if f := d.Files[0]; !strings.Contains(f.Text, `  addresses = ["203.0.113.1/32", "198.51.100.2/32", ] # two`) || driftText(ask(f.Text)) != "" {
		t.Errorf("%s", f.Text)
	}
}

// The IP sets are kept next to the block list and the rule, and each goes
// without the others.
func TestKnownKept(t *testing.T) {
	ctx := context.Background()
	dir, path := mapLogs(t), filepath.Join(t.TempDir(), "x.blocklist.json")
	list := allowOpen(t, "198.51.100.2", "192.0.2.7")
	opts := Options{Source: dir, GeoIP: mapGeo(t), Allowlist: list, BlockedPath: path}
	e := load(t, opts)
	sets := awsSet("local-athena-known-good-ipv4", "IPV4", "198.51.100.2/32", "203.0.113.77/32")
	k, err := e.KeepKnownSets(sets)
	if err != nil || k.Addresses != 2 || k.File || len(k.Sets) != 1 || k.Sets[0].Name != "local-athena-known-good-ipv4" {
		t.Fatalf("%+v %v", k, err)
	}
	if b, _ := e.KeptBlocklist(); b != nil {
		t.Errorf("a block list: %+v", b)
	}
	if _, err := e.KeepKnownSets("BR,VN"); err == nil {
		t.Error("kept a rule as IP sets")
	}
	if _, err := e.KeepBlocklist(ctx, BlockCheckRequest{List: "203.0.113.1", Last: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.KeepCountryRule(ctx, BlockCheckRequest{List: "BR", Last: -1}); err != nil {
		t.Fatal(err)
	}
	d, err := load(t, opts).AllowDrift(ctx, AllowDriftRequest{Kept: true, Last: -1}) // another one
	if err != nil {
		t.Fatal(err)
	}
	if got := driftText(d); got != "missing 192.0.2.7 line 2 BR true\nleft 203.0.113.77 local-athena-known-good-ipv4 gone\n" || d.Kept == "" {
		t.Errorf("%s %s", got, d.Kept)
	}
	if err := e.ForgetBlocklist(); err != nil {
		t.Fatal(err)
	}
	if err := e.ForgetCountryRule(); err != nil {
		t.Fatal(err)
	}
	if k, err := e.KeptKnownSets(); err != nil || k == nil || k.Addresses != 2 {
		t.Errorf("%+v %v", k, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{`"198.51.100.2/32"`, `"x"`}, {`"IPV4"`, `"IPV5"`}, {`"REGIONAL"`, `"MOON"`}, {`"name": "local`, `"name": "; local`}, {`"of": "known-good"`, `"of": "countries"`}, {`"kept": "2`, `"kept": "x`}} {
		bad := strings.Replace(string(b), c[0], c[1], -1)
		if _, err := parseKept([]byte(bad)); err == nil || bad == string(b) {
			t.Errorf("%v: taken", c)
		}
	}
	if err := e.ForgetKnownSets(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
}

// A file with them is read again when it changes, and is whose they are.
func TestKnownFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sets.tf")
	put := func(s string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-48 * time.Hour)
	put(driftTF, at)
	opts := Options{Source: mapLogs(t), Allowlist: allowOpen(t, "198.51.100.2"), BlockedPath: filepath.Join(dir, "x.json"), KnownSets: file}
	e := load(t, opts)
	k, err := e.KeptKnownSets()
	if err != nil || !k.File || k.Addresses != 2 || k.Kept != at.UTC().Format(time.RFC3339) {
		t.Fatalf("%+v %v", k, err)
	}
	d, err := e.AllowDrift(context.Background(), AllowDriftRequest{Kept: true, Last: -1})
	if err != nil || driftText(d) != "left 203.0.113.9 local-athena-known-good-ipv4 gone\n" || d.Files[0].Name != driftTerraform {
		t.Errorf("%s %v", driftText(d), err)
	}
	put(strings.Replace(driftTF, "    \"203.0.113.9/32\",\n", "", 1), at.Add(time.Hour))
	if k, err := e.KeptKnownSets(); err != nil || k.Addresses != 1 || k.Kept != at.Add(time.Hour).UTC().Format(time.RFC3339) {
		t.Errorf("%+v %v", k, err)
	}
	if _, err := e.KeepKnownSets(driftTF); !errors.Is(err, ErrKnownFromFile) {
		t.Errorf("%v", err)
	}
	if err := e.ForgetKnownSets(); !errors.Is(err, ErrKnownFromFile) {
		t.Errorf("%v", err)
	}
	put("nothing", at.Add(2*time.Hour)) // half written: what there was stays
	if k, err := e.KeptKnownSets(); err != nil || k == nil || k.Addresses != 1 {
		t.Errorf("%+v %v", k, err)
	}
	if _, err := Open(opts); err == nil || !strings.Contains(err.Error(), "--known-good-sets: there is no IP set in that") {
		t.Errorf("%v", err)
	}
}

// A run with a key takes them over, and of two the one kept last stays.
func TestKnownSealed(t *testing.T) {
	dir := t.TempDir()
	key, err := sealed.NewKey(strings.Repeat("k", 44), "events")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	known := func(addr string, at time.Time) *keptKnown {
		k, err := parseKnownSets(addr)
		if err != nil {
			t.Fatal(err)
		}
		return keepKnown(k, at)
	}
	older, newer := known("198.51.100.2", now.Add(-time.Hour)), known("198.51.100.3", now)
	rule := keepRule(&countryList{codes: []string{"BR"}}, nil, now, now)
	for _, c := range []struct {
		there, was, want *keptList
		n                int
	}{
		{nil, (*keptList)(nil).put(keptRest{known: older}), (*keptList)(nil).put(keptRest{known: older}), 1},
		{(*keptList)(nil).put(keptRest{rule: rule, known: older}), (*keptList)(nil).put(keptRest{known: newer}), (*keptList)(nil).put(keptRest{rule: rule, known: newer}), 1},
		{(*keptList)(nil).put(keptRest{known: newer}), (*keptList)(nil).put(keptRest{rule: rule, known: older}), (*keptList)(nil).put(keptRest{rule: rule, known: newer}), 1},
	} {
		got, n, _ := joinKept(c.there, c.was)
		if n != c.n || !got.same(c.want) {
			t.Errorf("%d %+v", n, got)
		}
		path := filepath.Join(dir, fmt.Sprintf("%d.sealed", len(dir)+n))
		if err := saveBlocked(path, got, key); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); strings.Contains(string(b), "198.51.100") {
			t.Error("it is there in the clear")
		}
		if back, err := readBlocked(path, key); err != nil || !back.same(c.want) {
			t.Errorf("%+v %v", back, err)
		}
	}
}

// The digest says how far they are apart, in numbers and with no address, and
// only that of the newest day.
func TestKnownDigest(t *testing.T) {
	ctx := context.Background()
	e := load(t, Options{Source: mapLogs(t), GeoIP: mapGeo(t), BlockedPath: filepath.Join(t.TempDir(), "x.json"),
		Allowlist: allowOpen(t, "198.51.100.2", "192.0.2.7", "203.0.113.1", "203.0.113.200 until:2026-01-31")})
	from := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	digest := func(from time.Time) *Digest {
		t.Helper()
		d, err := e.Digest(ctx, from, from.AddDate(0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := digest(from); d.KnownGood != nil {
		t.Errorf("%+v", d.KnownGood)
	}
	if _, err := e.KeepKnownSets(awsSet("a", "IPV4", "198.51.100.2/32", "203.0.113.77/32", "203.0.113.200/32")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.KeepCountryRule(ctx, BlockCheckRequest{List: "BR", Last: -1}); err != nil {
		t.Fatal(err)
	}
	d := digest(from)
	if want := (DigestKnown{Missing: 2, Blocked: 1, Left: 2, Ended: 1, Stopped: 2, Kept: time.Now().UTC().Format(time.DateOnly)}); d.KnownGood == nil || !reflect.DeepEqual(*d.KnownGood, want) {
		t.Fatalf("%+v", d.KnownGood)
	}
	lines := strings.Join(d.KnownGood.lines(), "\n")
	if !strings.HasPrefix(lines, "2 entries of the allowlist aren't in the IP sets your country rule leaves alone, 1 from a country it blocks: 2 requests from them blocked that day\n2 addresses in those IP sets aren't on the allowlist, 1 of them because the entry ran out. The IP sets are from 20") {
		t.Errorf("%s", lines)
	}
	if s := strings.Join(d.Lines(), "\n"); !strings.Contains(s, lines) {
		t.Errorf("not in the digest:\n%s", s)
	}
	n := 0
	for _, s := range d.sections() {
		if s.Title == "Allowlist" {
			n = len(s.Lines)
		}
	}
	if b, _ := json.Marshal(d.KnownGood); n != 2 || strings.Contains(string(b), "192.0.2") || strings.Contains(lines, "192.0.2") {
		t.Errorf("%d lines, %s", n, b)
	}
	if d := digest(from.AddDate(0, 0, -2)); d.KnownGood != nil { // it is how they are now
		t.Errorf("%+v", d.KnownGood)
	}
	// One that is right says nothing, and one that can't be read says why.
	if _, err := e.KeepKnownSets("198.51.100.2 192.0.2.7 203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	if d := digest(from); d.KnownGood != nil {
		t.Errorf("%+v", d.KnownGood)
	}
	if got := (&DigestKnown{Error: "x\ny"}).lines(); len(got) != 1 || strings.Contains(got[0], "\n") {
		t.Errorf("%q", got)
	}
}
