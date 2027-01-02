package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The rule leaves alone the addresses on the allowlist, and says so; what it
// writes reads back as such a rule.
func TestCountrySpare(t *testing.T) {
	ctx := context.Background()
	dir := mapLogs(t)
	yes, no := true, false
	// 198.51.100.x is Germany's, and 192.0.2.7 Brazil's.
	list := allowOpen(t, "198.51.100.2", "path:/health", "ua:\"probe\" 198.51.100.3 until:2099-01-01", "asn:64500", "192.0.2.0/25", "192.0.2.7", "2001:db8:5::/48")
	for _, lazy := range []bool{false, true} {
		e := load(t, Options{Source: dir, GeoIP: mapGeo(t), Lazy: lazy, Allowlist: list})
		ask := func(table string, known *bool, only, shared bool, codes ...string) *CountryRule {
			t.Helper()
			r, err := e.CountryRule(ctx, CountryRuleRequest{DashboardRequest: DashboardRequest{Table: table, Last: -1}, Countries: codes, Only: only, KnownGood: known, Shared: shared})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		about := func(r *CountryRule) string {
			c := r.Countries[0]
			if r.Only {
				c = *r.Matched
			}
			s := fmt.Sprintf("%s %d of %d, %d addresses, %d known, %d users", c.Code, c.Requests, r.Requests, c.Addresses, c.Known, r.Users)
			if p := r.Spare; p != nil {
				s += fmt.Sprintf("; %v %d from %d, %d entries %d paths %d until", p.On, p.Requests, p.Addresses, p.Entries, p.Paths, p.Until)
			}
			return s
		}
		for _, c := range []struct {
			known  *bool
			only   bool
			shared bool
			codes  string
			want   string
		}{
			{nil, false, false, "DE", "DE 38 of 202, 4 addresses, 0 known, 0 users; true 22 from 2, 6 entries 1 paths 1 until"},
			{&no, false, false, "DE", "DE 60 of 202, 6 addresses, 1 known, 0 users; false 22 from 2, 6 entries 1 paths 1 until"},
			{nil, false, false, "US", "US 120 of 202, 4 addresses, 0 known, 1 users; false 0 from 0, 6 entries 1 paths 1 until"},
			{&yes, false, false, "US", "US 120 of 202, 4 addresses, 0 known, 1 users; true 0 from 0, 6 entries 1 paths 1 until"},
			{nil, true, false, "US", " 40 of 202, 5 addresses, 0 known, 0 users; true 42 from 3, 6 entries 1 paths 1 until"},
			{nil, false, true, "DE", "DE 60 of 202, 6 addresses, 1 known, 0 users"},
		} {
			if got := about(ask("alb_logs", c.known, c.only, c.shared, c.codes)); got != c.want {
				t.Errorf("lazy=%v %+v:\n got %s\nwant %s", lazy, c, got, c.want)
			}
		}
		if lazy {
			continue
		}
		for _, only := range []bool{false, true} {
			r := ask("alb_logs", &yes, only, false, "US", "DE")
			var names []string
			for _, f := range r.Spare.Files {
				names = append(names, f.Name)
			}
			if got := strings.Join(names, " "); got != "local-athena-known-good-ipv4.json local-athena-known-good-ipv6.json local-athena-known-good.tf" {
				t.Errorf("files: %s", got)
			}
			var set struct {
				Name, Scope, IPAddressVersion string
				Addresses                     []string
			}
			if err := json.Unmarshal([]byte(r.Spare.Files[0].Text), &set); err != nil || fmt.Sprint(set) != "{local-athena-known-good-ipv4 REGIONAL IPV4 [192.0.2.0/25 198.51.100.2/32 198.51.100.3/32]}" {
				t.Errorf("%v %v", set, err)
			}
			if tf := r.Spare.Files[2].Text; !strings.Contains(tf, `resource "aws_wafv2_ip_set" "local_athena_known_good_ipv4" {`) || !strings.Contains(tf, `"2001:db8:5::/48",`) {
				t.Errorf("%s", tf)
			}
			if tf := r.Terraform.Text; !strings.Contains(tf, "arn = aws_wafv2_ip_set.local_athena_known_good_ipv6.arn\n") || !strings.Contains(tf, "asn_list = [64500]\n") || strings.Count(tf, "not_statement {") != 3+map[bool]int{true: 1}[only] {
				t.Errorf("%s", tf)
			}
			if steps := fmt.Sprint(r.Spare.Steps); !strings.Contains(steps, "create-ip-set --cli-input-json file://local-athena-known-good-ipv6.json --query Summary.ARN") || !strings.Contains(steps, "ARN_OF_local-athena-known-good-ipv4") || !strings.Contains(r.File.Text, `"ARN": "ARN_OF_local-athena-known-good-ipv4"`) {
				t.Errorf("%s\n%s", steps, r.File.Text)
			}
			notes := strings.Join(r.Notes, "\n")
			for _, want := range []string{"get past this rule only", "1 entry of the allowlist runs out on a day", "1 entry of the allowlist is for a path"} {
				if !strings.Contains(notes, want) {
					t.Errorf("no %q in\n%s", want, notes)
				}
			}
			for name, text := range map[string]string{"rule": r.File.Text, "terraform": r.Terraform.Text, "both": r.Spare.Files[2].Text + r.Terraform.Text} {
				if l, err := parseCountryRule(text); err != nil || l == nil || !l.spares || l.also || l.only != only || strings.Join(l.codes, " ") != "US DE" {
					t.Errorf("%s: %+v %v", name, l, err)
				}
				if _, err := parseBlocked(text); !errors.Is(err, ErrCountryList) {
					t.Errorf("%s as a block list: %v", name, err)
				}
			}
			for _, f := range r.Spare.Files {
				if _, err := parseBlocked(f.Text); !errors.Is(err, ErrSpareList) {
					t.Errorf("%s as a block list: %v", f.Name, err)
				}
			}
			// Once it blocks, those on the allowlist aren't said to get in.
			b, err := e.BlockCheck(ctx, BlockCheckRequest{List: r.File.Text, Last: -1})
			if err != nil {
				t.Fatal(err)
			}
			if b.Spares != true || !strings.Contains(strings.Join(b.Notes, "\n"), "leaves your known-good addresses alone") || strings.Contains(strings.Join(b.Notes, "\n"), "conditions") {
				t.Errorf("%v %q", b.Spares, b.Notes)
			}
			if got := placesText(b); !only && got != "DE: alb_logs 38 by 4, US: alb_logs 120 by 4 waf_logs 2 by 1" {
				t.Errorf("%s", got)
			} else if only && strings.Contains(got, "BR") {
				t.Errorf("%s", got) // its only one is on the allowlist
			}
		}
	}
	// Without an address on the allowlist there is nothing to leave alone.
	e := load(t, Options{Source: dir, GeoIP: mapGeo(t), Allowlist: allowOpen(t, "path:/health")})
	r := CountryRuleRequest{DashboardRequest: DashboardRequest{Table: "alb_logs", Last: -1}, Countries: []string{"DE"}}
	if got, err := e.CountryRule(ctx, r); err != nil || got.Spare != nil {
		t.Errorf("%v %v", got, err)
	}
	r.KnownGood = &yes
	if _, err := e.CountryRule(ctx, r); !errors.Is(err, errNothingKnown) {
		t.Errorf("%v", err)
	}
}

// Cloudflare takes the addresses in the expression, or a list's name when
// they are too many.
func TestCloudflareSpare(t *testing.T) {
	s := &spareList{ipv4: []string{"192.0.2.1/32", "198.51.100.0/24"}, ipv6: []string{"2001:db8::1/128"}, asns: []int64{64500, 64501}}
	const country = `not ip.src.country in {"US"}`
	got := s.cloudflare(country)
	if want := `(not ip.src.country in {"US"} and not ip.src in {192.0.2.1 198.51.100.0/24 2001:db8::1} and not ip.src.asnum in {64500 64501})`; got != want || len(s.Files) != 0 {
		t.Errorf("%s %v", got, s.Files)
	}
	for i := range 400 {
		s.ipv4 = append(s.ipv4, fmt.Sprintf("203.0.%d.%d/32", i/250, i%250))
	}
	got = s.cloudflare(country)
	if want := `(not ip.src.country in {"US"} and not ip.src in $local_athena_known_good and not ip.src.asnum in {64500 64501})`; got != want || len(s.Files) != 1 || strings.Count(s.Files[0].Text, "\n") != 403 || len(s.Steps) != 1 {
		t.Errorf("%s %v", got, s.Files)
	}
	if l, err := parseCountryRule(got); err != nil || !l.spares || l.also || !l.only {
		t.Errorf("%+v %v", l, err)
	}
	if s = (&spareList{asns: []int64{64500}}); s.cloudflare(country) != `(not ip.src.country in {"US"} and not ip.src.asnum in {64500})` {
		t.Errorf("%s", s.cloudflare(country))
	}
	// A rule of networks alone needs no IP set.
	if err := s.wafFiles(wafRegional, countryRuleFile); err != nil || len(s.Files)+len(s.Steps) != 0 {
		t.Errorf("%v %v", s.Files, err)
	}
	s = &spareList{asns: make([]int64, 101)}
	if s.fits() == nil {
		t.Error("101 networks fit")
	}
}

func TestOutermost(t *testing.T) {
	var in []netip.Prefix
	for _, s := range []string{"192.0.2.7/32", "192.0.2.0/24", "192.0.2.9/32", "198.51.100.1/32", "198.51.100.1/32", "2001:db8::/32", "2001:db8:1::/48", "10.1.2.3/8"} {
		in = append(in, netip.MustParsePrefix(s))
	}
	if got := fmt.Sprint(outermost(in)); got != "[10.0.0.0/8 192.0.2.0/24 198.51.100.1/32 2001:db8::/32]" {
		t.Error(got)
	}
}

// A watched rule keeps that it leaves the known-good ones alone, and the
// alert says nothing of them.
func TestSpareKept(t *testing.T) {
	store := filepath.Join(t.TempDir(), "x.blocklist.json")
	dir := mapLogs(t)
	in := func(list string, allow ...string) string {
		t.Helper()
		e := load(t, Options{Source: dir, GeoIP: mapGeo(t), BlockedPath: store, Allowlist: allowOpen(t, allow...)})
		k := keepRuleOf(t, e, BlockCheckRequest{List: list, From: "2026-12-10T10:00"})
		if k.Spares != strings.Contains(list, "except") {
			t.Errorf("%s: %+v", list, k)
		}
		b, err := os.ReadFile(store)
		if err != nil || strings.Contains(string(b), `"spares": true`) != k.Spares && strings.Contains(string(b), `"spares":true`) != k.Spares {
			t.Errorf("%s %v", b, err)
		}
		c, err := e.BlockCheck(context.Background(), BlockCheckRequest{Kept: true, Countries: true, Last: -1})
		if err != nil {
			t.Fatal(err)
		}
		return placesText(c)
	}
	for _, c := range []struct{ list, allow, want string }{
		{"DE", "198.51.100.2", "DE: alb_logs 60 by 6"},
		{"DE except allowlist", "198.51.100.2", "DE: alb_logs 46 by 5"},
		{"DE except allowlist", "path:/x", "DE: alb_logs 60 by 6"},
	} {
		if got := in(c.list, c.allow); got != c.want {
			t.Errorf("%s, %s: got %s, want %s", c.list, c.allow, got, c.want)
		}
	}
}

// placesText is how many requests from each country were seen, in which log,
// by how many addresses.
func placesText(b *BlockCheck) string {
	var out []string
	for _, a := range b.Addresses {
		s := a.Address + ":"
		for _, p := range a.Seen {
			s += fmt.Sprintf(" %s %d by %d", p.Table, p.Through+p.Stopped, p.Clients)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}
