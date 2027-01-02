package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestCountryRule(t *testing.T) {
	dir := mapLogs(t)
	ctx := context.Background()
	about := func(r *CountryRule) string {
		out := []string{fmt.Sprintf("%s %s %d", r.Table, r.Kind, r.Requests)}
		for _, c := range r.Countries {
			out = append(out, fmt.Sprintf("%s %d %d %d %d %d %v", c.Code, c.Requests, c.Let, c.Addresses, c.Known, c.Users, c.Served))
		}
		return strings.Join(out, "\n")
	}
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := load(t, Options{Source: dir, GeoIP: mapGeo(t), Lazy: lazy, Countries: []string{"US"}, Allowlist: allowOpen(t, "198.51.100.2")})
			ask := func(table string, f DashboardFilter, codes ...string) *CountryRule {
				t.Helper()
				r, err := e.CountryRule(ctx, CountryRuleRequest{DashboardRequest{Table: table, Last: -1, Filter: f}, codes})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			// What it would match is of all that the log has in the range,
			// whatever the filters are; the one on the allowlist too. Only jane
			// was in from there by the end of the ALB's log.
			r := ask("", DashboardFilter{Status: "5xx", Country: "FR"}, "de", "US", "DE")
			if got, want := about(r), "alb_logs http 202\nDE 60 21 6 1 0 false\nUS 120 120 4 0 1 true"; got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
			if r.Name != "local-athena-countries-2026-12-10" || r.UsersFrom != "cloudwatch_logs" || len(r.WebACLs) != 0 || len(r.Notes) != 0 || r.Cloudflare != "" {
				t.Errorf("%+v", r)
			}
			// The rule, which only counts.
			var rule struct {
				Name      string
				Priority  int
				Action    map[string]map[string]any
				Statement map[string]map[string][]string
			}
			if err := json.Unmarshal([]byte(r.File.Text), &rule); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(rule) != "{local-athena-countries-2026-12-10 1 map[Count:map[]] map[GeoMatchStatement:map[CountryCodes:[DE US]]]}" || r.File.Name != "local-athena-country-rule.json" {
				t.Errorf("%s\n%v", r.File.Text, rule)
			}
			if tf := r.Terraform.Text; r.Terraform.Name != "local-athena-country-rule.tf.txt" || !strings.Contains(tf, "geo_match_statement {\n") || !strings.Contains(tf, `country_codes = ["DE", "US"]`) || !strings.Contains(tf, "count {}") {
				t.Errorf("%s:\n%s", r.Terraform.Name, tf)
			}
			// WAF's log says the country itself, and which web ACL it was.
			r = ask("waf_logs", DashboardFilter{}, "FR", "JP")
			if got, want := about(r), "waf_logs waf 17\nFR 15 0 1 0 0 false\nJP 0 0 0 0 0 false"; got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
			if len(r.WebACLs) != 1 || r.WebACLs[0].Requests != 15 {
				t.Errorf("web ACLs: %v", r.WebACLs)
			}
			// From the map of a log without requests, those of the one with them.
			if r = ask("cloudwatch_logs", DashboardFilter{}, "BR"); about(r) != "alb_logs http 202\nBR 20 20 1 0 0 false" {
				t.Errorf("got\n%s", about(r))
			}
			if m, err := e.ClientMap(ctx, MapRequest{DashboardRequest: DashboardRequest{Table: "cloudwatch_logs", Last: -1}}); err != nil || m.RuleTable != "alb_logs" {
				t.Errorf("%v %v", m, err)
			}
			for codes, want := range map[string]string{"": "pick a country", "-": "not a country", "EU": "not a country", `"]}`: "not a country", "F": "not a country", " R": "not a country", strings.ReplaceAll(strings.TrimSpace(wafCountries), " ", ","): "50 countries at most"} {
				var list []string
				if codes != "" {
					list = strings.Split(codes, ",")
				}
				if _, err := e.CountryRule(ctx, CountryRuleRequest{DashboardRequest{Last: -1}, list}); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%q: %v", codes, err)
				}
			}
		})
	}
	// Without GeoIP data, only WAF's log can tell.
	e := load(t, Options{Source: dir})
	if _, err := e.CountryRule(ctx, CountryRuleRequest{DashboardRequest{Last: -1}, []string{"DE"}}); err == nil || !strings.Contains(err.Error(), "geoip download") {
		t.Errorf("no GeoIP: %v", err)
	}
	if r, err := e.CountryRule(ctx, CountryRuleRequest{DashboardRequest{Table: "waf_logs", Last: -1}, []string{"FR"}}); err != nil || about(r) != "waf_logs waf 17\nFR 15 0 1 0 0 false" || r.UsersFrom != "" {
		t.Errorf("no GeoIP, WAF: %v %v", r, err)
	}
}

// Someone who was in from two of the countries is one user of them all.
func TestCountryRuleUsers(t *testing.T) {
	dir := mapLogs(t)
	l := &loginLines{t: t}
	l.worked(20*time.Minute, "jane", "198.51.100.1")
	l.worked(21*time.Minute, "max", "198.51.100.1")
	l.failed(22*time.Minute, "kim", "198.51.100.1")
	l.write(dir, "more")
	e := load(t, Options{Source: dir, GeoIP: mapGeo(t)})
	r, err := e.CountryRule(context.Background(), CountryRuleRequest{DashboardRequest{Last: -1}, []string{"DE", "US", "BR"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(r.Countries[0].Users, r.Countries[1].Users, r.Countries[2].Users, r.Users); got != "2 1 0 2" {
		t.Errorf("users %s, want 2 1 0 2", got)
	}
}

// Every country AWS has a code for can be in a rule, and each kind of log
// says what the rule is good for there.
func TestCountryRuleLogs(t *testing.T) {
	if n := len(strings.Fields(wafCountries)); n != 250 {
		t.Errorf("%d countries", n)
	}
	for _, tt := range []struct{ format, cloudflare, note string }{
		{"cloudfront", "", ""},
		{"elb", "", "A Classic Load Balancer can't have a web ACL"},
		{"web", "", "These are nginx's logs"},
		{"cloudflare", `(ip.src.country in {"BR" "DE"})`, ""},
	} {
		dir := t.TempDir()
		if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 200, Format: tt.format}); err != nil {
			t.Fatal(err)
		}
		e := load(t, Options{Source: dir, Format: tt.format, GeoIP: mapGeo(t)})
		r, err := e.CountryRule(context.Background(), CountryRuleRequest{DashboardRequest{Last: -1}, []string{"BR", "DE"}})
		if err != nil {
			t.Errorf("%s: %v", tt.format, err)
			continue
		}
		if r.Cloudflare != tt.cloudflare || (tt.note == "") != (len(r.Notes) == 0) || tt.note != "" && !strings.Contains(r.Notes[0], tt.note) || r.Requests == 0 || (r.File == nil) != (tt.cloudflare != "") {
			t.Errorf("%s: %q %q %d requests", tt.format, r.Cloudflare, r.Notes, r.Requests)
		}
	}
}
