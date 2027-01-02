package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseCountryRule(t *testing.T) {
	const (
		geo       = `{"GeoMatchStatement":{"CountryCodes":["BR","VN"]}}`
		spared    = `{"NotStatement":{"Statement":{"IPSetReferenceStatement":{"ARN":"arn:aws:wafv2:us-east-1:111122223333:regional/ipset/local-athena-known-good-ipv4/a1b2"}}}}`
		sparedASN = `{"NotStatement":{"Statement":{"AsnMatchStatement":{"AsnList":[64500]}}}}`
	)
	tfRule := func(arn, more string) string {
		if more != "" {
			more = "statement {\n" + more + "\n}\n"
		}
		return "statement {\n and_statement {\n statement {\n geo_match_statement {\n country_codes = [\"BR\"]\n}\n}\nstatement {\n not_statement {\n statement {\n ip_set_reference_statement {\n arn = " + arn + "\n}\n}\n}\n}\n" + more + "}\n}\n"
	}
	for _, c := range []struct {
		name, in, want string
		err            error
	}{
		{"codes", " br, VN\nBR # the noisy ones\n", "BR VN ", nil},
		{"one code", "BR", "BR ", nil},
		{"words", "no such rule", "", nil},
		{"an address", "BR 192.0.2.1", "", nil},
		{"rule", `{"Name":"x","Action":{"Block":{}},"Statement":` + geo + `}`, "BR VN waf", nil},
		{"web ACL", `{"WebACL":{"Rules":[{"Name":"ok","Action":{"Allow":{}},"Statement":{"GeoMatchStatement":{"CountryCodes":["US"]}}},{"Action":{"Count":{}},"Statement":` + geo + `}]},"LockToken":"1"}`, "BR VN waf", nil},
		{"with a path", `{"Action":{"Block":{}},"Statement":{"AndStatement":{"Statements":[` + geo + `,{"ByteMatchStatement":{"SearchString":"/login"}}]}}}`, "BR VN waf also", nil},
		{"all others", `{"Action":{"Block":{}},"Statement":{"NotStatement":{"Statement":` + geo + `}}}`, "BR VN waf only", nil},
		{"all others on a path", `{"Statement":{"AndStatement":{"Statements":[{"NotStatement":{"Statement":` + geo + `}},{"ByteMatchStatement":{"SearchString":"/login"}}]}}}`, "BR VN waf also only", nil},
		{"allowed, and the rest blocked", `{"DefaultAction":{"Block":{}},"Rules":[{"Action":{"Allow":{}},"Statement":` + geo + `}]}`, "BR VN waf only", nil},
		{"both ways", `[{"Statement":` + geo + `},{"Statement":{"NotStatement":{"Statement":{"GeoMatchStatement":{"CountryCodes":["US"]}}}}}]`, "BR VN waf", errBothWays},
		{"only codes", "only us, CA", "US CA  only", nil},
		{"not codes", "NOT US", "US  only", nil},
		{"allowed", `{"Action":{"Allow":{}},"Statement":` + geo + `}`, "", errLetsThose},
		{"terraform", "rule {\n action {\n  count {}\n }\n statement {\n  geo_match_statement {\n   country_codes = [\"BR\", \"VN\"] # \"US\"\n  }\n }\n}\n", "BR VN waf", nil},
		{"terraform, all others", "statement {\n not_statement {\n statement {\n geo_match_statement {\n country_codes = [\"BR\"]\n}}}}", "BR waf only", nil},
		{"terraform, both ways", "not_statement {\n statement {\n geo_match_statement {\n country_codes = [\"BR\"]\n}}}\nstatement {\n geo_match_statement {\n country_codes = [\"US\"]\n}}", "BR waf only", errBothWays},
		{"terraform, allowed", "action {\n allow {}\n}\nstatement {\n geo_match_statement {\n country_codes = [\"BR\"]\n}}", "", errLetsThose},
		{"cloudflare", `(ip.src.country in {"BR" "VN"})`, "BR VN cloudflare", nil},
		{"cloudflare, one", `(ip.geoip.country eq "BR" and http.request.uri.path eq "/login")`, "BR cloudflare also", nil},
		{"cloudflare, all others", `(not ip.src.country in {"US"})`, "US cloudflare only", nil},
		{"cloudflare, but two", `ip.src.country ne "US" and ip.src.country != "CA"`, "US CA cloudflare only", nil},
		{"cloudflare, both ways", `ip.src.country ne "US" and ip.src.country eq "CA"`, "US cloudflare only", errBothWays},
		{"but known good", `{"Action":{"Block":{}},"Statement":{"AndStatement":{"Statements":[` + geo + `,` + spared + `,` + sparedASN + `]}}}`, "BR VN waf spares", nil},
		{"all others but known good", `{"Statement":{"AndStatement":{"Statements":[` + spared + `,{"NotStatement":{"Statement":` + geo + `}}]}}}`, "BR VN waf only spares", nil},
		{"but known good, on a path", `{"Statement":{"AndStatement":{"Statements":[` + geo + `,` + spared + `,{"ByteMatchStatement":{"SearchString":"/login"}}]}}}`, "BR VN waf also spares", nil},
		{"but another IP set", `{"Statement":{"AndStatement":{"Statements":[` + geo + `,` + strings.Replace(spared, "local-athena-known-good-ipv4", "office", 1) + `]}}}`, "BR VN waf also", nil},
		{"terraform, but known good", tfRule("aws_wafv2_ip_set.local_athena_known_good_ipv4.arn", ""), "BR waf spares", nil},
		{"terraform, but known good, on a path", tfRule("aws_wafv2_ip_set.local_athena_known_good_ipv4.arn", "byte_match_statement {\n search_string = \"/login\"\n}"), "BR waf also spares", nil},
		{"terraform, but another IP set", tfRule("aws_wafv2_ip_set.office.arn", ""), "BR waf also", nil},
		{"cloudflare, but known good", `(ip.src.country in {"BR" "VN"} and not ip.src in {192.0.2.1 2001:db8::/32} and not ip.src.asnum in {64500})`, "BR VN cloudflare spares", nil},
		{"cloudflare, all others but known good", `(not ip.src.country in {"US"} and not ip.src in $local_athena_known_good)`, "US cloudflare only spares", nil},
		{"cloudflare, but known good, on a path", `(ip.src.country in {"BR"} and not ip.src in {192.0.2.1} and http.request.uri.path eq "/login")`, "BR cloudflare also spares", nil},
		{"codes but known good", "BR, VN except allowlist", "BR VN  spares", nil},
		{"only codes but known good", "only US except known good\n", "US  only spares", nil},
		{"other JSON", `{"IPSet":{"Addresses":[]}}`, "", nil},
	} {
		l, err := parseCountryRule(c.in)
		got := ""
		if l != nil {
			got = strings.Join(l.codes, " ") + " " + l.kind
			if l.also {
				got += " also"
			}
			if l.only {
				got += " only"
			}
			if l.spares {
				got += " spares"
			}
		}
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
		// Where a list of addresses is asked for, it says what this is.
		if _, err := parseBlocked(c.in); c.want != "" && c.err == nil && !errors.Is(err, ErrCountryList) || c.err != nil && !errors.Is(err, c.err) {
			t.Errorf("%s as a block list: %v", c.name, err)
		}
	}
	for in, want := range map[string]string{"BR, XX": `"XX" is not a country AWS WAF has a code for`, "uk": "the United Kingdom's code is GB"} {
		if _, err := parseBlocked(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
	// What the map makes.
	e := load(t, Options{Source: mapLogs(t), GeoIP: mapGeo(t)})
	for _, only := range []bool{false, true} {
		r, err := e.CountryRule(context.Background(), CountryRuleRequest{DashboardRequest: DashboardRequest{Last: -1}, Countries: []string{"BR", "DE"}, Only: only})
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{r.File.Text, r.Terraform.Text} {
			if l, err := parseCountryRule(text); err != nil || l == nil || !slices.Equal(l.codes, []string{"BR", "DE"}) || l.kind != "waf" || l.also || l.only != only {
				t.Errorf("%v %v\n%s", l, err, text)
			}
		}
	}
}

// checkedCountries is a check of a rule on countries in lines.
func checkedCountries(b *BlockCheck) string {
	at := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.Format("15:04")
	}
	var out []string
	for _, a := range b.Addresses {
		out = append(out, a.Address+" "+a.State)
		for _, p := range a.Seen {
			s := fmt.Sprintf("  %s %s: in %d %s, stopped %d %s, %d of %d", p.Table, p.State, p.Through, at(p.LastThrough), p.Stopped, at(p.LastStopped), p.Open, p.Clients)
			if p.Known > 0 {
				s += fmt.Sprintf(", %d known", p.Known)
			}
			out = append(out, strings.TrimRight(s+" "+strings.Join(p.Examples, ",")+" "+strings.Join(p.Why, "; "), " "))
		}
	}
	for _, u := range b.Users {
		out = append(out, strings.TrimRight(fmt.Sprintf("%s %v %v stopped %d %s, in %s, since %s %s", u.User, u.Countries, u.Addresses, u.Stopped, at(u.LastStopped), u.LastIn.Format("15:04"), at(u.Since), u.From), " "))
	}
	return strings.Join(out, "\n")
}

// countryBlock is a load balancer's log, its WAF's and an application's, over
// two hours: a rule on Brazil and Germany works in the second, and nothing
// stops Japan.
func countryBlock(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var lb, waf []string
	req := func(after time.Duration, ip, country, action string) {
		at := mapAt.Add(after)
		did := map[string]string{"BLOCK": "waf"}[action]
		if did == "" {
			did = "waf,forward"
		}
		lb = append(lb, wafALB(at, ip, did))
		waf = append(waf, strings.Replace(traceWAF(at, ip, fmt.Sprint("1-", len(waf)), action), `"country":"US"`, `"country":"`+country+`"`, 1))
	}
	for i := range 20 {
		at := time.Duration(i) * 2 * time.Minute
		req(at, fmt.Sprintf("192.0.2.%d", 1+i%4), "BR", "ALLOW")
		req(time.Hour+at, fmt.Sprintf("192.0.2.%d", 1+i%4), "BR", "BLOCK")
		req(time.Hour+at, fmt.Sprintf("192.0.2.%d", 200+i%3), "JP", "ALLOW")
		req(time.Hour+at, "203.0.113.9", "US", "ALLOW")
	}
	// For AWS this one is in Germany, whatever GeoIP says.
	for i := range 8 {
		req(time.Hour+time.Duration(i)*time.Minute, "203.0.113.77", "DE", "BLOCK")
	}
	// WAF's log has no word on these.
	for i := range 3 {
		lb = append(lb, wafALB(mapAt.Add(time.Hour+time.Duration(10+i)*time.Minute), "198.51.100.5", "forward"))
	}
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/10/1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lb...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/acl/2026/12/10/1_waflogs_us-east-1_acl_a.log.gz"), waf...)
	l := &loginLines{t: t}
	l.worked(10*time.Minute, "Ana", "192.0.2.1")
	l.worked(11*time.Minute, "rui", "192.0.2.50")
	l.worked(12*time.Minute, "jo", "192.0.2.51")
	l.worked(13*time.Minute, "kim", "192.0.2.201")
	l.worked(15*time.Minute, "max", "192.0.2.3") // and in again after the last that was stopped there
	l.failed(14*time.Minute, "lee", "192.0.2.2")
	l.worked(70*time.Minute, "jo", "203.0.113.9")
	l.worked(80*time.Minute, "ana", "203.0.113.9")
	l.worked(90*time.Minute, "pat", "203.0.113.9")
	l.worked(91*time.Minute, "kim", "192.0.2.201")
	l.worked(97*time.Minute, "max", "192.0.2.3")
	l.write(dir, "shop")
	return dir
}

// wafALB is a load balancer's line that says what AWS WAF did.
func wafALB(at time.Time, ip, did string) string {
	target, status := "10.0.0.1:80", 200
	if did == "waf" {
		target, status = "-", 403
	}
	return fmt.Sprintf(`https %s app/lb-a/1 %s:1000 %s 0.001 0.050 0.000 %d %d 10 100 "GET https://ex.com:443/ HTTP/1.1" "Mozilla/5.0" - - arn:tg "Root=1-1" "ex.com" "-" 0 %s "%s" "-" "-" "%s" "%d" "-" "-"`,
		at.Format("2006-01-02T15:04:05.000000Z"), ip, target, status, status, at.Format("2006-01-02T15:04:05.000000Z"), did, target, status)
}

func TestCountryCheck(t *testing.T) {
	ctx := context.Background()
	dir := countryBlock(t)
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			e := load(t, Options{Source: dir, GeoIP: countriesGeo(t), Lazy: lazy, Allowlist: allowOpen(t, "192.0.2.3")})
			check := func(list string, last int) *BlockCheck {
				t.Helper()
				b, err := e.BlockCheck(ctx, BlockCheckRequest{List: list, Last: last})
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			b := check("BR, DE, JP, VN", 3600)
			want := `JP through
  alb_logs through: in 20 11:38, stopped 0 -, 3 of 3 192.0.2.200,192.0.2.201,192.0.2.202 AWS WAF let it in
  waf_logs through: in 20 11:38, stopped 0 -, 3 of 3 192.0.2.200,192.0.2.201,192.0.2.202 no rule stopped or counted it
DE through
  alb_logs through: in 3 11:12, stopped 8 11:07, 1 of 2 198.51.100.5 no web ACL is in front of this load balancer
  waf_logs stopped: in 0 -, stopped 8 11:07, 0 of 1
BR stopped
  alb_logs stopped: in 0 -, stopped 20 11:38, 0 of 4, 1 known
  waf_logs stopped: in 0 -, stopped 20 11:38, 0 of 4, 1 known
VN unseen
Ana [BR] [192.0.2.1] stopped 5 11:32, in 10:10, since 11:20 US
rui [BR] [192.0.2.50] stopped 0 -, in 10:11, since -`
			if got := checkedCountries(b); got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
			if !b.Countries || b.Through != 2 || b.Stopped != 1 || b.Unseen != 1 || b.UsersFrom != "cloudwatch_logs" || b.Files[0].Name != countryCheckFile || !strings.HasPrefix(b.Files[0].Text, "country,state,") || strings.Contains(strings.ToLower(b.Files[0].Text), "ana") {
				t.Errorf("%+v", b)
			}
			if notes := strings.Join(b.Notes, "\n"); !strings.Contains(notes, "GeoIP database here") || strings.Contains(notes, "next to many") {
				t.Errorf("notes: %s", notes)
			}
			for _, f := range b.Fixes {
				if strings.Contains(f, "IP set") {
					t.Errorf("a rule on countries has none: %s", f)
				}
			}
			// One that lets in only the US is about all others there were.
			b = check("only US", 3600)
			if got, want := checkedCountries(b), strings.Replace(want, "VN unseen\n", "", 1); !strings.HasPrefix(got, want[:strings.Index(want, "\nAna")]) || !strings.Contains(got, "\nAna [BR]") || strings.Contains(got, "\nkim") {
				t.Errorf("only US: got\n%s", got)
			}
			if !b.Countries || fmt.Sprint(b.Only) != "[US]" || b.Through != 2 || b.Stopped != 1 || b.Unseen != 0 || !strings.Contains(strings.Join(b.Notes, "\n"), "no known country") {
				t.Errorf("only US: %+v", b)
			}
			// From before the rule was there on, what it stopped since tells.
			if b = check(`(ip.src.country in {"BR"})`, -1); b.Kind != blockCloudflare || b.Through != 1 {
				t.Errorf("another's rule: %s", checkedCountries(b))
			}
			b = check(`{"Action":{"Block":{}},"Statement":{"GeoMatchStatement":{"CountryCodes":["BR"]}}}`, -1)
			if got := checkedCountries(b); !strings.HasPrefix(got, "BR stopped\n  alb_logs stopped: in 20 10:38, stopped 20 11:38, 0 of 4, 1 known\n") {
				t.Errorf("all the logs:\n%s", got)
			}
		})
	}
	// Without GeoIP, WAF's word is all there is.
	e := load(t, Options{Source: dir})
	b, err := e.BlockCheck(ctx, BlockCheckRequest{List: "DE", Last: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if got := checkedCountries(b); got != "DE stopped\n  alb_logs stopped: in 0 -, stopped 8 11:07, 0 of 1\n  waf_logs stopped: in 0 -, stopped 8 11:07, 0 of 1" || !strings.Contains(strings.Join(b.Notes, "\n"), "geoip download") {
		t.Errorf("no GeoIP: %s\n%q", got, b.Notes)
	}
	// It can't be kept, or unblocked, as it has no addresses.
	e = load(t, Options{Source: dir, BlockedPath: filepath.Join(t.TempDir(), "kept.json")})
	if _, err := e.KeepBlocklist(ctx, BlockCheckRequest{List: "BR"}); !errors.Is(err, ErrCountryList) {
		t.Errorf("kept: %v", err)
	}
	if _, err := e.Unblock(ctx, UnblockRequest{List: "BR"}); !errors.Is(err, ErrCountryList) {
		t.Errorf("unblocked: %v", err)
	}
	// Nothing tells where anybody is.
	only := t.TempDir()
	if err := os.CopyFS(filepath.Join(only, "AWSLogs/1/elasticloadbalancing"), os.DirFS(filepath.Join(dir, "AWSLogs/1/elasticloadbalancing"))); err != nil {
		t.Fatal(err)
	}
	e = load(t, Options{Source: only})
	if _, err := e.BlockCheck(ctx, BlockCheckRequest{List: "BR"}); !errors.Is(err, ErrNoGeoIP) {
		t.Errorf("no GeoIP, no WAF: %v", err)
	}
	e = load(t, Options{Source: dir, GeoIP: countriesGeo(t), Hide: hideFile(t, nil, "addresses"), HideKey: hideKeyFor("k")})
	if _, err := e.BlockCheck(ctx, BlockCheckRequest{List: "BR"}); !errors.Is(err, errUnblockHidden) {
		t.Errorf("hidden: %v", err)
	}
}

// A few that GeoIP puts there and AWS doesn't are no hole in the rule.
func TestCountryCheckStray(t *testing.T) {
	dir := t.TempDir()
	var lb []string
	for i := range 120 {
		lb = append(lb, wafALB(mapAt.Add(time.Duration(i)*time.Second), fmt.Sprintf("192.0.2.%d", 1+i%20), "waf"))
	}
	for i := range 2 {
		lb = append(lb, wafALB(mapAt.Add(time.Duration(119+i)*time.Second), "192.0.2.99", "waf,forward"))
	}
	writeGz(t, filepath.Join(dir, "1_elasticloadbalancing_us-east-1_app.lb-a.50dc_20261210T1000Z_10.0.0.1_a.log.gz"), lb...)
	e := load(t, Options{Source: dir, GeoIP: countriesGeo(t)})
	b, err := e.BlockCheck(context.Background(), BlockCheckRequest{List: "BR"})
	if err != nil {
		t.Fatal(err)
	}
	if got := checkedCountries(b); got != "BR stopped\n  alb_logs stopped: in 2 10:02, stopped 120 10:01, 0 of 21" || !strings.Contains(strings.Join(b.Notes, "\n"), "next to many that were stopped") {
		t.Errorf("%s\n%q", got, b.Notes)
	}
}

// A rule that only counts stops nobody, and says so; Cloudflare's own log
// says which country its visitors are in, without GeoIP.
func TestCountryCheckWhy(t *testing.T) {
	from := func(line, country string) string {
		return strings.Replace(line, `"country":"US"`, `"country":"`+country+`"`, 1)
	}
	dir := t.TempDir()
	lines := times(6, mapAt, func(at time.Time) string {
		return from(ruleLine(at, "shop", "192.0.2.1", "ALLOW", "Default_Action", `{"ruleId":"local-athena-countries-2026-12-10","action":"COUNT"}`, ""), "BR")
	})
	lines = append(lines, times(2, mapAt.Add(time.Minute), func(at time.Time) string {
		return from(ruleLine(at, "shop", "203.0.113.4", "ALLOW", "partners", "", ""), "BR")
	})...)
	writeGz(t, filepath.Join(dir, "AWSLogs/1/WAFLogs/us-east-1/shop/2026/12/10/1_waflogs_us-east-1_shop_a.log.gz"), lines...)
	b := checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: "br"})
	if got := checkedCountries(b); got != "BR through\n  waf_logs through: in 8 10:01, stopped 0 -, 2 of 2 192.0.2.1,203.0.113.4 only counted by local-athena-countries-2026-12-10; let in by the rule partners" {
		t.Errorf("WAF: %s", got)
	}
	if len(b.Fixes) != 2 || b.Fixes[0] != fixCount && b.Fixes[1] != fixCount {
		t.Errorf("WAF: %q", b.Fixes)
	}

	dir = t.TempDir()
	lines = nil
	for i := range 20 {
		for _, c := range []struct{ ip, country, action string }{{"192.0.2.1", "br", "block"}, {"192.0.2.9", "de", "unknown"}} {
			at := mapAt.Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000Z")
			lines = append(lines, fmt.Sprintf(`{"ClientASN":1,"ClientCountry":"%s","ClientIP":"%s","ClientRequestHost":"www.example.com","ClientRequestMethod":"GET","ClientRequestPath":"/","ClientRequestProtocol":"HTTP/2","ClientRequestScheme":"https","ClientRequestURI":"/","ClientRequestUserAgent":"Mozilla/5.0","EdgeEndTimestamp":"%s","EdgeResponseBytes":450,"EdgeResponseStatus":200,"EdgeStartTimestamp":"%[3]s","OriginIP":"","OriginResponseStatus":0,"RayID":"8a1b2c3d4e5f%04x","SecurityAction":"%s","ZoneName":"example.com"}`,
				c.country, c.ip, at, len(lines), c.action))
		}
	}
	writeGz(t, filepath.Join(dir, "20261210T100000Z_20261210T100100Z_a1b2.log.gz"), lines...)
	b = checkOf(t, load(t, Options{Source: dir}), BlockCheckRequest{List: `(ip.src.country in {"BR" "DE"})`})
	if got := checkedCountries(b); got != "DE through\n  cloudflare_logs through: in 20 10:00, stopped 0 -, 1 of 1 192.0.2.9 no rule of Cloudflare stopped it\nBR stopped\n  cloudflare_logs stopped: in 0 -, stopped 20 10:00, 0 of 1" {
		t.Errorf("Cloudflare: %s", got)
	}
	if len(b.Fixes) != 1 || !strings.Contains(b.Fixes[0], "with these countries in it") {
		t.Errorf("Cloudflare: %q", b.Fixes)
	}
}
