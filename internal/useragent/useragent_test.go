package useragent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRules(t *testing.T) {
	rs, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.ua) < 300 || len(rs.os) < 150 || len(rs.device) < 500 {
		t.Errorf("rules: %d %d %d", len(rs.ua), len(rs.os), len(rs.device))
	}
	// The bundled file is uap-core's, unchanged.
	b, _ := os.ReadFile("regexes.yaml")
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != "274c3774ed0c6baca226197d2f978bfc0621720171895475a3775f0b9f9549ba" {
		t.Errorf("regexes.yaml is not uap-core v0.18.0's: %s", got)
	}
}

// The rules read the same with CRLF line ends, as a Windows checkout
// without .gitattributes would leave them.
func TestRulesCRLF(t *testing.T) {
	lf, err := parseRules(rulesYAML)
	if err != nil {
		t.Fatal(err)
	}
	crlf, err := parseRules(strings.ReplaceAll(rulesYAML, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(crlf.ua) != len(lf.ua) || len(crlf.os) != len(lf.os) || len(crlf.device) != len(lf.device) {
		t.Errorf("CRLF: %d/%d/%d rules, LF: %d/%d/%d", len(crlf.ua), len(crlf.os), len(crlf.device), len(lf.ua), len(lf.os), len(lf.device))
	}
	ua := "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
	if a, b := parse(lf, ua), parse(crlf, ua); a != b {
		t.Errorf("CRLF %+v, LF %+v", b, a)
	}
}

func TestParseRulesStrict(t *testing.T) {
	for _, src := range []string{
		"user_agent_parsers:\n  - regex: \"(x)\"\n",
		"user_agent_parsers:\n  - regex: '(x)'\n    family_replacement: |\n",
		"user_agent_parsers:\n  - regex: '(x'\nos_parsers:\n  - regex: 'y'\ndevice_parsers:\n  - regex: 'z'\n",
		"user_agent_parsers:\n  - regex: '(x)'\n    colour: 'red'\nos_parsers:\n  - regex: 'y'\ndevice_parsers:\n  - regex: 'z'\n",
		"user_agent_parsers:\n  - regex: '(x)'\n    regex_flag: 'x'\nos_parsers:\n  - regex: 'y'\ndevice_parsers:\n  - regex: 'z'\n",
		"other_parsers:\n  - regex: 'x'\n",
		"user_agent_parsers:\n  - regex: 'a'b'\n",
		"user_agent_parsers:\n\tregex: 'x'\n",
		"user_agent_parsers:\n  - regex: 'x'\n",
	} {
		if _, err := parseRules(src); err == nil {
			t.Errorf("taken:\n%s", src)
		}
	}
	rs, err := parseRules("user_agent_parsers:\n  - regex: '(it''s) (\\d+)'\n    family_replacement: 'It is $1!'\nos_parsers:\n  - regex: 'y'\ndevice_parsers:\n  - regex: '(z)'\n    regex_flag: 'i'\n")
	if err != nil {
		t.Fatal(err)
	}
	if p := first(rs.ua, "it's 42", 4, nil); fmt.Sprint(p) != "[It is it's! 42  ]" {
		t.Errorf("%q", p)
	}
	if p := first(rs.device, "Z", 3, nil); fmt.Sprint(p) != "[Z  Z]" {
		t.Errorf("%q", p)
	}
}

func TestParse(t *testing.T) {
	cases := []struct{ ua, family, os, kind string }{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.130 Safari/537.36", "Chrome", "Windows", "browser"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15", "Safari", "Mac OS X", "browser"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "Firefox", "Linux", "browser"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1", "Mobile Safari", "iOS", "mobile"},
		{"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36", "Chrome Mobile", "Android", "mobile"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot", "Other", "bot"},
		{"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "bingbot", "Other", "bot"},
		{"ELB-HealthChecker/2.0", "", "", "bot"},
		{"kube-probe/1.29", "", "", "bot"},
		{"curl/8.4.0", "curl", "", "script"},
		{"python-requests/2.31.0", "", "", "script"},
		{"Go-http-client/1.1", "", "", "script"},
		{"aws-cli/2.15.0 Python/3.11.6 Linux/6.1 exe/x86_64.amzn.2023", "", "", "script"},
		{"Boto3/1.34.11 md/Botocore#1.34.11 ua/2.0 os/linux#6.1 md/arch#x86_64 lang/python#3.11.6", "", "", "script"},
		{"okhttp/4.12.0", "", "", "script"},
		{"Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", "", "", "script"},
		{"sqlmap/1.7.2#stable (https://sqlmap.org)", "", "", "script"},
		{"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "", "", "script"},
		{"Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "", "", "bot"},
		{"something we have never seen", "Other", "Other", "other"},
		{"-", "Other", "Other", "none"},
		{"", "Other", "Other", "none"},
	}
	for _, c := range cases {
		u, err := Parse(c.ua)
		if err != nil {
			t.Fatal(err)
		}
		if u.Kind != c.kind || (c.family != "" && u.Family != c.family) || (c.os != "" && u.OS != c.os) {
			t.Errorf("%q: %+v, want %s %s %s", c.ua, u, c.family, c.os, c.kind)
		}
	}
	if u, _ := Parse("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.130 Safari/537.36"); u.Version != "120.0.6099" {
		t.Errorf("version %q", u.Version)
	}
}

// A header past MaxLen is cut, so a long one can't make the rules slow.
func TestParseLong(t *testing.T) {
	long := "Mozilla/5.0 (" + string(make([]byte, 0)) + fmt.Sprintf("%0100000d", 0) + ")"
	start := time.Now()
	if _, err := Parse(long); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

func BenchmarkParseUncached(b *testing.B) {
	rs, _ := load()
	uas := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.130 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
		"curl/8.4.0", "something we have never seen",
	}
	for i := 0; i < b.N; i++ {
		parse(rs, uas[i%len(uas)])
	}
}

// Cases from uap-core's own tests (v0.18.0, a sample; Apache License 2.0,
// see LICENSE-uap-core): the rules read as ua-parser means them, and the
// prefilter never changes what a rule list finds.
func TestUAPCoreCases(t *testing.T) {
	b, err := os.ReadFile("testdata/uap-core-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		List string   `json:"list"`
		UA   string   `json:"ua"`
		Want []string `json:"want"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	rs, err := load()
	if err != nil {
		t.Fatal(err)
	}
	lists := map[string][]rule{"ua": rs.ua, "os": rs.os, "device": rs.device}
	for _, c := range cases {
		var present []bool
		if isASCII(c.UA) {
			present = make([]bool, rs.m.pieces)
			rs.m.find(strings.ToLower(c.UA), present)
		}
		got := first(lists[c.List], c.UA, len(c.Want), present)
		if all := first(lists[c.List], c.UA, len(c.Want), nil); fmt.Sprint(got) != fmt.Sprint(all) {
			t.Errorf("the prefilter changes %s %q: %q, not %q", c.List, c.UA, got, all)
		}
		if got == nil {
			got = make([]string, len(c.Want))
			got[0] = "Other"
		}
		if fmt.Sprint(got) != fmt.Sprint(c.Want) {
			t.Errorf("%s %q: %q, want %q", c.List, c.UA, got, c.Want)
		}
	}
	if len(cases) < 500 {
		t.Errorf("%d cases", len(cases))
	}
}
