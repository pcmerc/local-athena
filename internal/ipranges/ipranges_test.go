package ipranges

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixtures in the publishers' formats.
var fixtures = map[string]string{
	"googlebot": `{"creationTime":"2026-12-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"}]}`,
	"bingbot":   `{"creationTime":"2026-12-01T00:00:00Z","prefixes":[{"ipv4Prefix":"157.55.39.0/24"},{"ipv4Prefix":"not a prefix"}]}`,
	"aws": `{"syncToken":"1","createDate":"2026-12-01-10-00-00","prefixes":[
	  {"ip_prefix":"3.0.0.0/8","region":"GLOBAL","service":"AMAZON"},
	  {"ip_prefix":"3.80.0.0/12","region":"us-east-1","service":"AMAZON"},
	  {"ip_prefix":"3.80.0.0/12","region":"us-east-1","service":"EC2"},
	  {"ip_prefix":"3.96.0.0/12","region":"us-east-1","service":"EC2<script>"},
	  {"ip_prefix":"13.32.0.0/15","region":"GLOBAL","service":"CLOUDFRONT"}],
	  "ipv6_prefixes":[{"ipv6_prefix":"2600:1f18::/33","region":"us-east-1","service":"EC2"}]}`,
	"google-cloud": `{"creationTime":"2026-12-01T00:00:00","prefixes":[{"ipv4Prefix":"34.1.208.0/20","service":"Google Cloud","scope":"africa-south1"}]}`,
}

func writeFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLookups(t *testing.T) {
	s, err := Load(writeFixtures(t))
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	if len(s.Lists()) != 4 || !s.HasCrawlers() || !s.HasClouds() {
		t.Fatalf("lists: %+v", s.Lists())
	}
	for ip, want := range map[string]string{
		"66.249.64.5": "Google", "66.249.64.40": "", "[2001:4860:4801:10::1]:443": "Google",
		"157.55.39.200": "Bing", "157.55.40.1": "", "nonsense": "",
	} {
		if got := s.Crawler(ip); got != want {
			t.Errorf("Crawler(%s) = %q, want %q", ip, got, want)
		}
	}
	for p, want := range map[string]string{
		"66.249.64.0/24": "Google", "66.249.64.5/32": "Google", "66.249.64.40/32": "", "66.249.65.0/24": "", "157.0.0.0/8": "Bing", "0.0.0.0/0": "Bing", "2001:4860::/32": "Google", "2001:db8::/32": "",
	} {
		if got := s.CrawlerIn(netip.MustParsePrefix(p)); got != want {
			t.Errorf("CrawlerIn(%s) = %q, want %q", p, got, want)
		}
	}
	if none := (*Set)(nil); none.CrawlerIn(netip.MustParsePrefix("66.249.64.0/24")) != "" || s.CrawlerIn(netip.Prefix{}) != "" {
		t.Error("crawlers in nothing")
	}
	for ip, want := range map[string]string{
		"3.80.1.2":      "AWS EC2 us-east-1", // the named service, not AMAZON
		"3.1.2.3":       "AWS",               // only the wide one
		"3.96.0.1":      "AWS us-east-1",     // a service name that isn't one is left out
		"13.33.0.1:80":  "AWS CloudFront",
		"2600:1f18::99": "AWS EC2 us-east-1",
		"34.1.210.1":    "Google Cloud africa-south1",
		"66.249.64.5":   "",
		"10.0.0.1":      "",
	} {
		if got := s.Cloud(ip); got != want {
			t.Errorf("Cloud(%s) = %q, want %q", ip, got, want)
		}
	}
	gb := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	for _, c := range []struct{ ua, ip, want string }{
		{gb, "66.249.64.5", ""},
		{gb, "3.80.1.2", "Googlebot"},
		{gb, "garbage", "Googlebot"},
		{"Mozilla/5.0 (compatible; bingbot/2.0)", "157.55.39.1", ""},
		{"Mozilla/5.0 (compatible; bingbot/2.0)", "66.249.64.5", "bingbot"},         // Google's, not Bing's
		{"Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)", "3.80.1.2", ""}, // no OpenAI lists: can't tell
		{"Mozilla/5.0 Chrome/120", "3.80.1.2", ""},
	} {
		if got := s.Fake(c.ua, c.ip); got != c.want {
			t.Errorf("Fake(%q, %s) = %q, want %q", c.ua, c.ip, got, c.want)
		}
	}
	// One list at a time, for the allowlist's list: entries.
	for _, c := range []struct {
		list, ip string
		want     bool
	}{
		{"googlebot", "66.249.64.5", true}, {"googlebot", "::ffff:66.249.64.5", true},
		{"googlebot", "157.55.39.1", false}, {"bingbot", "157.55.39.1", true},
		{"aws", "3.80.1.2", false}, {"applebot", "66.249.64.5", false},
	} {
		if got := s.InList(c.list, netip.MustParseAddr(c.ip)); got != c.want {
			t.Errorf("InList(%s, %s) = %v", c.list, c.ip, got)
		}
	}
	if !s.Loaded("bingbot") || s.Loaded("applebot") || s.Loaded("aws") {
		t.Error("Loaded")
	}
	if got := fmt.Sprint(s.Prefixes("googlebot"), s.Prefixes("nobot"), (*Set)(nil).Prefixes("googlebot")); got != "[66.249.64.0/27 2001:4860:4801:10::/64] [] []" {
		t.Errorf("its networks: %s", got)
	}
	if !CloudList("aws") || CloudList("googlebot") || len(CrawlerLists()) != 9 {
		t.Error("CloudList, CrawlerLists")
	}
	var none *Set
	if none.InList("googlebot", netip.MustParseAddr("66.249.64.5")) || none.Loaded("googlebot") {
		t.Error("a nil set knows nothing")
	}
	if n, g := Claim("AdsBot-Google (+http://www.google.com/adsbot.html)"); n != "AdsBot-Google" || g != "Google" {
		t.Errorf("claim: %s %s", n, g)
	}

	// No lists: nothing to load.
	if s, err := Load(t.TempDir()); s != nil || err != nil {
		t.Errorf("empty: %v %v", s, err)
	}
	// A damaged list is an error, not a silent gap.
	dir := writeFixtures(t)
	os.WriteFile(filepath.Join(dir, "aws.json"), []byte(`{"prefixes":`), 0o600)
	if _, err := Load(dir); err == nil {
		t.Error("damaged list loaded")
	}
}

func TestDownload(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/googlebot.json":
			w.Write([]byte(fixtures["googlebot"]))
		case "/aws.json":
			w.Write([]byte(fixtures["aws"]))
		case "/broken.json":
			w.Write([]byte(`<html>moved</html>`))
		case "/plain":
			http.Redirect(w, r, "http://example.com/x.json", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := ts.Client()
	client.CheckRedirect = NewClient().CheckRedirect
	src := func(name, path string) Source {
		for _, s := range Sources {
			if s.Name == name {
				s.URL = ts.URL + path
				return s
			}
		}
		t.Fatalf("no source %s", name)
		return Source{}
	}
	dir := t.TempDir()
	// A good bingbot list is there from before; a broken download leaves it.
	os.WriteFile(filepath.Join(dir, "bingbot.json"), []byte(fixtures["bingbot"]), 0o600)
	files, err := Download(context.Background(), client, []Source{
		src("googlebot", "/googlebot.json"), src("aws", "/aws.json"),
		src("bingbot", "/broken.json"), src("applebot", "/plain"), src("openai-gptbot", "/missing.json"),
	}, dir, "", func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "3 of 5") || len(files) != 2 {
		t.Fatalf("%v %v", files, err)
	}
	s, err := Load(dir)
	if err != nil || s.Crawler("157.55.39.1") != "Bing" || s.Crawler("66.249.64.1") != "Google" || s.Cloud("3.80.0.1") != "AWS EC2 us-east-1" {
		t.Errorf("after download: %v %+v", err, s)
	}
	if _, err := os.Stat(filepath.Join(dir, "applebot.json")); err == nil {
		t.Error("saved a list from a redirect to http")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// The known-bad and Tor lists, in their publishers' formats: DROP as
// JSON lines (IPv4) and as the older text (IPv6).
var badFixtures = map[string]string{
	"spamhaus-drop-v4.json": `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"45.14.32.0/22","sblid":"SBL<script>","rir":"ripencc"}
{"cidr":"10.0.0.0/8","sblid":"SBL1","rir":"arin"}
{"cidr":"0.0.0.0/1","sblid":"SBL2","rir":"arin"}
{"cidr":"100.0.0.0/8","sblid":"SBL3","rir":"arin"}
{"cidr":"5.0.0.0/7","sblid":"SBL4","rir":"ripencc"}
{"type":"metadata","timestamp":1797638400,"size":123,"records":6,"copyright":"(c) Spamhaus"}
`,
	"spamhaus-drop-v6.json": "; Spamhaus IPv6 DROP List\n; Last-Modified: Mon, 14 Dec 2026\n2a06:e480::/29 ; SBL123\n2001:db8::/32 ; SBL9\n",
	"feodo-tracker.txt":     "# Feodo Tracker Botnet C2 IP Blocklist\n# Last updated: 2026-12-20 10:00:00 UTC\n#\n1.10.16.5\n162.243.103.246\n192.168.1.1\n",
	"tor-exits.txt":         "185.220.101.1\n2a0b:f4c2::1\n",
}

func writeBad(t *testing.T, dir string) {
	t.Helper()
	for name, body := range badFixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKnownBadAndTor(t *testing.T) {
	dir := writeFixtures(t)
	writeBad(t, dir)
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasBad() || !s.HasTor() || len(s.Lists()) != 8 {
		t.Fatalf("lists: %+v", s.Lists())
	}
	for _, l := range s.Lists() {
		if l.Fetched.IsZero() {
			t.Errorf("%s: no fetched time", l.Name)
		}
		if l.Name == "spamhaus-drop-v4" && !l.Built.Equal(time.Unix(1797638400, 0)) {
			t.Errorf("DROP's time: %v", l.Built)
		}
	}
	for ip, want := range map[string]string{
		"1.10.16.5":         "Spamhaus DROP SBL256894; Feodo Tracker", // on both
		"1.10.31.255":       "Spamhaus DROP SBL256894",
		"1.10.32.0":         "",
		"45.14.33.1":        "Spamhaus DROP", // an ID that isn't one is left out
		"162.243.103.246":   "Feodo Tracker",
		"[2a06:e480::5]:80": "Spamhaus DROP SBL123",
		"::ffff:1.10.16.9":  "Spamhaus DROP SBL256894",
		// Private, reserved, too wide, or reaching into shared space: left out.
		"10.1.2.3": "", "2001:db8::1": "", "64.0.0.1": "", "100.1.0.1": "", "100.64.0.1": "", "5.1.0.1": "", "192.168.1.1": "",
		"nonsense": "",
	} {
		if got := s.Bad(ip); got != want {
			t.Errorf("Bad(%s) = %q, want %q", ip, got, want)
		}
	}
	for ip, want := range map[string]bool{"185.220.101.1": true, "185.220.101.2": false, "2a0b:f4c2::1": true, "1.10.16.5": false, "x": false} {
		if got := s.Tor(ip); got != want {
			t.Errorf("Tor(%s) = %v", ip, got)
		}
	}
	// Neither kind lets the allowlist vouch for anyone.
	if s.Loaded("tor-exits") || s.Loaded("feodo-tracker") || CloudList("tor-exits") {
		t.Error("the bad lists are not lists to vouch by")
	}
	var none *Set
	if none.HasBad() || none.HasTor() || none.Bad("1.10.16.5") != "" || none.Tor("185.220.101.1") {
		t.Error("a nil set knows nothing")
	}
}

func TestParseLists(t *testing.T) {
	for _, c := range []struct {
		name, body string
		n          int
		ok         bool
	}{
		{"empty Feodo list, with its header", "# Feodo Tracker\n# no botnet C2 online\n", 0, true},
		{"nothing at all", "\n\n", 0, false},
		{"an error page", "<html>\n<head><title>Login</title></head>\n<body>Sign in</body>\n1.2.3.4\n</html>\n", 0, false},
		{"Tor's longer form", "ExitNode 0011BD2485AD45D984EC4159C88FC066E5E3300E\nPublished 2026-12-20 10:00:00\nLastStatus 2026-12-20 11:00:00\nExitAddress 185.220.101.9 2026-12-20 11:05:00\n", 1, true},
		{"ranges and addresses", "185.220.100.0/22\n185.220.101.1\n", 2, true},
	} {
		es, _, err := parseAddresses([]byte(c.body))
		if (err == nil) != c.ok || len(es) != c.n {
			t.Errorf("%s: %d entries, %v", c.name, len(es), err)
		}
	}
	if _, _, err := parseDROP([]byte("<html><body>Forbidden</body></html>\n<p>try later</p>\n")); err == nil {
		t.Error("an error page read as DROP")
	}
	if _, _, err := parseDROP([]byte(`{"cidr":"1.2.3.0/24","sblid":"SBL1"`)); err == nil {
		t.Error("broken JSON read as DROP")
	}
}

func TestSourcesFor(t *testing.T) {
	names := func(groups ...string) string {
		srcs, err := SourcesFor(groups, false)
		if err != nil {
			return "error: " + err.Error()
		}
		var out []string
		for _, s := range srcs {
			out = append(out, s.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(DefaultGroups...); strings.Contains(got, "tor") || strings.Contains(got, "spamhaus") || !strings.Contains(got, "aws") {
		t.Errorf("default: %s", got)
	}
	if got := names("known-bad"); got != "spamhaus-drop-v4,spamhaus-drop-v6,feodo-tracker" {
		t.Errorf("known-bad: %s", got)
	}
	if got := names("tor", "Known-Bad"); got != "spamhaus-drop-v4,spamhaus-drop-v6,feodo-tracker,tor-exits" {
		t.Errorf("tor, known-bad: %s", got)
	}
	// AbuseIPDB's takes a key: with all only when there is one, and with
	// known-bad never.
	if got := names("all"); len(strings.Split(got, ",")) != len(Sources)-1 || strings.Contains(got, AbuseIPDB) {
		t.Errorf("all: %s", got)
	}
	if srcs, err := SourcesFor([]string{"all"}, true); err != nil || len(srcs) != len(Sources) {
		t.Errorf("all with a key: %d, %v", len(srcs), err)
	}
	if got := names("AbuseIPDB", "tor"); got != "abuseipdb,tor-exits" {
		t.Errorf("abuseipdb, tor: %s", got)
	}
	if got := names("bogus"); !strings.HasPrefix(got, "error") {
		t.Errorf("bogus: %s", got)
	}
}

func TestDownloadMinAge(t *testing.T) {
	hits := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(badFixtures["spamhaus-drop-v4.json"]))
	}))
	defer ts.Close()
	var drop Source
	for _, s := range Sources {
		if s.Name == "spamhaus-drop-v4" {
			drop = s
		}
	}
	drop.URL = ts.URL + "/drop_v4.json"
	dir := t.TempDir()
	for i := 0; i < 2; i++ {
		files, err := Download(context.Background(), ts.Client(), []Source{drop}, dir, "", func(string, ...any) {})
		if err != nil || len(files) != 1 || filepath.Base(files[0]) != "spamhaus-drop-v4.json" {
			t.Fatalf("%v %v", files, err)
		}
	}
	if hits != 1 {
		t.Errorf("fetched %d times within the hour Spamhaus asks for", hits)
	}
	// An older copy is fetched again.
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(filepath.Join(dir, "spamhaus-drop-v4.json"), old, old)
	if _, err := Download(context.Background(), ts.Client(), []Source{drop}, dir, "", func(string, ...any) {}); err != nil || hits != 2 {
		t.Errorf("refetch: %v, %d", err, hits)
	}
}

const abuseKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const abuseList = `{"meta":{"generatedAt":"2026-12-21T10:00:02+00:00"},"data":[
{"ipAddress":"5.188.10.179","countryCode":"RU","abuseConfidenceScore":100,"lastReportedAt":"2026-12-21T09:58:01+00:00"},
{"ipAddress":"1.10.16.5","countryCode":"TH","abuseConfidenceScore":91,"lastReportedAt":"2026-12-21T09:57:01+00:00"},
{"ipAddress":"2a0b:f4c2::9","countryCode":"DE","abuseConfidenceScore":100,"lastReportedAt":"2026-12-21T09:57:01+00:00"},
{"ipAddress":"9.9.9.10","abuseConfidenceScore":4000},
{"ipAddress":"10.0.0.9","abuseConfidenceScore":100},
{"ipAddress":"203.0.113.9","abuseConfidenceScore":100},
{"ipAddress":"<script>","abuseConfidenceScore":100}]}`

// AbuseIPDB's list is fetched with the key, which goes to it alone: no
// other list's publisher gets it, and no redirect is followed with it.
func TestAbuseIPDBList(t *testing.T) {
	var asked []*http.Request
	mode := "list"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r)
		switch {
		case r.URL.Path != "/abuse":
			w.Write([]byte("185.220.101.1\n"))
		case mode == "list":
			w.Write([]byte(abuseList))
		case mode == "away":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case mode == "used up":
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusTooManyRequests)
		case mode == "bad key":
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"errors":[{"detail":"` + r.Header.Get("Key") + `"}]}`))
		case mode == "a page":
			w.Write([]byte("<html>"))
		}
	}))
	defer ts.Close()
	sources, err := SourcesFor([]string{"abuseipdb", "tor"}, true)
	if err != nil || len(sources) != 2 {
		t.Fatal(sources, err)
	}
	sources[0].URL, sources[1].URL = ts.URL+"/abuse", ts.URL+"/tor"
	dir := t.TempDir()
	said := ""
	get := func(key string) ([]string, error) {
		said, asked = "", nil
		return Download(context.Background(), ts.Client(), sources, dir, key, func(f string, a ...any) { said += fmt.Sprintf(f, a...) })
	}
	if files, err := get(""); err == nil || len(files) != 1 || len(asked) != 1 || asked[0].URL.Path != "/tor" {
		t.Errorf("without a key: %v %v, asked %d times", files, err, len(asked))
	}
	os.Remove(filepath.Join(dir, "tor-exits.txt"))
	files, err := get(abuseKey)
	if err != nil || len(files) != 2 || filepath.Base(files[0]) != "abuseipdb.json" || len(asked) != 2 {
		t.Fatalf("%v %v: %s", files, err, said)
	}
	for _, r := range asked {
		if want := map[string]string{"/abuse": abuseKey}[r.URL.Path]; r.Header.Get("Key") != want || strings.Contains(r.URL.String(), abuseKey) {
			t.Errorf("%s was asked with the key %q", r.URL, r.Header.Get("Key"))
		}
	}
	s, err := Load(dir)
	if err != nil || !s.HasBad() {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"5.188.10.179": "AbuseIPDB score 100", "1.10.16.5:443": "AbuseIPDB score 91", "2a0b:f4c2::9": "AbuseIPDB score 100",
		"9.9.9.10": "AbuseIPDB", "10.0.0.9": "", "203.0.113.9": "", "8.8.8.8": ""} {
		if got := s.Bad(ip); got != want {
			t.Errorf("Bad(%s) = %q, want %q", ip, got, want)
		}
	}
	for _, l := range s.Lists() {
		if l.Name == AbuseIPDB && (l.Kind != KindBad || l.Prefixes != 4 || !l.Built.Equal(time.Date(2026, 12, 21, 10, 0, 2, 0, time.UTC))) {
			t.Errorf("%+v", l)
		}
	}
	// Within 5 hours it is kept; after, a download that fails leaves the
	// copy there, and says why without the key.
	if _, err := get(abuseKey); err != nil || len(asked) != 0 || !strings.Contains(said, "5 times a day") {
		t.Errorf("again: %v, asked %d times: %s", err, len(asked), said)
	}
	p := filepath.Join(dir, "abuseipdb.json")
	old := time.Now().Add(-6 * time.Hour)
	os.Chtimes(p, old, old)
	for m, want := range map[string]string{"away": "refusing a redirect", "used up": "more in 2 hours", "bad key": "didn't take the API key", "a page": "not AbuseIPDB's list"} {
		mode = m
		if _, err := get(abuseKey); err == nil || !strings.Contains(said, want) || strings.Contains(said+err.Error(), abuseKey) {
			t.Errorf("%s: %v: %s", m, err, said)
		}
		for _, r := range asked {
			if r.URL.Path == "/elsewhere" {
				t.Errorf("%s: the redirect was followed", m)
			}
		}
		if b, _ := os.ReadFile(p); string(b) != abuseList {
			t.Errorf("%s: the copy there changed", m)
		}
	}
}
