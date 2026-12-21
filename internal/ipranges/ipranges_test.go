package ipranges

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	}, dir, func(string, ...any) {})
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
