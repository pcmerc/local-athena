package abuseipdb

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fake is AbuseIPDB's /check over HTTPS: what it answers, and the requests
// it got.
type fake struct {
	*httptest.Server
	answer http.HandlerFunc
	asked  []*http.Request
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked = append(f.asked, r)
		f.answer(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

const reported = `{"data":{"ipAddress":"118.25.6.39","isPublic":true,"ipVersion":4,"isWhitelisted":null,"abuseConfidenceScore":87,
"countryCode":"CN","countryName":"China","usageType":"Data Center\u0007/Web Hosting","isp":"Tencent\u202e <b>Cloud</b>","domain":"tencent.com",
"hostnames":["a.example","b.example","c.example","d.example","e.example","f.example"],"isTor":false,"totalReports":1204,"numDistinctUsers":310,
"lastReportedAt":"2026-12-20T20:55:14+00:00","reports":[]}}`

func TestCheck(t *testing.T) {
	f := newFake(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "993")
		w.Write([]byte(reported))
	}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	for name, dir := range map[string]string{"kept in memory": "", "kept on disk": filepath.Join(t.TempDir(), "abuseipdb")} {
		t.Run(name, func(t *testing.T) {
			f.asked = nil
			at := now
			c := New(Options{Key: testKey, Dir: dir, HTTP: f.Client(), Base: f.URL + "/api/v2", Now: func() time.Time { return at }})
			r, err := c.Check(context.Background(), netip.MustParseAddr("::ffff:118.25.6.39"))
			if err != nil {
				t.Fatal(err)
			}
			if r.IP != "118.25.6.39" || r.Score != 87 || r.Reports != 1204 || r.Users != 310 || r.Days != Days || r.Country != "China" ||
				r.Usage != "Data Center/Web Hosting" || r.ISP != "Tencent <b>Cloud</b>" || len(r.Hosts) != maxHost || r.Allowed || r.Tor ||
				r.Last == nil || !r.Last.Equal(time.Date(2026, 12, 20, 20, 55, 14, 0, time.UTC)) || r.Left == nil || *r.Left != 993 || r.Cached {
				t.Errorf("%+v", r)
			}
			if len(f.asked) != 1 {
				t.Fatalf("asked %d times", len(f.asked))
			}
			q := f.asked[0]
			if q.Method != "GET" || q.URL.String() != "/api/v2/check?ipAddress=118.25.6.39&maxAgeInDays=90" || q.Header.Get("Key") != testKey || q.Header.Get("Accept") != "application/json" {
				t.Errorf("asked %s %s %v", q.Method, q.URL, q.Header)
			}
			// Kept for a day, by another client over the same folder too;
			// how many checks are left isn't.
			if dir != "" {
				c = New(Options{Key: testKey, Dir: dir, HTTP: f.Client(), Base: f.URL + "/api/v2", Now: func() time.Time { return at }})
			}
			at = now.Add(TTL - time.Minute)
			if r, err = c.Check(context.Background(), netip.MustParseAddr("118.25.6.39")); err != nil || !r.Cached || r.Score != 87 || r.Left != nil || len(f.asked) != 1 {
				t.Errorf("again: %+v %v (%d)", r, err, len(f.asked))
			}
			at = now.Add(TTL)
			if r, err = c.Check(context.Background(), netip.MustParseAddr("118.25.6.39")); err != nil || r.Cached || len(f.asked) != 2 {
				t.Errorf("a day later: %+v %v (%d)", r, err, len(f.asked))
			}
			if dir == "" {
				return
			}
			// The key isn't kept.
			filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					if b, _ := os.ReadFile(p); strings.Contains(string(b), testKey) {
						t.Errorf("%s has the key", p)
					}
				}
				return err
			})
		})
	}
}

// Private, shared and reserved addresses are never sent.
func TestCheckRefuses(t *testing.T) {
	f := newFake(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(reported)) }
	c := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL})
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1", "169.254.169.254", "203.0.113.7", "224.0.0.1", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1"} {
		if _, err := c.Check(context.Background(), netip.MustParseAddr(ip)); !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if _, err := c.Check(context.Background(), netip.Addr{}); !errors.Is(err, ErrNotPublic) {
		t.Errorf("no address: %v", err)
	}
	plain := New(Options{Key: testKey, Base: "http://api.example.com"})
	if _, err := plain.Check(context.Background(), netip.MustParseAddr("118.25.6.39")); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain HTTP: %v", err)
	}
	if len(f.asked) != 0 {
		t.Errorf("%d were sent", len(f.asked))
	}
}

// What goes wrong is said in words, never with the key or the address.
func TestCheckErrors(t *testing.T) {
	f := newFake(t)
	ip := netip.MustParseAddr("118.25.6.39")
	status := func(code int, h map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for k, v := range h {
				w.Header().Set(k, v)
			}
			w.WriteHeader(code)
			w.Write([]byte(`{"errors":[{"detail":"no ` + testKey + `","status":` + r.URL.Query().Get("ipAddress") + `}]}`))
		}
	}
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(s)) }
	}
	for _, c := range []struct {
		name   string
		answer http.HandlerFunc
		want   string
	}{
		{"a bad key", status(401, nil), "didn't take the API key"},
		{"not in the plan", status(402, nil), "plan doesn't include"},
		{"used up", status(429, map[string]string{"Retry-After": "29241"}), "used up: there are more in 9 hours"},
		{"used up, soon", status(429, map[string]string{"Retry-After": "100"}), "used up: there are more in 2 minutes"},
		{"used up, no time given", status(429, map[string]string{"Retry-After": "soon"}), "are used up"},
		{"broken", status(500, nil), "AbuseIPDB answered 500"},
		{"a page", body("<html>hello</html>"), "something other than a check"},
		{"nothing", body(`{"data":null}`), "something other than a check"},
		{"no score", body(`{"data":{"ipAddress":"118.25.6.39"}}`), "something other than a check"},
		{"another address", body(`{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":0}}`), "another address"},
		{"too long", body(strings.Repeat(" ", maxBody+1)), "is over"},
	} {
		f.answer = c.answer
		_, err := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL}).Check(context.Background(), ip)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		} else if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), ip.String()) {
			t.Errorf("%s: says too much: %v", c.name, err)
		}
	}
	f.Close()
	if _, err := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL}).Check(context.Background(), ip); err == nil || strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), ip.String()) {
		t.Errorf("nobody there: %v", err)
	}
}

// A redirect isn't followed: the key would go to wherever it leads.
func TestCheckRedirect(t *testing.T) {
	other := newFake(t)
	other.answer = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(reported)) }
	f := newFake(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", http.StatusFound) }
	hc := f.Client()
	hc.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true // both test servers
	_, err := New(Options{Key: testKey, HTTP: hc, Base: f.URL}).Check(context.Background(), netip.MustParseAddr("118.25.6.39"))
	if err == nil || !strings.Contains(err.Error(), "refusing a redirect") || len(other.asked) != 0 {
		t.Errorf("%v, and the other server was asked %d times", err, len(other.asked))
	}
}

func TestPerMinute(t *testing.T) {
	f := newFake(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"ipAddress":"` + r.URL.Query().Get("ipAddress") + `","abuseConfidenceScore":0}}`))
	}
	at := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	c := New(Options{Key: testKey, HTTP: f.Client(), Base: f.URL, Now: func() time.Time { return at }})
	addr := netip.MustParseAddr("8.8.0.0")
	for i := 0; i < PerMinute; i++ {
		addr = addr.Next()
		if r, err := c.Check(context.Background(), addr); err != nil || r.Score != 0 || r.Last != nil {
			t.Fatalf("%d: %+v %v", i, r, err)
		}
	}
	if _, err := c.Check(context.Background(), addr.Next()); !errors.Is(err, ErrBusy) {
		t.Errorf("one too many: %v", err)
	}
	if _, err := c.Check(context.Background(), addr); err != nil {
		t.Errorf("one that is kept: %v", err)
	}
	at = at.Add(time.Minute)
	if _, err := c.Check(context.Background(), addr.Next()); err != nil {
		t.Errorf("a minute later: %v", err)
	}
}

func TestCheckKey(t *testing.T) {
	if err := CheckKey(testKey); err != nil {
		t.Error(err)
	}
	for _, k := range []string{"", "short", testKey + "\r\nX: y", testKey + " ", "key with spaces in it, which none has", strings.Repeat("a", 300)} {
		if err := CheckKey(k); err == nil || k != "" && strings.Contains(err.Error(), k) {
			t.Errorf("%q: %v", k, err)
		}
	}
}
