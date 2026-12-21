package whois

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// arin is an answer as ARIN writes one: the abuse contact in an entity
// under the registrant's.
const arin = `{"objectClassName":"ip network","handle":"NET-3-80-0-0-1","startAddress":"3.80.0.0","endAddress":"3.95.255.255",
"name":"AT-88-Z","type":"DIRECT ALLOCATION","country":"US",
"cidr0_cidrs":[{"v4prefix":"3.80.0.0","length":12}],
"events":[{"eventAction":"registration","eventDate":"2017-12-04T13:40:29-05:00"},{"eventAction":"last changed","eventDate":"2021-02-10T17:22:36-05:00"}],
"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Amazon Technologies Inc."],["kind",{},"text","org"]]],
  "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","AWS Abuse"],["email",{},"text","abuse@amazonaws.com"],["email",{},"text","<script>@x"]]]}]}]}`

// hostile is an answer that tries to put control characters and markup on
// a terminal or a page.
const hostile = `{"objectClassName":"ip network","handle":"H\u001b[31m","startAddress":"66.249.64.0","endAddress":"not an address",
"name":"GOOGLE\u202e\u0007` + "\\n" + `x","country":"US","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["org",{},"text",["Google LLC","x"]]]]},
{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","mailto:network-abuse@google.com"]]]}]}`

type fixture struct {
	srv          *httptest.Server
	hits, boots  atomic.Int64
	now          time.Time
	o            Options
	lastPath     atomic.Value
	bootstrapped string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		switch {
		case r.URL.Path == "/boot/ipv4.json":
			f.boots.Add(1)
			fmt.Fprintf(w, `{"version":"1.0","services":[[["3.0.0.0/8"],["%[1]s/arin/"]],[["66.0.0.0/8","8.8.0.0/16"],["http://plain.example/","%[1]s/arin/"]],
				[["9.0.0.0/8"],["%[1]s/big/"]],[["11.0.0.0/8"],["%[1]s/off/"]],[["12.0.0.0/8"],["%[1]s/plain/"]],[["not a prefix"],["%[1]s/x/"]]]}`, base)
			return
		case r.URL.Path == "/boot/ipv6.json":
			f.boots.Add(1)
			fmt.Fprintf(w, `{"version":"1.0","services":[[["2600::/12"],["%s/arin/"]]]}`, base)
			return
		}
		f.hits.Add(1)
		f.lastPath.Store(r.URL.Path)
		if r.Header.Get("User-Agent") != "local-athena/test" {
			http.Error(w, "no user agent", http.StatusBadRequest)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/arin/ip/66."):
			// Sent on to the registry that holds it now.
			http.Redirect(w, r, "/ripe/"+strings.TrimPrefix(r.URL.Path, "/arin/"), http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, "/arin/ip/8.8."):
			http.Redirect(w, r, "https://localhost"+r.URL.Path, http.StatusFound)
		case r.URL.Path == "/ripe/ip/66.249.66.1":
			w.Header().Set("Content-Type", "application/rdap+json")
			w.Write([]byte(hostile))
		case r.URL.Path == "/arin/ip/3.3.3.3":
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/arin/ip/"):
			w.Header().Set("Content-Type", "application/rdap+json")
			w.Write([]byte(arin))
		case strings.HasPrefix(r.URL.Path, "/big/"):
			w.Write([]byte(strings.Repeat(" ", maxBody+10)))
		case strings.HasPrefix(r.URL.Path, "/off/"):
			w.Write([]byte(`{"objectClassName":"domain"}`))
		case strings.HasPrefix(r.URL.Path, "/plain/"):
			http.Redirect(w, r, "http://"+r.Host+"/arin/ip/3.88.14.201", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	f.o = Options{Dir: filepath.Join(t.TempDir(), "whois"), HTTP: f.srv.Client(), Bootstrap: f.srv.URL + "/boot/",
		UserAgent: "local-athena/test", Now: func() time.Time { return f.now }}
	return f
}

func lookup(t *testing.T, c *Client, ip string) (Result, error) {
	t.Helper()
	a, err := ParseIP(ip)
	if err != nil {
		t.Fatalf("%s: %v", ip, err)
	}
	return c.Lookup(context.Background(), a)
}

func TestLookup(t *testing.T) {
	f := newFixture(t)
	c := New(f.o)
	r, err := lookup(t, c, "3.88.14.201:443")
	if err != nil {
		t.Fatal(err)
	}
	host := strings.Split(strings.TrimPrefix(f.srv.URL, "https://"), ":")[0]
	want := Result{IP: "3.88.14.201", Network: "AT-88-Z", Handle: "NET-3-80-0-0-1", Range: "3.80.0.0 - 3.95.255.255", CIDR: "3.80.0.0/12",
		Type: "DIRECT ALLOCATION", Org: "Amazon Technologies Inc.", Country: "US", Abuse: []string{"abuse@amazonaws.com"}, Registry: host,
		Registered: "2017-12-04", Changed: "2021-02-10", Fetched: f.now}
	if fmt.Sprintf("%+v", r) != fmt.Sprintf("%+v", want) {
		t.Errorf("got  %+v\nwant %+v", r, want)
	}
	if p := f.lastPath.Load(); p != "/arin/ip/3.88.14.201" {
		t.Errorf("asked %v", p)
	}

	// Kept for a day, on disk, for this user alone.
	if r, err = lookup(t, c, "3.88.14.201"); err != nil || !r.Cached || f.hits.Load() != 1 {
		t.Errorf("again: %+v %v (%d asked)", r, err, f.hits.Load())
	}
	if r, err = lookup(t, New(f.o), "::ffff:3.88.14.201"); err != nil || !r.Cached || f.hits.Load() != 1 || f.boots.Load() != 1 {
		t.Errorf("from disk: %+v %v (%d asked, %d lists)", r, err, f.hits.Load(), f.boots.Load())
	}
	// Windows has no Unix permission bits: a folder under the user's
	// profile is theirs already.
	unix := runtime.GOOS != "windows"
	if fi, err := os.Stat(f.o.Dir); err != nil || (unix && fi.Mode().Perm() != 0o700) {
		t.Errorf("dir: %v %v", fi.Mode(), err)
	}
	files, _ := filepath.Glob(filepath.Join(f.o.Dir, "*"))
	for _, p := range files {
		if fi, err := os.Stat(p); err != nil || (unix && fi.Mode().Perm() != 0o600) {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	if len(files) != 2 { // the list and the answer, nothing left over
		t.Errorf("files: %v", files)
	}
	f.now = f.now.Add(TTL + time.Minute)
	if r, err = lookup(t, c, "3.88.14.201"); err != nil || r.Cached || f.hits.Load() != 2 {
		t.Errorf("a day later: %+v %v", r, err)
	}

	// A registry that sends the question on: followed, and what it says
	// is cleaned up.
	if r, err = lookup(t, c, "66.249.66.1"); err != nil {
		t.Fatal(err)
	}
	if r.Network != "GOOGLE x" || r.Handle != "H[31m" || r.Range != "" || r.Org != "Google LLC" ||
		strings.Join(r.Abuse, ",") != "network-abuse@google.com" {
		t.Errorf("cleaned: %+v", r)
	}
	if p := f.lastPath.Load(); p != "/ripe/ip/66.249.66.1" {
		t.Errorf("redirect: %v", p)
	}
	// IPv6, by its own list.
	if r, err = lookup(t, c, "[2600:1f18::1]:443"); err != nil || r.IP != "2600:1f18::1" || f.boots.Load() != 2 {
		t.Errorf("IPv6: %+v %v", r, err)
	}
}

func TestLookupRefuses(t *testing.T) {
	f := newFixture(t)
	c := New(f.o)
	// Never sent anywhere.
	for _, ip := range []string{"10.1.2.3", "192.168.0.1", "172.16.5.4", "127.0.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.44",
		"198.51.100.7", "203.0.113.13", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1"} {
		if _, err := lookup(t, c, ip); !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if f.hits.Load() != 0 || f.boots.Load() != 0 {
		t.Errorf("asked about a private address: %d, %d", f.hits.Load(), f.boots.Load())
	}
	for _, bad := range []string{"", "x", "1.2.3", "3.88.14.201/24", "fe80::1%eth0", strings.Repeat("1", 100), "3.88.14.201 ; ls"} {
		if a, err := ParseIP(bad); err == nil {
			t.Errorf("%q: %v", bad, a)
		}
	}

	for ip, want := range map[string]string{
		"8.8.8.8":  "not a registry",    // a redirect off the registries
		"12.0.0.1": "not https",         // a redirect to plain HTTP
		"9.9.9.9":  "over 1024 KiB",     // too big
		"11.0.0.1": "not an IP network", // something else
		"3.3.3.3":  "has no record",
		"5.5.5.5":  ErrNoRDAP.Error(),
	} {
		if _, err := lookup(t, c, ip); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", ip, err, want)
		}
	}
	// Only https hosts in IANA's list are ever asked.
	for _, h := range c.Hosts() {
		if h != "127.0.0.1" {
			t.Errorf("host: %s", h)
		}
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t)
	c := New(f.o)
	for i := 0; i < PerMinute; i++ {
		if _, err := lookup(t, c, fmt.Sprintf("3.0.0.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lookup(t, c, "3.0.1.1"); !errors.Is(err, ErrBusy) {
		t.Errorf("one more: %v", err)
	}
	if _, err := lookup(t, c, "3.0.0.1"); err != nil { // kept: no lookup
		t.Errorf("a kept one: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	if _, err := lookup(t, c, "3.0.1.1"); err != nil {
		t.Errorf("a minute later: %v", err)
	}
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{"3.88.14.201": true, "66.249.66.1": true, "2600:1f18::1": true, "8.8.8.8": true,
		"100.63.255.255": true, "100.64.0.0": false, "198.18.0.1": false, "2002::1": false, "64:ff9b::1.2.3.4": false} {
		if got := Public(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}
