package geoip_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/pcmerc/local-athena/internal/geoip"
	"github.com/pcmerc/local-athena/internal/geoip/geoiptest"
)

func TestLookup(t *testing.T) {
	dir := t.TempDir()
	geoiptest.Write(t, filepath.Join(dir, "country.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/24": geoiptest.Country("US", "United States"),
		"2001:db8::/32":  geoiptest.Country("de", "Germany"),
	})
	geoiptest.Write(t, filepath.Join(dir, "asn.mmdb"), "DBIP-ASN-Lite", map[string]mmdbtype.Map{
		"203.0.113.0/25": geoiptest.ASN(16509, "Amazon.com, Inc."),
	})
	ipinfo := filepath.Join(t.TempDir(), "ipinfo_lite.mmdb")
	geoiptest.Write(t, ipinfo, "ipinfo lite.mmdb", map[string]mmdbtype.Map{
		"198.51.100.0/24": geoiptest.IPinfo("JP", "Japan", "AS2497", "Internet Initiative Japan Inc."),
	})

	db, err := geoip.Open(dir, ipinfo) // a folder of databases, and one file
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if fs := db.Files(); len(fs) != 3 || fs[0].Name != "asn.mmdb" || fs[0].Type != "DBIP-ASN-Lite" || fs[2].Name != "ipinfo_lite.mmdb" {
		t.Errorf("files: %+v", fs)
	}
	for ip, want := range map[string]geoip.Info{
		"203.0.113.7":           {Country: "US", CountryName: "United States", ASN: 16509, Org: "Amazon.com, Inc."},
		" 203.0.113.200 ":       {Country: "US", CountryName: "United States"}, // outside the ASN range
		"203.0.113.7:443":       {Country: "US", CountryName: "United States", ASN: 16509, Org: "Amazon.com, Inc."},
		"[2001:db8::1]:443":     {Country: "DE", CountryName: "Germany"},
		"::ffff:203.0.113.9":    {Country: "US", CountryName: "United States", ASN: 16509, Org: "Amazon.com, Inc."},
		"198.51.100.1":          {Country: "JP", CountryName: "Japan", ASN: 2497, Org: "Internet Initiative Japan Inc."},
		"192.0.2.1":             {},
		"10.0.0.1":              {}, // private
		"127.0.0.1":             {},
		"not an ip":             {},
		"":                      {},
		"' OR 1=1 --":           {},
		strings.Repeat("1", 99): {},
	} {
		if got := db.Lookup(ip); got != want {
			t.Errorf("%q: %+v, want %+v", ip, got, want)
		}
	}
	// Cached answers are the same.
	if got := db.Lookup("203.0.113.7"); got.ASN != 16509 {
		t.Errorf("cached: %+v", got)
	}

	if _, err := geoip.Open(filepath.Join(dir, "missing.mmdb")); err == nil {
		t.Error("missing file opened")
	}
	bad := filepath.Join(t.TempDir(), "bad.mmdb")
	os.WriteFile(bad, []byte("not a database"), 0o644)
	if _, err := geoip.Open(bad); err == nil || !strings.Contains(err.Error(), "not a MaxMind DB") {
		t.Errorf("bad file: %v", err)
	}
	if _, err := geoip.Open(t.TempDir()); err == nil {
		t.Error("empty folder opened")
	}
}

func gz(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestDownload(t *testing.T) {
	src := t.TempDir()
	geoiptest.Write(t, filepath.Join(src, "c.mmdb"), "DBIP-Country-Lite", map[string]mmdbtype.Map{"203.0.113.0/24": geoiptest.Country("US", "United States")})
	geoiptest.Write(t, filepath.Join(src, "a.mmdb"), "DBIP-ASN-Lite", map[string]mmdbtype.Map{"203.0.113.0/24": geoiptest.ASN(64500, "Example")})
	files := map[string][]byte{
		// The country database is out for December; the ASN one only for November.
		"/free/dbip-country-lite-2026-12.mmdb.gz": gz(t, filepath.Join(src, "c.mmdb")),
		"/free/dbip-asn-lite-2026-11.mmdb.gz":     gz(t, filepath.Join(src, "a.mmdb")),
	}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "geoip")
	logf := func(string, ...any) {}

	got, err := geoip.Download(context.Background(), srv.Client(), srv.URL+"/free/", dir, now, logf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || filepath.Base(got[0]) != "dbip-country-lite.mmdb" || filepath.Base(got[1]) != "dbip-asn-lite.mmdb" {
		t.Errorf("files: %v (asked %v)", got, asked)
	}
	db, err := geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info := db.Lookup("203.0.113.1"); info.Country != "US" || info.ASN != 64500 {
		t.Errorf("downloaded: %+v", info)
	}
	db.Close()

	// A swapped or damaged file never replaces a good one.
	files["/free/dbip-country-lite-2026-12.mmdb.gz"] = gz(t, filepath.Join(src, "a.mmdb"))
	if _, err := geoip.Download(context.Background(), srv.Client(), srv.URL+"/free/", dir, now, logf); err == nil || !strings.Contains(err.Error(), "not a country one") {
		t.Errorf("wrong kind: %v", err)
	}
	files["/free/dbip-country-lite-2026-12.mmdb.gz"] = []byte("<html>blocked</html>")
	if _, err := geoip.Download(context.Background(), srv.Client(), srv.URL+"/free/", dir, now, logf); err == nil || !strings.Contains(err.Error(), "not a gzip") {
		t.Errorf("not gzip: %v", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("garbage that is not a database"))
	zw.Close()
	files["/free/dbip-country-lite-2026-12.mmdb.gz"] = buf.Bytes()
	if _, err := geoip.Download(context.Background(), srv.Client(), srv.URL+"/free/", dir, now, logf); err == nil || !strings.Contains(err.Error(), "MaxMind DB") {
		t.Errorf("garbage: %v", err)
	}
	db, err = geoip.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info := db.Lookup("203.0.113.1"); info.Country != "US" {
		t.Errorf("the good database was replaced: %+v", info)
	}
	db.Close()
	if left, _ := filepath.Glob(filepath.Join(dir, ".*tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	// Neither this month nor last.
	delete(files, "/free/dbip-asn-lite-2026-11.mmdb.gz")
	files["/free/dbip-country-lite-2026-12.mmdb.gz"] = gz(t, filepath.Join(src, "c.mmdb"))
	if _, err := geoip.Download(context.Background(), srv.Client(), srv.URL+"/free/", dir, now, logf); err == nil || !strings.Contains(err.Error(), "asn") {
		t.Errorf("unpublished: %v", err)
	}
}

// The databases never come over plain HTTP, even by a redirect.
func TestDownloadRefusesPlainRedirect(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("fetched %s over plain HTTP", r.URL)
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	client := geoip.NewClient()
	client.Transport = srv.Client().Transport // trusts the test certificate
	_, err := geoip.Download(context.Background(), client, srv.URL+"/free/", t.TempDir(), time.Now(), func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("got %v, want a refused redirect", err)
	}
}
