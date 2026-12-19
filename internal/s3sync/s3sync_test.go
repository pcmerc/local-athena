package s3sync

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
)

// fakeS3 serves ListObjectsV2 and GetObject, path-style, for one bucket.
type fakeS3 struct {
	bucket  string
	objects map[string]string
	denied  map[string]bool // GetObject answers 403
	gets    atomic.Int32
	lists   []string
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	if parts[0] != f.bucket {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", 404)
		return
	}
	if len(parts) == 1 || parts[1] == "" {
		prefix := r.URL.Query().Get("prefix")
		f.lists = append(f.lists, prefix)
		type content struct {
			Key          string
			Size         int
			LastModified string
		}
		var res struct {
			XMLName      xml.Name `xml:"ListBucketResult"`
			Name         string
			Prefix       string
			KeyCount     int
			IsTruncated  bool
			EncodingType string `xml:",omitempty"`
			Contents     []content
		}
		res.Name, res.Prefix = f.bucket, prefix
		keys := make([]string, 0)
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		encode := r.URL.Query().Get("encoding-type") == "url"
		if encode {
			res.EncodingType = "url"
		}
		for _, k := range keys {
			name := k
			if encode {
				// As S3 does: URL-encoded, slashes left alone.
				name = strings.ReplaceAll(url.QueryEscape(k), "%2F", "/")
			}
			res.Contents = append(res.Contents, content{name, len(f.objects[k]), "2026-12-01T00:00:00.000Z"})
		}
		res.KeyCount = len(res.Contents)
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(res)
		return
	}
	body, ok := f.objects[parts[1]]
	if !ok {
		http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", 404)
		return
	}
	if f.denied[parts[1]] {
		http.Error(w, "<Error><Code>AccessDenied</Code></Error>", 403)
		return
	}
	f.gets.Add(1)
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.Write([]byte(body))
}

func TestSync(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))

	base := "AWSLogs/1/elasticloadbalancing/us-east-1/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{
		base + "2026/12/01/a.log.gz":  "aaaa",
		base + "2026/12/02/b.log.gz":  "bbbbbb",
		base + "2026/12/02/notes.txt": "skip me",
		base + "2026/12/03/c.log":     "c",
		"other/x.log.gz":              "elsewhere",
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	cache := t.TempDir()
	u, _ := ParseURI("s3://logs/" + base)
	o := Options{URI: u, CacheDir: cache, Endpoint: srv.URL}
	res, err := Sync(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Listed != 3 || res.Downloaded != 3 || res.Label != "s3://logs/"+base {
		t.Fatalf("first sync: %+v", res)
	}
	got, _ := os.ReadFile(filepath.Join(res.LocalDir, "2026", "12", "02", "b.log.gz"))
	if string(got) != "bbbbbb" {
		t.Fatalf("content %q", got)
	}
	st, _ := os.Stat(filepath.Join(res.LocalDir, "2026", "12", "02", "b.log.gz"))
	if !st.ModTime().Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("mtime %v", st.ModTime())
	}

	// Second run downloads nothing.
	res, err = Sync(context.Background(), o)
	if err != nil || res.Downloaded != 0 || fake.gets.Load() != 3 {
		t.Fatalf("second sync: %+v %v gets=%d", res, err, fake.gets.Load())
	}

	// A date range lists one prefix per day.
	fake.lists = nil
	o.Dates = engine.DateRange{Since: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
	res, err = Sync(context.Background(), o)
	if err != nil || res.Listed != 2 {
		t.Fatalf("dated sync: %+v %v", res, err)
	}
	if len(fake.lists) != 2 || fake.lists[0] != base+"2026/12/02/" {
		t.Fatalf("listed prefixes %v", fake.lists)
	}

	// Missing bucket is an error.
	bad, _ := ParseURI("s3://nope/x/")
	if _, err := Sync(context.Background(), Options{URI: bad, CacheDir: cache, Endpoint: srv.URL}); err == nil {
		t.Fatal("want error for missing bucket")
	}
}

func TestParseURI(t *testing.T) {
	u, err := ParseURI("s3://b/AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/1")
	if err != nil || u.Bucket != "b" || u.DirPrefix() != "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/" {
		t.Fatal(u, err)
	}
	if _, err := ParseURI("s3://"); err == nil {
		t.Fatal("want error")
	}
	for _, bad := range []string{"s3://../x/", "s3://b/a/../../x/", "s3://b/a\\..\\x/", "s3://b//x/", "s3://b/c:/x/", "s3://b c/x/"} {
		if u, err := ParseURI(bad); err == nil {
			t.Errorf("ParseURI(%q) = %+v", bad, u)
		}
	}
}

func TestKeyPath(t *testing.T) {
	for _, ok := range []string{"a.log", "AWSLogs/1/x/2026/12/01/a b+c.log.gz", "dir/.hidden.log"} {
		if p, err := keyPath(ok); err != nil || p != filepath.FromSlash(ok) {
			t.Errorf("keyPath(%q) = %q, %v", ok, p, err)
		}
	}
	for _, bad := range []string{
		"", ".", "/abs.log", "a/../b.log", "../b.log", "a//b.log", "a/./b.log", "a/",
		"AWSLogs/..\\..\\..\\Roaming\\settings.json", "a\\b.log", "c:x.log", "a/b:c.log",
		"a/\x1b]52;c;eA==\a.log", "a/\x00.log", "a/\u009b.log", "\xff.log",
		"a/" + strings.Repeat("x", 256) + ".log",
	} {
		if p, err := keyPath(bad); err == nil {
			t.Errorf("keyPath(%q) = %q, want an error", bad, p)
		}
	}
}

// Keys come from whoever can write to the bucket: none may write outside
// the cache, land under another prefix, or stop the other files.
func TestSyncHostileKeys(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))

	day := "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{
		day + "good.log.gz":                      "good",
		day + "a b+c.log":                        "spaces",
		day + "x\\..\\..\\..\\..\\..\\evil.log":  "evil",
		day + "\x1b]0;title\a.log":               "escape",
		day + strings.Repeat("x", 300) + ".log":  "long",
		day + "clash.log":                        "file",
		day + "clash.log/inner.log":              "under a file",
		day + "denied.log":                       "no",
		"incoming/../" + day + "injected.log.gz": "fake",
		"incoming/ok.log":                        "in",
		day + "huge.log":                         strings.Repeat("x", 2000),
	}, denied: map[string]bool{day + "denied.log": true}}
	defer func(n int64) { MaxObjectSize = n }(MaxObjectSize)
	MaxObjectSize = 1000
	srv := httptest.NewServer(fake)
	defer srv.Close()

	base := t.TempDir()
	cache := filepath.Join(base, "cache")
	u, _ := ParseURI("s3://logs/AWSLogs/1/elasticloadbalancing/us-east-1/")
	var logged []string
	o := Options{URI: u, CacheDir: cache, Endpoint: srv.URL, Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	res, err := Sync(context.Background(), o)
	if err != nil {
		t.Fatalf("one bad object stopped the sync: %v", err)
	}
	// good, "a b+c", one of the clash pair; refused: evil, escape, long, huge.
	if res.Downloaded != 3 || res.Refused != 4 || res.Failed != 2 {
		t.Fatalf("%+v\n%s", res, strings.Join(logged, "\n"))
	}
	got, err := os.ReadFile(filepath.Join(res.LocalDir, "2026", "12", "01", "a b+c.log"))
	if err != nil || string(got) != "spaces" {
		t.Fatalf("a key with a space and a plus: %q %v", got, err)
	}
	for _, l := range logged {
		if strings.ContainsRune(l, 0x1b) {
			t.Errorf("a control character reached the log: %q", l)
		}
	}
	// Nothing outside the bucket's folder.
	filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(p, filepath.Join(cache, "logs")+string(filepath.Separator)) {
			t.Errorf("wrote %s", p)
		}
		return nil
	})

	// Under another prefix, a key that climbs out of it is refused.
	in, _ := ParseURI("s3://logs/incoming/")
	o.URI = in
	res, err = Sync(context.Background(), o)
	if err != nil || res.Downloaded != 1 || res.Refused != 1 {
		t.Fatalf("incoming/: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(cache, "logs", "AWSLogs", "1", "elasticloadbalancing", "us-east-1", "2026", "12", "01", "injected.log.gz")); err == nil {
		t.Fatal("incoming/../ landed in AWSLogs/")
	}

	// When nothing can be downloaded, that is an error.
	fake2 := &fakeS3{bucket: "logs", objects: map[string]string{day + "d.log": "x"}, denied: map[string]bool{day + "d.log": true}}
	srv2 := httptest.NewServer(fake2)
	defer srv2.Close()
	o.URI, o.Endpoint, o.CacheDir = u, srv2.URL, filepath.Join(base, "cache2")
	if _, err := Sync(context.Background(), o); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("every download denied: %v", err)
	}
}

func TestListPrefixes(t *testing.T) {
	since := engine.DateRange{Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	for prefix, perDay := range map[string]bool{
		"AWSLogs/1/elasticloadbalancing/us-east-1/": true,
		"AWSLogs/1/vpcflowlogs/eu-west-1/":          true,
		"AWSLogs/1/WAFLogs/us-east-1/my-acl/":       true,
		"AWSLogs/1/":                                false,
		"cloudfront/":                               false,
	} {
		got := listPrefixes(URI{Bucket: "b", Prefix: prefix}, since, time.Now())
		if perDay && (len(got) != 2 || got[1] != prefix+"2026/12/02/") || !perDay && len(got) != 1 {
			t.Errorf("%s: %v", prefix, got)
		}
	}
}

func TestCheckEndpoint(t *testing.T) {
	for _, c := range []struct {
		endpoint  string
		allowHTTP bool
		ok        bool
	}{
		{"https://s3.example.com", false, true},
		{"https://minio.internal:9000/", false, true},
		{"http://localhost:9000", false, true},
		{"http://127.0.0.1:4566", false, true},
		{"http://[::1]:9000", false, true},
		{"http://minio.internal:9000", false, false},
		{"http://10.0.0.5:9000", false, false},
		{"http://minio.internal:9000", true, true},
		{"http://localhost.example.com", false, false},
		{"https://user:pass@s3.example.com", false, false},
		{"ftp://s3.example.com", false, false},
		{"s3.example.com", false, false},
		{"https://", false, false},
	} {
		if err := CheckEndpoint(c.endpoint, c.allowHTTP); (err == nil) != c.ok {
			t.Errorf("CheckEndpoint(%q, %v) = %v", c.endpoint, c.allowHTTP, err)
		}
	}
}
