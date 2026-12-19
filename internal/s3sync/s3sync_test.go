package s3sync

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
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
			XMLName     xml.Name `xml:"ListBucketResult"`
			Name        string
			Prefix      string
			KeyCount    int
			IsTruncated bool
			Contents    []content
		}
		res.Name, res.Prefix = f.bucket, prefix
		keys := make([]string, 0)
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			res.Contents = append(res.Contents, content{k, len(f.objects[k]), "2026-12-01T00:00:00.000Z"})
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
	if p := localPath("/c", "b", "../../etc/passwd"); p != filepath.Join("/c", "b", "etc", "passwd") {
		t.Fatal(p)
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
