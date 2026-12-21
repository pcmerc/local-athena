package duckext

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestFetch(t *testing.T) {
	ext := []byte("\x00asm pretend extension")
	big := gz(make([]byte, maxUnpacked+1))
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/v2.0.1/linux_amd64/httpfs.duckdb_extension.gz":
			w.Write(gz(ext))
		case "/v2.0.1/linux_amd64/big.duckdb_extension.gz":
			w.Write(big)
		case "/v2.0.1/linux_amd64/plain.duckdb_extension.gz":
			w.Write(ext) // not gzip
		case "/v2.0.1/linux_amd64/away.duckdb_extension.gz":
			http.Redirect(w, r, "http://example.com/x", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := srv.Client()
	client.CheckRedirect = NewClient().CheckRedirect
	f := &Fetcher{Client: client, Base: srv.URL}
	dir := t.TempDir()
	ctx := context.Background()

	p, err := f.Fetch(ctx, "v2.0.1", "linux_amd64", "httpfs", dir)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	// Windows files have no Unix permissions to check.
	private := runtime.GOOS == "windows" || st.Mode().Perm() == 0o600
	if !bytes.Equal(got, ext) || !private || filepath.Dir(filepath.Dir(p)) != dir || filepath.Base(p) != "httpfs.duckdb_extension" {
		t.Errorf("fetched %s %v: %q", p, st.Mode(), got)
	}
	os.Remove(p)
	os.Remove(filepath.Dir(p))

	for _, c := range []struct{ version, platform, name, want string }{
		{"v2.0.1-dev42", "linux_amd64", "httpfs", "not a release"},
		{"v2.0.1", "../../etc", "httpfs", "platform"},
		{"v2.0.1", "linux_amd64", "httpfs/../x", "extension name"},
		{"v2.0.1", "linux_amd64", "missing", "404"},
		{"v2.0.1", "linux_amd64", "big", "larger than expected"},
		{"v2.0.1", "linux_amd64", "plain", "gzip"},
		{"v2.0.1", "linux_amd64", "away", "not https"},
	} {
		if _, err := f.Fetch(ctx, c.version, c.platform, c.name, dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s/%s/%s: %v, want %q", c.version, c.platform, c.name, err, c.want)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("failed downloads left %v", left)
	}
	if _, err := (&Fetcher{Base: "http://extensions.duckdb.org"}).URL("v2.0.1", "linux_amd64", "httpfs"); err == nil {
		t.Error("an http repository was taken")
	}
	if u, _ := (&Fetcher{}).URL("v2.0.1", "osx_arm64", "httpfs"); u != "https://extensions.duckdb.org/v2.0.1/osx_arm64/httpfs.duckdb_extension.gz" {
		t.Errorf("URL: %s", u)
	}
}
