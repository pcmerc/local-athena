// Package duckext downloads the DuckDB extensions local-athena needs and
// does not have built in: httpfs, which an encrypted cache needs to write
// (DuckDB encrypts with the crypto library httpfs brings) and which reads
// S3 logs in place.
//
// DuckDB's own INSTALL fetches over plain HTTP, which some networks block,
// so the file is fetched here over HTTPS and handed to INSTALL from disk.
// What makes it safe to run is DuckDB itself: LOAD checks the extension's
// signature against the keys built into DuckDB, and refuses one that is
// unsigned or changed (allow_unsigned_extensions stays off).
package duckext

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// BaseURL is DuckDB's extension repository.
const BaseURL = "https://extensions.duckdb.org"

// The largest download, and what it may grow to: httpfs is about 9 MB
// compressed and 26 MB unpacked.
const (
	maxCompressed = 64 << 20
	maxUnpacked   = 256 << 20
)

var (
	versionRe  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	platformRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	nameRe     = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
)

// A Fetcher downloads extensions.
type Fetcher struct {
	// Client makes the requests; nil is NewClient().
	Client *http.Client
	// Base is the repository; "" is BaseURL. It must be https.
	Base string
}

// NewClient is an HTTP client that follows only https redirects.
func NewClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s: not https", req.URL.Redacted())
		}
		if len(via) >= 5 {
			return errors.New("stopped after 5 redirects")
		}
		return nil
	}}
}

// URL is where an extension is published, or an error if version,
// platform or name is not one DuckDB publishes under.
func (f *Fetcher) URL(version, platform, name string) (string, error) {
	switch {
	case !versionRe.MatchString(version):
		return "", fmt.Errorf("DuckDB %q is not a release, so its extensions aren't published", version)
	case !platformRe.MatchString(platform):
		return "", fmt.Errorf("unexpected DuckDB platform %q", platform)
	case !nameRe.MatchString(name):
		return "", fmt.Errorf("unexpected extension name %q", name)
	}
	base := f.Base
	if base == "" {
		base = BaseURL
	}
	if len(base) < 8 || base[:8] != "https://" {
		return "", fmt.Errorf("refusing to fetch extensions from %s: not https", base)
	}
	return base + "/" + version + "/" + platform + "/" + name + ".duckdb_extension.gz", nil
}

// Fetch downloads an extension into a new folder in dir (made 0700 if it
// is not there) and returns the file's path, NAME.duckdb_extension: the
// name INSTALL reads the extension's from. The caller installs it, then
// removes the file and the folder.
func (f *Fetcher) Fetch(ctx context.Context, version, platform, name, dir string) (string, error) {
	u, err := f.URL(version, platform, name)
	if err != nil {
		return "", err
	}
	client := f.Client
	if client == nil {
		client = NewClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("downloading DuckDB's %s extension: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("downloading DuckDB's %s extension from %s: %s", name, u, resp.Status)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(dir, ".download-"+name+"-*")
	if err != nil {
		return "", err
	}
	out, err := os.OpenFile(filepath.Join(tmp, name+".duckdb_extension"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	done := false
	defer func() {
		if !done {
			out.Close()
			os.Remove(out.Name())
			os.Remove(tmp)
		}
	}()
	body := &capped{r: resp.Body, n: maxCompressed, what: "download"}
	zr, err := gzip.NewReader(body)
	if err != nil {
		return "", fmt.Errorf("downloading DuckDB's %s extension: %w", name, err)
	}
	if _, err := io.Copy(out, &capped{r: zr, n: maxUnpacked, what: "unpacked extension"}); err != nil {
		return "", fmt.Errorf("downloading DuckDB's %s extension: %w", name, err)
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	done = true
	return out.Name(), nil
}

// capped reads at most n bytes and fails past them.
type capped struct {
	r    io.Reader
	n    int64
	what string
}

func (c *capped) Read(p []byte) (int, error) {
	if c.n <= 0 {
		// One more byte would be over: see if there is one.
		var b [1]byte
		n, err := c.r.Read(b[:])
		if n > 0 {
			return 0, fmt.Errorf("the %s is larger than expected", c.what)
		}
		return 0, err
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	n, err := c.r.Read(p)
	c.n -= int64(n)
	return n, err
}
