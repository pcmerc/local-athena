package geoip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DBIPBase is where DB-IP publishes its free (Lite) databases, monthly, as
// dbip-<kind>-lite-YYYY-MM.mmdb.gz. They are licensed CC BY 4.0, which asks
// for attribution: see Attribution.
const DBIPBase = "https://download.db-ip.com/free/"

// Attribution is the credit DB-IP Lite's license asks for.
const Attribution = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

// DBIPKinds are the Lite databases Download fetches.
var DBIPKinds = []string{"country", "asn"}

// Limits on what a download may be, well above the real sizes (tens of MB).
const (
	maxDownload = 512 << 20
	maxUnzipped = 1 << 30
)

// NewClient is the client Download is meant for. A redirect may only go to
// another https address, so the databases never come over plain HTTP,
// where anyone on the way could swap them.
func NewClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Minute, CheckRedirect: httpsOnly}
}

func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to %s: not https", req.URL.Redacted())
	}
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	return nil
}

// DBIPFile is the name Download saves a kind under.
func DBIPFile(kind string) string { return "dbip-" + kind + "-lite.mmdb" }

// Download fetches this month's DB-IP Lite databases (or last month's, early
// in a month) from base into dir, checks each one, and replaces the old one
// only once the new one has passed. It returns the files written.
func Download(ctx context.Context, client *http.Client, base, dir string, now time.Time, logf func(string, ...any)) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var out []string
	for _, kind := range DBIPKinds {
		var err error
		for _, month := range []time.Time{now, now.AddDate(0, -1, 0)} {
			name := fmt.Sprintf("dbip-%s-lite-%s.mmdb.gz", kind, month.UTC().Format("2006-01"))
			var p string
			p, err = fetch(ctx, client, strings.TrimSuffix(base, "/")+"/"+name, dir, kind)
			if errors.Is(err, errNotPublished) {
				logf("%s is not published yet; trying the month before\n", name)
				continue
			}
			if err == nil {
				logf("Saved %s (from %s)\n", p, name)
				out = append(out, p)
			}
			break
		}
		if err != nil {
			return out, fmt.Errorf("DB-IP %s database: %w", kind, err)
		}
	}
	return out, nil
}

var errNotPublished = errors.New("not published")

func fetch(ctx context.Context, client *http.Client, url, dir, kind string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "local-athena")
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return "", errNotPublished
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, res.Status)
	}
	zr, err := gzip.NewReader(io.LimitReader(res.Body, maxDownload))
	if err != nil {
		return "", fmt.Errorf("%s: not a gzip file: %w", url, err)
	}
	tmp, err := os.CreateTemp(dir, ".dbip-"+kind+"-*.tmp")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	n, err := io.Copy(tmp, io.LimitReader(zr, maxUnzipped+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	if n > maxUnzipped {
		return "", fmt.Errorf("%s: larger than any GeoIP database should be", url)
	}
	if err := check(tmp.Name(), kind); err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	dst := filepath.Join(dir, DBIPFile(kind))
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", err
	}
	return dst, nil
}

// check opens a downloaded database, verifies its structure and that it is
// the kind asked for.
func check(path, kind string) error {
	r, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("not a MaxMind DB file: %w", err)
	}
	defer r.Close()
	// Verify walks the search tree and data section. An empty description
	// is only metadata, and not worth refusing a database for.
	if err := r.Verify(); err != nil && !strings.Contains(err.Error(), "description") {
		return fmt.Errorf("damaged database: %w", err)
	}
	if !strings.Contains(strings.ToLower(r.Metadata.DatabaseType), kind) {
		return fmt.Errorf("a %q database, not a %s one", r.Metadata.DatabaseType, kind)
	}
	return nil
}
