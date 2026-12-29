package ipranges

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/pcmerc/local-athena/internal/abuseipdb"
)

// maxDownload: well above the largest list (AWS's, a few MB).
const maxDownload = 64 << 20

// NewClient is the client Download is meant for. A redirect may only go to
// another https address, so the lists never come over plain HTTP, where
// anyone on the way could change them.
func NewClient() *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s: not https", req.URL.Redacted())
		}
		if len(via) >= 5 {
			return errors.New("stopped after 5 redirects")
		}
		return nil
	}}
}

// Download fetches every list in sources into dir, checks that each one
// reads, and replaces the old copy only then. A list that fails is
// reported and left as it was; the others are still saved. It returns the
// files written and an error naming the lists that failed. key is the API
// key for AbuseIPDB's list, which goes to it alone.
func Download(ctx context.Context, client *http.Client, sources []Source, dir, key string, logf func(string, ...any)) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var out []string
	var failed []string
	for _, src := range sources {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if p := filepath.Join(dir, src.File()); src.minAge > 0 {
			if fi, err := os.Stat(p); err == nil && time.Since(fi.ModTime()) < src.minAge {
				why := "its publisher asks for no more"
				if src.NeedsKey() {
					why = "a free AbuseIPDB key may fetch it only 5 times a day"
				}
				logf("Kept %s: fetched under %s ago, and %s\n", p, fmtAge(src.minAge), why)
				out = append(out, p)
				continue
			}
		}
		p, n, err := fetch(ctx, client, src, dir, key)
		if err != nil {
			logf("%s: %v\n", src.Name, err)
			failed = append(failed, src.Name)
			continue
		}
		if n == 1 {
			logf("Saved %s (1 range)\n", p)
		} else {
			logf("Saved %s (%d ranges)\n", p, n)
		}
		out = append(out, p)
	}
	if len(failed) > 0 {
		return out, fmt.Errorf("could not download %d of %d lists: %v", len(failed), len(sources), failed)
	}
	return out, nil
}

func fetch(ctx context.Context, client *http.Client, src Source, dir, key string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "local-athena")
	if src.NeedsKey() {
		if err := abuseipdb.CheckKey(key); err != nil {
			return "", 0, err
		}
		abuseipdb.SetHeaders(req, key)
		own := *client
		own.CheckRedirect = abuseipdb.NoRedirect
		client = &own
	}
	res, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer res.Body.Close()
	if src.NeedsKey() {
		if err := abuseipdb.StatusError(res); err != nil {
			return "", 0, err
		}
	}
	if res.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("%s: %s", src.URL, res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxDownload+1))
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", src.URL, err)
	}
	if len(b) > maxDownload {
		return "", 0, fmt.Errorf("%s: larger than any list of IP ranges should be", src.URL)
	}
	es, _, err := src.parse(b)
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", src.URL, err)
	}
	tmp, err := os.CreateTemp(dir, "."+src.Name+"-*.tmp")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	dst := filepath.Join(dir, src.File())
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", 0, err
	}
	return dst, len(es), nil
}

// fmtAge is a minimum age as people say it: "an hour", "5 minutes".
func fmtAge(d time.Duration) string {
	switch {
	case d == time.Hour:
		return "an hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	default:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
}
