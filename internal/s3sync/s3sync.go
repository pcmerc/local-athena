// Package s3sync mirrors AWS log files from S3 into a local cache directory,
// downloading only the files it does not already have.
package s3sync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/pcmerc/local-athena/internal/engine"
)

// URI is a parsed s3://bucket/prefix.
type URI struct {
	Bucket string
	Prefix string
}

// IsS3 reports whether s names an S3 location.
func IsS3(s string) bool { return strings.HasPrefix(strings.ToLower(s), "s3://") }

// ParseURI parses s3://bucket[/prefix].
func ParseURI(s string) (URI, error) {
	if !IsS3(s) {
		return URI{}, fmt.Errorf("not an s3:// URI: %q", s)
	}
	rest := s[len("s3://"):]
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return URI{}, fmt.Errorf("no bucket in %q", s)
	}
	return URI{Bucket: bucket, Prefix: prefix}, nil
}

// DirPrefix is the prefix up to and including its last slash.
func (u URI) DirPrefix() string {
	if i := strings.LastIndex(u.Prefix, "/"); i >= 0 {
		return u.Prefix[:i+1]
	}
	return ""
}

// String formats the URI.
func (u URI) String() string { return "s3://" + u.Bucket + "/" + u.Prefix }

// Options configure Sync.
type Options struct {
	URI      URI
	CacheDir string // files land in CacheDir/<bucket>/<key>
	Dates    engine.DateRange

	Profile  string // AWS shared-config profile
	Region   string // bucket region; detected when empty
	Endpoint string // custom S3 endpoint (MinIO, LocalStack); implies path-style

	Concurrency int
	Progress    func(Progress)
	Logf        func(format string, args ...any)
}

// Progress reports how a sync is going.
type Progress struct {
	Listed          int
	ToDownload      int
	Downloaded      int
	BytesToDownload int64
	BytesDownloaded int64
	Listing         bool
}

// Result summarises a sync.
type Result struct {
	LocalDir   string // mirror of DirPrefix: pass to the engine as Source
	Label      string // s3://bucket/DirPrefix: the engine's SourceLabel
	Listed     int
	Downloaded int
	Bytes      int64
}

// LocalDir is where the files under u's DirPrefix are kept.
func LocalDir(cacheDir string, u URI) string {
	return filepath.Join(cacheDir, u.Bucket, filepath.FromSlash(u.DirPrefix()))
}

type object struct {
	key      string
	size     int64
	modified time.Time
}

// Client builds an S3 client from the usual AWS configuration (env vars,
// ~/.aws/config and credentials, SSO, instance roles).
func Client(ctx context.Context, o Options) (*s3.Client, error) {
	var opts []func(*config.LoadOptions) error
	if o.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(o.Profile))
	}
	if o.Region != "" {
		opts = append(opts, config.WithRegion(o.Region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	s3opts := func(so *s3.Options) {
		// S3-compatible servers often send no checksum; don't log about each file.
		so.DisableLogOutputChecksumValidationSkipped = true
		if o.Endpoint != "" {
			so.BaseEndpoint = aws.String(o.Endpoint)
			so.UsePathStyle = true
		}
	}
	client := s3.NewFromConfig(cfg, s3opts)
	if o.Region == "" && o.Endpoint == "" {
		// The bucket may live elsewhere than the configured region.
		if r := bucketRegion(ctx, client, o.URI.Bucket); r != "" && r != cfg.Region {
			cfg.Region = r
			client = s3.NewFromConfig(cfg, s3opts)
		}
	}
	return client, nil
}

func bucketRegion(ctx context.Context, c *s3.Client, bucket string) string {
	out, err := c.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	if err == nil {
		return aws.ToString(out.BucketRegion)
	}
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) && re.Response != nil {
		return re.Response.Header.Get("X-Amz-Bucket-Region")
	}
	return ""
}

// Folders under which AWS writes YYYY/MM/DD/ folders: load balancer and
// VPC Flow Logs by region, WAF by region and web ACL.
var regionDir = regexp.MustCompile(`(^|/)((elasticloadbalancing|vpcflowlogs)/[a-z0-9-]+|WAFLogs/[a-z0-9-]+/[^/]+)/$`)

// listPrefixes picks the prefixes to list. With a start date and a prefix
// that stops at such a folder (.../elasticloadbalancing/<region>/, say), it
// lists one prefix per day instead of the whole history.
func listPrefixes(u URI, dates engine.DateRange, now time.Time) []string {
	if dates.Since.IsZero() || !regionDir.MatchString(u.Prefix) {
		return []string{u.Prefix}
	}
	until := dates.Until
	if until.IsZero() {
		until = now.UTC().Truncate(24 * time.Hour)
	}
	days := int(until.Sub(dates.Since).Hours()/24) + 1
	if days <= 0 || days > 1000 {
		return []string{u.Prefix}
	}
	out := make([]string, 0, days)
	for d := dates.Since; !d.After(until); d = d.AddDate(0, 0, 1) {
		out = append(out, u.Prefix+d.Format("2006/01/02/"))
	}
	return out
}

func (o Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Sync downloads every log file under the URI that is not already cached.
func Sync(ctx context.Context, o Options) (*Result, error) {
	client, err := Client(ctx, o)
	if err != nil {
		return nil, err
	}
	return SyncWith(ctx, client, o)
}

// SyncWith is Sync with a ready-made client.
func SyncWith(ctx context.Context, client *s3.Client, o Options) (*Result, error) {
	if o.Concurrency <= 0 {
		o.Concurrency = 16
	}
	res := &Result{
		LocalDir: LocalDir(o.CacheDir, o.URI),
		Label:    "s3://" + o.URI.Bucket + "/" + o.URI.DirPrefix(),
	}
	if err := os.MkdirAll(res.LocalDir, 0o755); err != nil {
		return nil, err
	}
	prog := Progress{Listing: true}
	report := func() {
		if o.Progress != nil {
			o.Progress(prog)
		}
	}

	var todo []object
	for _, prefix := range listPrefixes(o.URI, o.Dates, time.Now()) {
		p := s3.NewListObjectsV2Paginator(client, &s3.ListObjectsV2Input{
			Bucket: aws.String(o.URI.Bucket),
			Prefix: aws.String(prefix),
		})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("listing %s: %w", "s3://"+o.URI.Bucket+"/"+prefix, explain(err))
			}
			for _, obj := range page.Contents {
				key := aws.ToString(obj.Key)
				if !engine.IsLogFile(key) || !o.Dates.KeepPath(strings.TrimPrefix(key, o.URI.DirPrefix())) {
					continue
				}
				prog.Listed++
				size := aws.ToInt64(obj.Size)
				local := localPath(o.CacheDir, o.URI.Bucket, key)
				if st, err := os.Stat(local); err == nil && st.Size() == size {
					continue // log files never change once written
				}
				todo = append(todo, object{key, size, aws.ToTime(obj.LastModified)})
				prog.ToDownload++
				prog.BytesToDownload += size
			}
			report()
		}
	}
	prog.Listing = false
	res.Listed = prog.Listed
	report()
	if len(todo) == 0 {
		return res, nil
	}
	o.logf("Downloading %d new files (%s) from %s", len(todo), HumanBytes(prog.BytesToDownload), o.URI)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		done     atomic.Int64
		bytes    atomic.Int64
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan object)
	for i := 0; i < o.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				if err := download(ctx, client, o, obj); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					continue
				}
				d := done.Add(1)
				b := bytes.Add(obj.size)
				mu.Lock()
				prog.Downloaded, prog.BytesDownloaded = int(d), b
				report()
				mu.Unlock()
			}
		}()
	}
feed:
	for _, obj := range todo {
		select {
		case jobs <- obj:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	res.Downloaded, res.Bytes = int(done.Load()), bytes.Load()
	if firstErr != nil {
		return res, firstErr
	}
	return res, ctx.Err()
}

func localPath(cacheDir, bucket, key string) string {
	clean := path.Clean("/" + key) // no escaping the cache with ../
	return filepath.Join(cacheDir, bucket, filepath.FromSlash(clean))
}

func download(ctx context.Context, client *s3.Client, o Options, obj object) error {
	local := localPath(o.CacheDir, o.URI.Bucket, obj.key)
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		return err
	}
	out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(o.URI.Bucket), Key: aws.String(obj.key)})
	if err != nil {
		return fmt.Errorf("downloading s3://%s/%s: %w", o.URI.Bucket, obj.key, explain(err))
	}
	defer out.Body.Close()
	tmp, err := os.CreateTemp(filepath.Dir(local), ".part-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, out.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), local)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return fmt.Errorf("downloading s3://%s/%s: %w", o.URI.Bucket, obj.key, err)
	}
	if !obj.modified.IsZero() {
		_ = os.Chtimes(local, obj.modified, obj.modified)
	}
	return nil
}

// explain adds a hint to the errors people hit most.
func explain(err error) error {
	m := err.Error()
	switch {
	case strings.Contains(m, "no EC2 IMDS role found"), strings.Contains(m, "failed to retrieve credentials"),
		strings.Contains(m, "get credentials"):
		return fmt.Errorf("%w\n\nNo AWS credentials found. Run `aws configure` or `aws sso login`, set AWS_PROFILE, or pass --profile", err)
	case strings.Contains(m, "AccessDenied"), strings.Contains(m, "StatusCode: 403"):
		return fmt.Errorf("%w\n\nThe credentials in use cannot read this bucket (needs s3:ListBucket and s3:GetObject)", err)
	}
	return err
}

// HumanBytes formats n like "12.3 MB".
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
