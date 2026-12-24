// Package s3sync mirrors AWS log files from S3 into a local cache directory,
// downloading only the files it does not already have.
package s3sync

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/pcmerc/local-athena/internal/awscfg"
	"github.com/pcmerc/local-athena/internal/engine"
)

// URI is a parsed s3://bucket/prefix.
type URI struct {
	Bucket string
	Prefix string
}

// IsS3 reports whether s names an S3 location.
func IsS3(s string) bool { return strings.HasPrefix(strings.ToLower(s), "s3://") }

// Bucket names: lower case, digits, dots and hyphens today; upper case and
// underscores in some old us-east-1 buckets.
var bucketName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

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
	if !bucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		return URI{}, fmt.Errorf("%q is not an S3 bucket name", bucket)
	}
	// The prefix becomes a folder in the cache, so it gets the same checks
	// as the keys under it.
	if dir := strings.TrimSuffix(prefix, "/"); dir != "" {
		if _, err := keyPath(dir); err != nil {
			return URI{}, fmt.Errorf("the prefix %q: %w", prefix, err)
		}
	}
	return URI{Bucket: bucket, Prefix: prefix}, nil
}

// keyPath turns an object key into a path under the bucket's folder in
// the cache, or refuses it. Keys are anyone's who can write to the bucket,
// so nothing is cleaned up or reinterpreted: a key that is not already a
// plain relative path on every system, such as "a/../b", "/a", "a//b",
// "a\..\b" (Windows treats \ as a separator) or "c:x", is refused.
func keyPath(key string) (string, error) {
	if !fs.ValidPath(key) || key == "." {
		return "", errors.New("not a plain relative path")
	}
	for _, r := range key {
		switch {
		case r == '\\' || r == ':':
			return "", fmt.Errorf("has %q in it", r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return "", errors.New("has a control character in it")
		}
	}
	for _, el := range strings.Split(key, "/") {
		if len(el) > 255 {
			return "", errors.New("has a name longer than 255 bytes in it")
		}
	}
	// On Windows this also refuses reserved names such as NUL and COM1.
	return filepath.Localize(key)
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
	// Keep, if set, downloads only the keys from the days a --keep of that
	// much reads (engine.KeepFrom), counted back from the newest key's day.
	// With no start date, it first lists only those days back from today,
	// and the whole prefix if they hold nothing (logs that stopped).
	Keep time.Duration
	// KeepBytes, if set, downloads only the newest days whose keys take
	// no more than that many bytes together (engine.KeepDays): a size
	// limit of --keep keeps no more of them, since the copies count
	// towards it. With Keep too, both narrow the days.
	KeepBytes int64

	Profile  string // AWS shared-config profile
	Role     string // an IAM role to assume with the profile's credentials
	Region   string // bucket region; detected when empty
	Endpoint string // custom S3 endpoint (MinIO, LocalStack); implies path-style
	// AllowHTTP lets Endpoint be plain http:// on a host other than this
	// machine; see CheckEndpoint.
	AllowHTTP bool

	// Narrow, if set, narrows the days a listing lists (to the newest,
	// once --follow checks for new logs).
	Narrow func(engine.DateRange) engine.DateRange
	// Feed, if set, holds the new objects an SQS queue told of (see
	// Queue): a sync downloads them, and lists the prefix only when the
	// Feed says one is due.
	Feed *Feed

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
	// Refused counts keys that cannot be a file name here (see keyPath), or
	// objects larger than MaxObjectSize;
	// Failed counts files whose download failed. Neither stops the rest.
	Refused int
	Failed  int
	// With a Feed: Told counts the objects the queue told of; Unlisted is
	// false when the prefix was not listed, as the queue says what is new;
	// Missed counts the files a listing downloaded that it had not told of.
	Told     int
	Unlisted bool
	Missed   int
}

// LocalDir is where the files under u's DirPrefix are kept.
func LocalDir(cacheDir string, u URI) string {
	return filepath.Join(cacheDir, u.Bucket, filepath.FromSlash(u.DirPrefix()))
}

type object struct {
	key      string
	rel      string // path under the bucket's folder (keyPath)
	size     int64
	modified time.Time
}

// CheckEndpoint vets a custom S3 endpoint: an http or https URL with a
// host, and no user name or password in it. Plain HTTP is for a server on
// this machine (localhost, 127.0.0.1, ::1): requests are signed, but
// anyone on the way reads the logs and could change them, so another host
// needs allowHTTP.
func CheckEndpoint(endpoint string, allowHTTP bool) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("--s3-endpoint %q is not an http or https URL", endpoint)
	}
	if u.User != nil {
		return errors.New("--s3-endpoint must not hold a user name or password; credentials come from the AWS profile")
	}
	if u.Scheme == "http" && !allowHTTP && !loopback(u.Hostname()) {
		return fmt.Errorf("--s3-endpoint %s is plain HTTP, where anyone on the network sees the logs and can change them: use https, or add --s3-allow-http for a server on a network you trust", u.Redacted())
	}
	return nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// Client builds an S3 client from the usual AWS configuration (env vars,
// ~/.aws/config and credentials, SSO, instance roles).
func Client(ctx context.Context, o Options) (*s3.Client, error) {
	c, _, err := clientConfig(ctx, o)
	return c, err
}

// clientConfig is Client, and the configuration it was made with, its
// region the bucket's.
func clientConfig(ctx context.Context, o Options) (*s3.Client, aws.Config, error) {
	if o.Endpoint != "" {
		if err := CheckEndpoint(o.Endpoint, o.AllowHTTP); err != nil {
			return nil, aws.Config{}, err
		}
	}
	cfg, err := awscfg.Load(ctx, awscfg.Options{Profile: o.Profile, Region: o.Region, Role: o.Role})
	if err != nil {
		return nil, aws.Config{}, err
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
	return client, cfg, nil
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
	if err := os.MkdirAll(res.LocalDir, 0o700); err != nil {
		return nil, err
	}
	// Every file is written through the bucket's folder as an os.Root, so
	// nothing (a link planted in the cache included) can lead outside it.
	root, err := os.OpenRoot(filepath.Join(o.CacheDir, o.URI.Bucket))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	prog := Progress{Listing: true}
	report := func() {
		if o.Progress != nil {
			o.Progress(prog)
		}
	}
	var (
		listed []object
		notes  []*notice
		failed = map[string]bool{} // keys whose download failed
	)
	doList := true
	if o.Feed != nil {
		notes, doList = o.Feed.take(time.Now())
		res.Told, res.Unlisted = len(notes), !doList
		defer func() {
			// The messages all of whose objects are here are deleted.
			o.Feed.done(ctx, notes, func(key string) bool { return ctx.Err() == nil && !failed[key] })
		}()
	}
	if doList {
		lo := o
		if o.Narrow != nil {
			lo.Dates = o.Narrow(o.Dates)
		}
		started := time.Now()
		var err error
		if listed, err = list(ctx, client, lo, res, &prog, report); err != nil {
			for _, n := range notes {
				failed[n.obj.key] = true
			}
			return nil, err
		}
		if o.Feed != nil {
			o.Feed.listed(started)
		}
	}
	told := map[string]bool{}
	for _, n := range notes {
		told[n.obj.key] = true
	}
	if len(notes) > 0 {
		seen := map[string]bool{}
		for _, obj := range listed {
			seen[obj.key] = true
		}
		for _, n := range notes {
			if seen[n.obj.key] || !o.Dates.KeepPath(strings.TrimPrefix(n.obj.key, o.URI.DirPrefix())) {
				continue // listed anyway, or from before --since: nothing to do
			}
			seen[n.obj.key] = true
			listed = append(listed, n.obj)
			prog.Listed++
		}
	}
	var todo []object
	have := engine.DownloadsOf(ctx)
	for _, obj := range listed {
		if st, err := root.Stat(obj.rel); err == nil && st.Mode().IsRegular() && st.Size() == obj.size {
			continue // log files never change once written
		} else if err != nil && have.Read(filepath.Join(o.CacheDir, o.URI.Bucket, obj.rel), obj.size) {
			continue // deleted once it was read
		}
		todo = append(todo, obj)
		prog.ToDownload++
		prog.BytesToDownload += obj.size
		if o.Feed != nil && !told[obj.key] {
			res.Missed++
		}
	}
	prog.Listing = false
	res.Listed = prog.Listed
	report()
	if len(todo) == 0 {
		return res, nil
	}
	if doList {
		o.logf("Downloading %d new files (%s) from %s", len(todo), HumanBytes(prog.BytesToDownload), o.URI)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		done     atomic.Int64
		bytes    atomic.Int64
	)
	jobs := make(chan object)
	for i := 0; i < o.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				if err := download(ctx, client, root, o, obj); err != nil {
					// One file that cannot be written here (a name too long
					// for this disk, a file where a folder should be) must
					// not stop the others, on this run or the next.
					mu.Lock()
					res.Failed++
					failed[obj.key] = true
					if firstErr == nil {
						firstErr = err
					}
					if res.Failed <= maxReported && ctx.Err() == nil {
						o.logf("%v", err)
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
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if res.Failed > maxReported {
		o.logf("%d files could not be downloaded; they are tried again next time", res.Failed)
	}
	if res.Failed > 0 && res.Downloaded == 0 {
		// Nothing worked: most likely credentials or permissions, which
		// the first error explains.
		return res, firstErr
	}
	return res, nil
}

// list lists the log files under o.URI from the days o.Dates and o.Keep
// read, counting them in prog and refusing, in res, keys that can't be a
// file here.
func list(ctx context.Context, client *s3.Client, o Options, res *Result, prog *Progress, report func()) ([]object, error) {
	var found []object
	var newest time.Time           // the newest day a listed key is from
	byDay := map[time.Time]int64{} // the bytes of the listed keys of each day
	refuse := func(key string, err error) {
		res.Refused++
		if res.Refused <= maxReported {
			o.logf("Skipping s3://%s/%q: the key %v", o.URI.Bucket, key, err)
		}
	}
	now := time.Now()
	prefixes := listPrefixes(o.URI, o.Dates, now)
	var guessed time.Time // the first day listed, when it is a guess
	if o.Keep > 0 && o.Dates.Since.IsZero() {
		// Most likely the logs run to today: list only the days a keep
		// counted from now reads.
		d := o.Dates
		d.Since = engine.KeepFrom(now, now, o.Keep)
		if p := listPrefixes(o.URI, d, now); len(p) > 1 {
			prefixes, guessed = p, d.Since
		}
	}
list:
	for _, prefix := range prefixes {
		p := s3.NewListObjectsV2Paginator(client, &s3.ListObjectsV2Input{
			Bucket: aws.String(o.URI.Bucket),
			Prefix: aws.String(prefix),
			// Keys may hold characters XML cannot carry; ask for them encoded.
			EncodingType: types.EncodingTypeUrl,
		})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("listing %s: %w", "s3://"+o.URI.Bucket+"/"+prefix, explain(err))
			}
			for _, obj := range page.Contents {
				key := aws.ToString(obj.Key)
				if page.EncodingType == types.EncodingTypeUrl {
					k, err := url.QueryUnescape(key)
					if err != nil {
						refuse(key, err)
						continue
					}
					key = k
				}
				if !engine.IsLogFile(key) || !o.Dates.KeepPath(strings.TrimPrefix(key, o.URI.DirPrefix())) {
					continue
				}
				// Only keys under the prefix, as given: "incoming/../AWSLogs/…"
				// must not land in AWSLogs/'s folder.
				rel, err := keyPath(key)
				if err == nil && !strings.HasPrefix(key, o.URI.DirPrefix()) {
					err = errors.New("is not under " + o.URI.DirPrefix())
				}
				if err != nil {
					refuse(key, err)
					continue
				}
				size := aws.ToInt64(obj.Size)
				if size > MaxObjectSize {
					refuse(key, fmt.Errorf("is %s, more than the %s a log file is allowed", HumanBytes(size), HumanBytes(MaxObjectSize)))
					continue
				}
				prog.Listed++
				if day, ok := engine.PathDate(strings.TrimPrefix(key, o.URI.DirPrefix())); ok {
					if day.After(newest) {
						newest = day
					}
					byDay[day] += size
				}
				found = append(found, object{key, rel, size, aws.ToTime(obj.LastModified)})
			}
			report()
		}
	}
	if !guessed.IsZero() {
		// The logs stopped before today: the keep counts back from the
		// newest, so list the days before the guess it reads too, or (with
		// nothing found) the whole prefix.
		d := o.Dates
		d.Since, d.Until = engine.KeepFrom(newest, now, o.Keep), guessed.AddDate(0, 0, -1)
		switch {
		case prog.Listed == 0:
			prefixes = []string{o.URI.Prefix}
		case d.Since.Before(guessed):
			prefixes = listPrefixes(o.URI, d, now)
		default:
			prefixes = nil
		}
		guessed = time.Time{}
		if len(prefixes) > 0 {
			goto list
		}
	}
	var from time.Time // keys from days before it are left out
	if o.Keep > 0 && !newest.IsZero() {
		from = engine.KeepFrom(newest, now, o.Keep)
	}
	if o.KeepBytes > 0 {
		if f := engine.KeepDays(byDay, o.KeepBytes); f.After(from) {
			from = f
		}
	}
	if !from.IsZero() {
		kept := found[:0]
		for _, obj := range found {
			if day, ok := engine.PathDate(strings.TrimPrefix(obj.key, o.URI.DirPrefix())); ok && day.Before(from) {
				continue
			}
			kept = append(kept, obj)
		}
		found = kept
	}
	if res.Refused > maxReported {
		o.logf("Skipped %d objects in all: names that can't be files here, or larger than %s", res.Refused, HumanBytes(MaxObjectSize))
	}
	return found, nil
}

// MaxObjectSize is the largest object a sync downloads; a larger one is
// refused. AWS writes log files of megabytes; an object of hundreds of GB
// under the prefix would fill the disk. A variable for the tests.
var MaxObjectSize int64 = 4 << 30

// maxReported is how many refused keys or failed downloads are listed one
// by one before only a count is given.
const maxReported = 5

func download(ctx context.Context, client *s3.Client, root *os.Root, o Options, obj object) error {
	fail := func(err error) error {
		return fmt.Errorf("downloading s3://%s/%q: %w", o.URI.Bucket, obj.key, err)
	}
	dir := filepath.Dir(obj.rel)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(o.URI.Bucket), Key: aws.String(obj.key)})
	if err != nil {
		return fail(explain(err))
	}
	defer out.Body.Close()
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, engine.PartPrefix+hex.EncodeToString(rnd[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(err)
	}
	// The object can have been replaced since it was listed: never more
	// than MaxObjectSize, whatever it says now.
	n, err := io.Copy(f, io.LimitReader(out.Body, MaxObjectSize+1))
	if err == nil && n > MaxObjectSize {
		err = fmt.Errorf("larger than %s", HumanBytes(MaxObjectSize))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, obj.rel)
	}
	if err != nil {
		root.Remove(tmp)
		return fail(err)
	}
	if !obj.modified.IsZero() {
		_ = root.Chtimes(obj.rel, obj.modified, obj.modified)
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
