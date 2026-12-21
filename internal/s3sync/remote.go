package s3sync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/pcmerc/local-athena/internal/engine"
)

// Remote reads an S3 prefix in place, for an encrypted cache: it lists the
// log files here, and DuckDB's httpfs extension reads each one as it is
// imported, so no copy is written to disk. DuckDB reads through a relay
// (see relay) that holds the credentials and passes on only reads under
// the prefix. It is an engine.Remote; Close it when done.
type Remote struct {
	o      Options
	client *s3.Client
	cfg    aws.Config
	// What the relay reaches: host[:port], https or not, and path or
	// virtual-host style.
	host, style string
	tls         bool

	// Narrow, if set, may narrow the days a List lists, to the newest
	// (once --follow checks for new logs); the files an earlier List
	// found outside them are kept.
	Narrow func(engine.DateRange) engine.DateRange

	mu     sync.Mutex
	known  map[string]object // what List last found, by key
	relay  *relay
	closed bool
}

// NewRemote sets up reading o.URI in place, with the usual AWS
// configuration (see Client). o.CacheDir is not used: nothing is
// downloaded.
func NewRemote(ctx context.Context, o Options) (*Remote, error) {
	client, cfg, err := clientConfig(ctx, o)
	if err != nil {
		return nil, err
	}
	r := &Remote{o: o, client: client, cfg: cfg, tls: true}
	// --s3-endpoint, or else AWS_ENDPOINT_URL(_S3) or endpoint_url in the
	// profile, as the client resolved them.
	endpoint := aws.ToString(client.Options().BaseEndpoint)
	if o.Endpoint == "" && endpoint != "" {
		if err := CheckEndpoint(endpoint, o.AllowHTTP); err != nil {
			return nil, err
		}
	}
	if endpoint != "" {
		u, _ := url.Parse(endpoint)
		if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return nil, fmt.Errorf("the S3 endpoint %s has a path: reading S3 in place, with --encrypt-cache, takes only a host and port", u.Redacted())
		}
		r.host, r.tls, r.style = u.Host, u.Scheme == "https", "path"
		return r, nil
	}
	// The region's endpoint, as the SDK resolves it (amazonaws.com.cn in
	// China, say). Virtual-host style, but for bucket names with dots,
	// which TLS certificates for *.s3.<region>.amazonaws.com don't cover.
	ep, err := s3.NewDefaultEndpointResolverV2().ResolveEndpoint(ctx, s3.EndpointParameters{
		Bucket: aws.String(o.URI.Bucket), Region: aws.String(cfg.Region), ForcePathStyle: aws.Bool(true),
	})
	if err != nil {
		return nil, fmt.Errorf("finding the S3 endpoint for %s: %w", cfg.Region, err)
	}
	if ep.URI.Scheme != "https" || ep.URI.Host == "" {
		return nil, fmt.Errorf("unexpected S3 endpoint %s", ep.URI.Redacted())
	}
	r.host, r.style = ep.URI.Host, "vhost"
	if strings.Contains(o.URI.Bucket, ".") {
		r.style = "path"
	}
	return r, nil
}

// Path is what the engine's Source.Path is: the URI of the folder the
// prefix is in (its NamePrefix the rest, as with Sync's LocalDir).
func (r *Remote) Path() string { return "s3://" + r.o.URI.Bucket + "/" + r.o.URI.DirPrefix() }

// List lists the log files under the prefix from the days in dates. With
// a Feed, it adds the objects the queue told of, and lists the prefix only
// when the Feed says a listing is due; without one, a check for a queue's
// Wake (engine.Woken) gives what the last listing found.
func (r *Remote) List(ctx context.Context, dates engine.DateRange) ([]engine.RemoteFile, error) {
	o := r.o
	o.Dates = dates
	r.mu.Lock()
	first := r.known == nil
	r.mu.Unlock()
	var notes []*notice
	doList := true
	if f := r.o.Feed; f != nil {
		notes, doList = f.take(time.Now())
		listErr := false
		defer func() { f.done(ctx, notes, func(string) bool { return !listErr && ctx.Err() == nil }) }()
		if doList {
			started := time.Now()
			defer func() {
				if !listErr {
					f.listed(started)
				}
			}()
		}
		if !doList && !first {
			return r.merge(nil, notes, dates, true), nil
		}
		files, err := r.list(ctx, o, dates, notes)
		listErr = err != nil
		return files, err
	}
	if engine.Woken(ctx) && !first {
		return r.merge(nil, nil, dates, true), nil
	}
	return r.list(ctx, o, dates, nil)
}

// list lists the prefix, and merges what it found with notes.
func (r *Remote) list(ctx context.Context, o Options, dates engine.DateRange, notes []*notice) ([]engine.RemoteFile, error) {
	r.mu.Lock()
	narrowed := false
	if r.Narrow != nil && r.known != nil {
		if d := r.Narrow(dates); d != dates {
			// The days before were seen in full; --keep's cut was made then.
			o.Dates, o.Keep, o.KeepBytes, narrowed = d, 0, 0, true
			o.Progress = nil
		}
	}
	r.mu.Unlock()
	prog := Progress{Listing: true}
	report := func() {
		if o.Progress != nil {
			o.Progress(prog)
		}
	}
	found, err := list(ctx, r.client, o, &Result{}, &prog, report)
	if err != nil {
		return nil, err
	}
	prog.Listing = false
	report()
	return r.merge(found, notes, dates, narrowed), nil
}

// merge adds what a listing found, and what a queue told of, to what is
// known (to it alone, when the listing was of the newest days only), and
// gives the files from the days in dates.
func (r *Remote) merge(found []object, notes []*notice, dates engine.DateRange, keepKnown bool) []engine.RemoteFile {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !keepKnown || r.known == nil {
		r.known = map[string]object{}
	}
	for _, obj := range found {
		r.known[obj.key] = obj
	}
	for _, n := range notes {
		if _, ok := r.known[n.obj.key]; !ok {
			r.known[n.obj.key] = n.obj
		}
	}
	out := make([]engine.RemoteFile, 0, len(r.known))
	for key, obj := range r.known {
		if !dates.KeepPath(strings.TrimPrefix(key, r.o.URI.DirPrefix())) {
			delete(r.known, key) // now before --since, or cut by --keep
			continue
		}
		out = append(out, engine.RemoteFile{Path: "s3://" + r.o.URI.Bucket + "/" + key, Size: obj.size, Modified: obj.modified})
	}
	return out
}

// key is the object key of a path List gave, or an error for any other.
func (r *Remote) key(path string) (string, error) {
	key, ok := strings.CutPrefix(path, "s3://"+r.o.URI.Bucket+"/")
	if !ok || !strings.HasPrefix(key, r.o.URI.DirPrefix()) {
		return "", fmt.Errorf("%s is not under %s", path, r.o.URI)
	}
	if _, err := keyPath(key); err != nil {
		return "", fmt.Errorf("%s: the key %w", path, err)
	}
	return key, nil
}

// Head returns up to n bytes from the start of a file.
func (r *Remote) Head(ctx context.Context, path string, n int) ([]byte, error) {
	key, err := r.key(path)
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	out, err := r.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(r.o.URI.Bucket), Key: aws.String(key), Range: aws.String(fmt.Sprintf("bytes=0-%d", n-1)),
	})
	if err != nil {
		return nil, explain(err)
	}
	defer out.Body.Close()
	return io.ReadAll(io.LimitReader(out.Body, int64(n)))
}

var secretName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Prepare points DuckDB at the relay, with a temporary secret (held in
// memory, never written down) for the prefix's folder only. The secret
// holds the relay's key for this run, not the AWS credentials: the relay
// signs with those, and the SDK refreshes them when they expire.
func (r *Remote) Prepare(ctx context.Context, secret string, exec func(context.Context, string) error) error {
	if !secretName.MatchString(secret) {
		return fmt.Errorf("unexpected secret name %q", secret)
	}
	if r.cfg.Credentials == nil {
		return errors.New("no AWS credentials found. Run `aws configure` or `aws sso login`, set AWS_PROFILE, or pass --profile")
	}
	if _, err := r.cfg.Credentials.Retrieve(ctx); err != nil {
		return explain(err)
	}
	g, err := r.startRelay()
	if err != nil {
		return err
	}
	stmt, err := g.key.SecretSQL(secret, g.addr(), r.Path())
	if err != nil {
		return err
	}
	if err := exec(ctx, stmt); err != nil {
		return fmt.Errorf("pointing DuckDB at the S3 relay: %s", g.key.Redact(err.Error()))
	}
	return nil
}
