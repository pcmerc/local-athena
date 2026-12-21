package s3sync

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"

	"github.com/pcmerc/local-athena/internal/relaykey"
)

// A relay is what DuckDB reads the prefix through: a plain-HTTP S3
// endpoint on 127.0.0.1 that holds the AWS credentials, so that DuckDB
// never does. DuckDB signs each request with a key made for this run,
// which the relay checks; the relay then sends on reads (GET and HEAD) of
// objects under the prefix, and listings within it, signed with the real
// credentials. Whatever SQL runs, then, it can't write to the bucket,
// delete from it or read past the prefix with them, and a secret it makes
// or replaces holds nothing worth having.
type relay struct {
	r        *Remote
	key      *relaykey.Key
	ln       net.Listener
	srv      *http.Server
	client   *http.Client
	signer   *v4.Signer
	upstream string // https://host or http://host
}

// relayRegion is the region DuckDB signs for. Any will do: the relay
// checks it, and signs for the bucket's own.
const relayRegion = relaykey.Region

// emptySHA256 is the SHA-256 of an empty body, which GET and HEAD send.
const emptySHA256 = relaykey.EmptySHA256

func newRelay(r *Remote) (*relay, error) {
	g := &relay{r: r, key: relaykey.New(), signer: v4.NewSigner(func(o *v4.SignerOptions) {
		// S3 signs the path as sent, escaped once.
		o.DisableURIPathEscaping = true
	})}
	g.upstream = "https://" + r.host
	if !r.tls {
		g.upstream = "http://" + r.host
	}
	// The SDK's transport: its proxy, CA bundle and timeouts. Redirects
	// are passed back, not followed.
	var rt http.RoundTripper = http.DefaultTransport
	if bc, ok := r.client.Options().HTTPClient.(*awshttp.BuildableClient); ok {
		rt = bc.GetTransport()
	}
	g.client = &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("starting the local S3 relay for DuckDB: %w", err)
	}
	g.ln = ln
	g.srv = &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	go g.srv.Serve(ln)
	return g, nil
}

func (g *relay) addr() string { return g.ln.Addr().String() }

func (g *relay) close() error { return g.srv.Close() }

// relayError is a refusal, in the shape S3 sends one.
func relayError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>local-athena: %s</Message></Error>", code, xmlEscape(msg))
}

func xmlEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// listParams are the query parameters a listing may have: what DuckDB
// sends for a glob (ListObjectsV2).
var listParams = map[string]bool{
	"list-type": true, "prefix": true, "delimiter": true, "continuation-token": true,
	"max-keys": true, "start-after": true, "encoding-type": true,
}

func (g *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		relayError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "only reads are passed on: the logs are read in place, never written")
		return
	}
	rawPath, rawQuery, _ := strings.Cut(req.RequestURI, "?")
	if err := g.key.Verify(req, rawPath, rawQuery); err != nil {
		relayError(w, http.StatusForbidden, "AccessDenied", err.Error())
		return
	}
	path, err := url.PathUnescape(rawPath)
	if err != nil || !strings.HasPrefix(path, "/") {
		relayError(w, http.StatusBadRequest, "InvalidURI", "a path that can't be read")
		return
	}
	bucket, key, _ := strings.Cut(path[1:], "/")
	dir := g.r.o.URI.DirPrefix()
	if bucket != g.r.o.URI.Bucket {
		relayError(w, http.StatusForbidden, "AccessDenied", "only the bucket "+g.r.o.URI.Bucket+" is read")
		return
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		relayError(w, http.StatusBadRequest, "InvalidArgument", "a query string that can't be read")
		return
	}
	out := url.Values{}
	if key == "" {
		// A listing: only of the prefix's folder.
		for k := range q {
			if !listParams[k] {
				relayError(w, http.StatusForbidden, "AccessDenied", "a listing with that parameter is not passed on")
				return
			}
		}
		if req.Method != http.MethodGet || q.Get("list-type") != "2" || !strings.HasPrefix(q.Get("prefix"), dir) {
			relayError(w, http.StatusForbidden, "AccessDenied", "only listings under "+dir+" are passed on")
			return
		}
		out = q
	} else {
		if len(q) != 0 {
			relayError(w, http.StatusForbidden, "AccessDenied", "only plain reads of objects are passed on")
			return
		}
		if !strings.HasPrefix(key, dir) {
			relayError(w, http.StatusForbidden, "AccessDenied", "only objects under "+dir+" are read")
			return
		}
		if _, err := keyPath(key); err != nil {
			relayError(w, http.StatusForbidden, "AccessDenied", "a key that is not a plain path is not read")
			return
		}
	}
	g.forward(w, req, key, out)
}

// forward sends a read on to S3, signed with the real credentials, and
// passes the answer back.
func (g *relay) forward(w http.ResponseWriter, req *http.Request, key string, q url.Values) {
	ctx := req.Context()
	u, _ := url.Parse(g.upstream)
	bucket := g.r.o.URI.Bucket
	switch {
	case g.r.style == "vhost":
		u.Host = bucket + "." + u.Host
		u.Path, u.RawPath = "/"+key, "/"+escapePath(key)
	case key == "":
		u.Path, u.RawPath = "/"+bucket, "/"+escapePath(bucket)
	default:
		u.Path, u.RawPath = "/"+bucket+"/"+key, "/"+escapePath(bucket)+"/"+escapePath(key)
	}
	u.RawQuery = canonicalQuery(q)
	up, err := http.NewRequestWithContext(ctx, req.Method, u.String(), nil)
	if err != nil {
		relayError(w, http.StatusBadGateway, "InternalError", "building the request to S3 failed")
		return
	}
	for _, h := range []string{"Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if v := req.Header.Get(h); v != "" {
			up.Header.Set(h, v)
		}
	}
	up.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	creds, err := g.r.cfg.Credentials.Retrieve(ctx)
	if err != nil {
		relayError(w, http.StatusForbidden, "AccessDenied", "no AWS credentials: "+explain(err).Error())
		return
	}
	if err := g.signer.SignHTTP(ctx, creds, up, emptySHA256, "s3", g.r.cfg.Region, time.Now().UTC()); err != nil {
		relayError(w, http.StatusBadGateway, "InternalError", "signing the request to S3: "+err.Error())
		return
	}
	resp, err := g.client.Do(up)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL
		}
		relayError(w, http.StatusBadGateway, "InternalError", "reaching S3: "+err.Error())
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Connection", "Keep-Alive", "Transfer-Encoding", "Trailer", "Upgrade", "Proxy-Authenticate", "Set-Cookie",
			"Location": // a redirect stops here: DuckDB is not to follow S3 elsewhere
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if req.Method != http.MethodHead {
		io.Copy(w, resp.Body)
	}
}

// canonicalQuery is q as Signature Version 4 has it.
func canonicalQuery(q url.Values) string { return relaykey.CanonicalQuery(q) }

// escapePath escapes a key for a URL path as S3 signs it: all but
// letters, digits, -._~ and the slashes.
func escapePath(s string) string { return relaykey.Escape(s, false) }

// startRelay starts the relay once.
func (r *Remote) startRelay() (*relay, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("the S3 source is closed")
	}
	if r.relay == nil {
		g, err := newRelay(r)
		if err != nil {
			return nil, err
		}
		r.relay = g
	}
	return r.relay, nil
}

// Close stops the relay DuckDB reads through.
func (r *Remote) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.relay == nil {
		return nil
	}
	return r.relay.close()
}
