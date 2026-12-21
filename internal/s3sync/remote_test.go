package s3sync

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/engine"
)

func testCredentials(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sekrit/key+value")
	t.Setenv("AWS_SESSION_TOKEN", "tok'en")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_ENDPOINT_URL_S3", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
}

func gzipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func paths(files []engine.RemoteFile) []string {
	var out []string
	for _, f := range files {
		out = append(out, strings.TrimPrefix(f.Path, "s3://logs/AWSLogs/1/elasticloadbalancing/us-east-1/"))
	}
	sort.Strings(out)
	return out
}

func TestRemote(t *testing.T) {
	testCredentials(t)
	base := "AWSLogs/1/elasticloadbalancing/us-east-1/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{
		base + "2026/12/01/a.log.gz":  "aaaa",
		base + "2026/12/02/b.log.gz":  "bbbbbb",
		base + "2026/12/02/notes.txt": "skip me",
		"other/x.log.gz":              "elsewhere",
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	ctx := context.Background()
	u, _ := ParseURI("s3://logs/" + base)
	r, err := NewRemote(ctx, Options{URI: u, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	if r.host != host || r.style != "path" || r.tls || r.Path() != "s3://logs/"+base {
		t.Errorf("remote: %s %s %v %s", r.host, r.style, r.tls, r.Path())
	}
	files, err := r.List(ctx, engine.DateRange{})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(paths(files)); got != "[2026/12/01/a.log.gz 2026/12/02/b.log.gz]" || files[0].Size == 0 {
		t.Errorf("list: %s %+v", got, files)
	}
	if fake.gets.Load() != 0 {
		t.Errorf("listing read %d objects", fake.gets.Load())
	}
	head, err := r.Head(ctx, "s3://logs/"+base+"2026/12/02/b.log.gz", 2)
	if err != nil || string(head) != "bb" || fake.ranged.Load() != 1 {
		t.Errorf("head: %q %v (%d ranged)", head, err, fake.ranged.Load())
	}
	for _, p := range []string{"s3://logs/other/x.log.gz", "s3://other/" + base + "a.log.gz", "s3://logs/" + base + "../../x.log.gz"} {
		if _, err := r.Head(ctx, p, 2); err == nil {
			t.Errorf("head of %s was read", p)
		}
	}

	var stmt string
	exec := func(_ context.Context, q string) error { stmt = q; return nil }
	if err := r.Prepare(ctx, "local_athena_0", exec); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	g := r.relay
	for _, want := range []string{"CREATE OR REPLACE TEMPORARY SECRET local_athena_0 (TYPE s3", "KEY_ID '" + g.key.ID + "'", "SECRET '" + g.key.Secret + "'",
		"REGION 'us-east-1'", "ENDPOINT '" + g.addr() + "'", "URL_STYLE 'path'", "USE_SSL false", "SCOPE 's3://logs/" + base + "')"} {
		if !strings.Contains(stmt, want) {
			t.Errorf("secret lacks %s: %s", want, stmt)
		}
	}
	// DuckDB is given the relay's key, not the AWS credentials.
	for _, cred := range []string{"AKIDTEST", "sekrit", "tok"} {
		if strings.Contains(stmt, cred) {
			t.Errorf("the secret holds %s: %s", cred, stmt)
		}
	}
	if !strings.HasPrefix(g.addr(), "127.0.0.1:") || len(g.key.Secret) < 32 {
		t.Errorf("relay on %s, secret %d long", g.addr(), len(g.key.Secret))
	}
	stmt2 := ""
	r.Prepare(ctx, "local_athena_0", func(_ context.Context, q string) error { stmt2 = q; return nil })
	if stmt2 != stmt {
		t.Errorf("a second Prepare started another relay:\n%s\n%s", stmt, stmt2)
	}
	err = r.Prepare(ctx, "local_athena_0", func(_ context.Context, q string) error {
		return errors.New("Invalid Input Error: something about " + q)
	})
	if err == nil || strings.Contains(err.Error(), g.key.Secret) {
		t.Errorf("a failed secret: %v", err)
	}
	if err := r.Prepare(ctx, "x; DROP TABLE y", exec); err == nil {
		t.Error("a bad secret name was taken")
	}

	// Following: only the newest days are listed; the rest is remembered.
	fake.objects[base+"2026/12/03/c.log.gz"] = "c"
	r.Narrow = func(d engine.DateRange) engine.DateRange {
		d.Since = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
		d.Until = d.Since
		return d
	}
	fake.lists = nil
	files, err = r.List(ctx, engine.DateRange{})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(paths(files)); got != "[2026/12/01/a.log.gz 2026/12/02/b.log.gz 2026/12/03/c.log.gz]" || fmt.Sprint(fake.lists) != "["+base+"2026/12/03/]" {
		t.Errorf("narrowed: %s, listed %v", got, fake.lists)
	}
	// --since leaves the older ones out, remembered or not.
	files, _ = r.List(ctx, engine.DateRange{Since: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)})
	if got := fmt.Sprint(paths(files)); got != "[2026/12/02/b.log.gz 2026/12/03/c.log.gz]" {
		t.Errorf("since: %s", got)
	}

	if _, err := NewRemote(ctx, Options{URI: u, Endpoint: srv.URL + "/minio"}); err == nil || !strings.Contains(err.Error(), "path") {
		t.Errorf("an endpoint with a path: %v", err)
	}
}

func TestRemoteAWSEndpoint(t *testing.T) {
	testCredentials(t)
	ctx := context.Background()
	for _, c := range []struct{ uri, region, host, style string }{
		{"s3://my-logs/AWSLogs/", "eu-west-1", "s3.eu-west-1.amazonaws.com", "vhost"},
		{"s3://my.logs/AWSLogs/", "us-west-2", "s3.us-west-2.amazonaws.com", "path"},
		{"s3://my-logs/", "cn-north-1", "s3.cn-north-1.amazonaws.com.cn", "vhost"},
	} {
		u, _ := ParseURI(c.uri)
		// With the region given, nothing is asked of AWS here.
		r, err := NewRemote(ctx, Options{URI: u, Region: c.region})
		if err != nil {
			t.Fatal(err)
		}
		if r.host != c.host || r.style != c.style || !r.tls {
			t.Errorf("%s in %s: %s %s %v", c.uri, c.region, r.host, r.style, r.tls)
		}
	}
	t.Setenv("AWS_ENDPOINT_URL_S3", "http://minio.example.com:9000")
	u, _ := ParseURI("s3://logs/")
	if _, err := NewRemote(ctx, Options{URI: u, Region: "us-east-1"}); err == nil || !strings.Contains(err.Error(), "plain HTTP") {
		t.Errorf("AWS_ENDPOINT_URL_S3 over http: %v", err)
	}
}

// TestRemoteImport reads a fake bucket in place with the engine: listing
// here, the files read by DuckDB's httpfs through the relay.
func TestRemoteImport(t *testing.T) {
	testCredentials(t)
	base := "AWSLogs/1/elasticloadbalancing/us-east-1/"
	line := `http 2026-12-01T10:00:00.000000Z app/my-loadbalancer/50dc6c495c0c9188 192.168.131.39:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 "GET http://www.example.com:80/remote-marker HTTP/1.1" "curl/7.46.0" - - arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067`
	fake := &fakeS3{bucket: "logs", objects: map[string]string{
		base + "2026/12/01/1_elasticloadbalancing_us-east-1_app.my-loadbalancer.50dc_20261201T1000Z_10.0.0.1_a.log.gz": gzipped(line + "\n" + line + "\n"),
		"other/1_elasticloadbalancing_us-east-1_app.x.1_20261201T1000Z_10.0.0.1_b.log.gz":                              gzipped(line + "\n"),
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	ctx := context.Background()
	u, _ := ParseURI("s3://logs/" + base)
	r, err := NewRemote(ctx, Options{URI: u, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ext := os.Getenv("LOCAL_ATHENA_TEST_EXT_DIR")
	if ext == "" {
		ext = filepath.Join(os.TempDir(), fmt.Sprintf("local-athena-test-extensions-%d", os.Getuid()))
	}
	cache := t.TempDir()
	e, err := engine.Open(engine.Options{
		Sources:        []engine.Source{{Path: r.Path(), Remote: r}},
		DBPath:         filepath.Join(cache, "c.enc.duckdb"),
		EncryptionKey:  "a test key of more than thirty-two characters",
		ExtensionDir:   ext,
		FetchExtension: (&duckext.Fetcher{}).Fetch,
	})
	if errors.Is(err, engine.ErrNoHTTPFS) {
		t.Skipf("DuckDB's httpfs extension can't be had here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Query(ctx, "SELECT count(*), min(source_file) FROM alb_logs", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(res.Rows[0]...)
	if st.Rows != 2 || !strings.HasPrefix(got, "2s3://logs/"+base+"2026/12/01/") {
		t.Errorf("imported %d rows: %s", st.Rows, got)
	}
	if fake.ranged.Load() == 0 {
		t.Error("DuckDB read nothing from the fake bucket")
	}
	// DuckDB holds no AWS credentials, and the lockdown's SQL can neither
	// write to the bucket through the relay nor read past the prefix.
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	res, err = e.Query(ctx, "SELECT count(*) FROM duckdb_secrets() WHERE secret_string LIKE '%AKIDTEST%' OR secret_string LIKE '%sekrit%'", 1, "")
	if err != nil || fmt.Sprint(res.Rows[0]...) != "0" {
		t.Errorf("DuckDB holds the AWS credentials: %v %v", res, err)
	}
	res, err = e.Query(ctx, "SELECT count(*) FROM glob('s3://logs/"+base+"2026/12/*/*.log.gz')", 1, "")
	if err != nil || fmt.Sprint(res.Rows[0]...) != "1" {
		t.Errorf("a glob under the prefix: %v %v", res, err)
	}
	for _, q := range []string{
		"COPY (SELECT 1 AS x) TO 's3://logs/" + base + "pwn.csv'",
		"COPY (SELECT 1 AS x) TO 's3://logs/" + base + "pwn.parquet' (FORMAT parquet)",
		"SELECT * FROM read_text('s3://logs/other/1_elasticloadbalancing_us-east-1_app.x.1_20261201T1000Z_10.0.0.1_b.log.gz')",
	} {
		if _, err := e.Query(ctx, q, 1, ""); err == nil {
			t.Errorf("%s ran", q)
		}
	}
	// A secret made with the relay's endpoint but another key gets nowhere.
	e.Query(ctx, "CREATE OR REPLACE TEMPORARY SECRET local_athena_0 (TYPE s3, KEY_ID 'x', SECRET 'y', REGION 'us-east-1', ENDPOINT '"+r.relay.addr()+"', URL_STYLE 'path', USE_SSL false)", 1, "")
	if _, err := e.Query(ctx, "SELECT count(*) FROM read_text('s3://logs/"+base+"2026/12/01/*.log.gz')", 1, ""); err == nil {
		t.Error("a read with another key went through")
	}
	for _, req := range fake.requests() {
		if !strings.HasPrefix(req, "GET ") && !strings.HasPrefix(req, "HEAD ") {
			t.Errorf("S3 was sent %s", req)
		}
		if !strings.HasSuffix(req, " AKIDTEST+token") {
			t.Errorf("S3 got a request not signed with the credentials: %s", req)
		}
		if strings.Contains(req, "/other/") {
			t.Errorf("S3 was asked for %s", req)
		}
	}
	e.Close()
	filepath.Walk(cache, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("remote-marker")) {
				t.Errorf("%s holds the logs in plain text", p)
			}
		}
		return nil
	})
}

// relayRequest is a request to the relay, signed as DuckDB signs one.
func relayRequest(t *testing.T, g *relay, method, target, keyID, secret string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+g.addr()+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keyID != "" {
		req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
		signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
		if err := signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: keyID, SecretAccessKey: secret}, req, emptySHA256, "s3", relayRegion, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRelay(t *testing.T) {
	testCredentials(t)
	base := "AWSLogs/1/elasticloadbalancing/us-east-1/"
	fake := &fakeS3{bucket: "logs", objects: map[string]string{
		base + "2026/12/01/a.log.gz":  "aaaa",
		base + "2026/12/01/a b+c.log": "spaced",
		"other/x.log.gz":              "elsewhere",
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	ctx := context.Background()
	u, _ := ParseURI("s3://logs/" + base)
	r, err := NewRemote(ctx, Options{URI: u, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Prepare(ctx, "local_athena_0", func(context.Context, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	g := r.relay
	key, secret := g.key.ID, g.key.Secret

	for _, c := range []struct {
		method, target string
		status         int
		body           string
	}{
		{"GET", "/logs/" + base + "2026/12/01/a.log.gz", 200, "aaaa"},
		{"HEAD", "/logs/" + base + "2026/12/01/a.log.gz", 200, ""},
		{"GET", "/logs/" + base + "2026/12/01/a%20b%2Bc.log", 200, "spaced"},
		{"GET", "/logs/?list-type=2&prefix=" + url.QueryEscape(base+"2026/"), 200, "a.log.gz"},
		{"PUT", "/logs/" + base + "2026/12/01/a.log.gz", 405, ""},
		{"POST", "/logs/" + base + "2026/12/01/a.log.gz?uploads", 405, ""},
		{"DELETE", "/logs/" + base + "2026/12/01/a.log.gz", 405, ""},
		{"GET", "/logs/other/x.log.gz", 403, ""},
		{"GET", "/logs/" + base + "..%2F..%2F..%2F..%2F..%2Fother/x.log.gz", 403, ""},
		{"GET", "/other/" + base + "2026/12/01/a.log.gz", 403, ""},
		{"GET", "/logs/" + base + "2026/12/01/a.log.gz?acl", 403, ""},
		{"GET", "/logs/?list-type=2&prefix=other/", 403, ""},
		{"GET", "/logs/?list-type=2", 403, ""},
		{"GET", "/logs/?versioning", 403, ""},
		{"GET", "/logs/?list-type=2&prefix=" + url.QueryEscape(base) + "&fetch-owner=true", 403, ""},
	} {
		before := len(fake.requests())
		resp := relayRequest(t, g, c.method, c.target, key, secret)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || !strings.Contains(string(b), c.body) {
			t.Errorf("%s %s: %d %s", c.method, c.target, resp.StatusCode, b)
		}
		if sent := len(fake.requests()) - before; (c.status == 200) != (sent == 1) {
			t.Errorf("%s %s sent S3 %d requests", c.method, c.target, sent)
		}
	}
	if resp := relayRequest(t, g, "HEAD", "/logs/"+base+"2026/12/01/a.log.gz", key, secret); resp.ContentLength != 4 {
		t.Errorf("HEAD: length %d", resp.ContentLength)
	}
	for _, req := range fake.requests() {
		if !strings.HasSuffix(req, " AKIDTEST+token") {
			t.Errorf("sent on unsigned with the credentials: %s", req)
		}
	}

	// Only requests signed with the run's key are passed on.
	before := len(fake.requests())
	for _, c := range []struct{ key, secret string }{{"", ""}, {key, "wrong"}, {"AKIDTEST", "sekrit/key+value"}, {"OTHER", secret}} {
		resp := relayRequest(t, g, "GET", "/logs/"+base+"2026/12/01/a.log.gz", c.key, c.secret)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("signed by %q/%q: %d", c.key, c.secret, resp.StatusCode)
		}
	}
	// A signature for another path doesn't do for this one.
	req, _ := http.NewRequest("GET", "http://"+g.addr()+"/logs/"+base+"2026/12/01/a.log.gz", nil)
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }).SignHTTP(ctx,
		aws.Credentials{AccessKeyID: key, SecretAccessKey: secret}, req, emptySHA256, "s3", relayRegion, time.Now().UTC())
	req.URL.Path = "/logs/" + base + "2026/12/01/a%20b%2Bc.log"
	req.URL.RawPath = req.URL.Path
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("a signature moved to another path: %v %v", resp, err)
	}
	// Nor an old one.
	req, _ = http.NewRequest("GET", "http://"+g.addr()+"/logs/"+base+"2026/12/01/a.log.gz", nil)
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }).SignHTTP(ctx,
		aws.Credentials{AccessKeyID: key, SecretAccessKey: secret}, req, emptySHA256, "s3", relayRegion, time.Now().Add(-time.Hour).UTC())
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("an hour-old signature: %v %v", resp, err)
	}
	if n := len(fake.requests()) - before; n != 0 {
		t.Errorf("%d refused requests reached S3", n)
	}

	r.Close()
	if _, err := http.Get("http://" + g.addr() + "/"); err == nil {
		t.Error("the relay still answers after Close")
	}
	if err := r.Prepare(ctx, "local_athena_0", func(context.Context, string) error { return nil }); err == nil {
		t.Error("Prepare after Close")
	}
}
