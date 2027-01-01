package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/duckext"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// testKey is a cache key for the tests.
const testKey = "test key of more than thirty-two characters"

var (
	httpfsOnce sync.Once
	httpfsErr  error
	httpfsAt   string
)

// withHTTPFS sets o up to load DuckDB's httpfs extension, which the tests
// of encryption and of reading in place need: from
// LOCAL_ATHENA_TEST_EXT_DIR, or downloaded once into the temp folder. The
// test is skipped when it can't be had (offline, say).
func withHTTPFS(t *testing.T, o Options) Options {
	t.Helper()
	httpfsOnce.Do(func() {
		httpfsAt = os.Getenv("LOCAL_ATHENA_TEST_EXT_DIR")
		if httpfsAt == "" {
			httpfsAt = filepath.Join(os.TempDir(), fmt.Sprintf("local-athena-test-extensions-%d", os.Getuid()))
		}
		e := &Engine{opts: Options{ExtensionDir: httpfsAt, EncryptionKey: testKey, FetchExtension: (&duckext.Fetcher{}).Fetch}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		httpfsErr = e.prepareHTTPFS(ctx)
	})
	if httpfsErr != nil {
		t.Skipf("DuckDB's httpfs extension can't be had here: %v", httpfsErr)
	}
	o.ExtensionDir = httpfsAt
	return o
}

// TestInstallHTTPFSOnce: of several that start at once with nothing installed,
// one installs the extension, and the others wait and load that.
func TestInstallHTTPFSOnce(t *testing.T) {
	from := withHTTPFS(t, Options{}).ExtensionDir
	// Not t.TempDir, which fails the test when Windows keeps what is loaded.
	tmp, err := os.MkdirTemp("", "local-athena-test-install-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	dir := filepath.Join(tmp, "extensions")
	var fetched atomic.Int32
	fetch := func(_ context.Context, version, platform, name, dir string) (string, error) {
		fetched.Add(1)
		b, err := os.ReadFile(filepath.Join(from, version, platform, name+".duckdb_extension"))
		if err != nil {
			return "", err
		}
		tmp, err := os.MkdirTemp(dir, ".download-*")
		if err != nil {
			return "", err
		}
		time.Sleep(300 * time.Millisecond) // as a download takes
		file := filepath.Join(tmp, name+".duckdb_extension")
		return file, os.WriteFile(file, b, 0o600)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			e := &Engine{opts: Options{ExtensionDir: dir, EncryptionKey: testKey, FetchExtension: fetch}}
			if err := e.prepareHTTPFS(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := fetched.Load(); n != 1 {
		t.Errorf("fetched %d times", n)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".download-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// noPlain fails if any file under dir holds marker.
func noPlain(t *testing.T, dir, marker string) {
	t.Helper()
	n := 0
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := os.ReadFile(p)
		if err != nil {
			t.Error(err)
		} else if bytes.Contains(b, []byte(marker)) {
			t.Errorf("%s holds %q in plain text", p, marker)
		}
		return nil
	})
	if n == 0 {
		t.Errorf("no files under %s", dir)
	}
}

func TestEncryptedCache(t *testing.T) {
	const marker = "zebra-marker-agent"
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := range 200 {
		lines = append(lines, strings.Replace(albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/zebra/"+fmt.Sprint(i), 0.01), `"agent/2"`, `"`+marker+`"`, 1))
	}
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	cache := t.TempDir()
	db := filepath.Join(cache, "db", "c.enc.duckdb")
	events := filepath.Join(cache, "events", "c.sealed")
	ek, _ := sealed.NewKey(testKey, "events")
	o := withHTTPFS(t, Options{Source: dir, DBPath: db, EncryptionKey: testKey, EventsPath: events, EventsKey: ek})
	ctx := context.Background()

	e, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 200 || !e.Encrypted() {
		t.Fatalf("rows %d, encrypted %v", st.Rows, e.Encrypted())
	}
	if got := rowString(t, e, "SELECT count(*), min(user_agent) FROM alb_logs WHERE user_agent = '"+marker+"'"); got != "200|"+marker {
		t.Errorf("rows: %s", got)
	}
	if got := rowString(t, e, "SELECT current_database(), current_setting('temp_file_encryption')"); got != "cache|true" {
		t.Errorf("database and temp files: %s", got)
	}
	if _, err := e.AddEvent(EventInput{Time: at, Label: "deploy of " + marker}); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	noPlain(t, cache, marker)
	noPlain(t, cache, "/zebra/1")
	if b, _ := os.ReadFile(events); !sealed.IsSealed(b) {
		t.Errorf("events file: %q", b)
	}

	// Again with the key: nothing to import, the events are there.
	e = open(t, o)
	st, err = e.Load(ctx)
	if err != nil || st.Rows != 200 || st.FilesLoadedNow != 0 {
		t.Fatalf("reopened: %d rows, %d files loaded, %v", st.Rows, st.FilesLoadedNow, err)
	}
	if evs := e.Events(time.Time{}, time.Time{}, 0); len(evs) != 1 || evs[0].Label != "deploy of "+marker {
		t.Errorf("events: %+v", evs)
	}
	e.Close()

	// The wrong key, no key, and a key for a cache made without one.
	bad := o
	bad.EncryptionKey = "another key, also thirty-two characters long"
	if _, err := Open(bad); err == nil || !strings.Contains(err.Error(), "another key") || strings.Contains(err.Error(), bad.EncryptionKey) {
		t.Errorf("wrong key: %v", err)
	}
	none := o
	none.EncryptionKey, none.EventsKey = "", nil
	if e, err := Open(none); err == nil {
		_, err = e.Load(ctx)
		e.Close()
		if err == nil {
			t.Error("an encrypted cache opened without its key")
		}
	} else if !strings.Contains(err.Error(), "--encrypt-cache") {
		t.Errorf("no key: %v", err)
	}
	plain := filepath.Join(t.TempDir(), "plain.duckdb")
	p := open(t, Options{Source: dir, DBPath: plain})
	if _, err := p.Load(ctx); err != nil {
		t.Fatal(err)
	}
	p.Close()
	withKey := o
	withKey.DBPath = plain
	if _, err := Open(withKey); err == nil || !strings.Contains(err.Error(), "without --encrypt-cache") {
		t.Errorf("plain cache with a key: %v", err)
	}
	// Events sealed with another key are not read, nor overwritten.
	other, _ := sealed.NewKey(bad.EncryptionKey, "events")
	o2 := o
	o2.EventsKey = other
	e = open(t, o2)
	if info := e.eventsInfo(); info.Editable || !strings.Contains(info.Error, "another key") {
		t.Errorf("events with another key: %+v", info)
	}
	e.Close()

	if _, err := Open(Options{Source: dir, Lazy: true, EncryptionKey: testKey}); err == nil {
		t.Error("--lazy with a key was taken")
	}
}

func TestEncryptedInMemory(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull, lineOld)
	tmp := filepath.Join(t.TempDir(), "spill")
	e := open(t, withHTTPFS(t, Options{Source: dir, EncryptionKey: testKey, TempDir: tmp}))
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rowString(t, e, "SELECT count(*), current_setting('temp_file_encryption'), current_setting('temp_directory') = '"+tmp+"' FROM alb_logs"); got != "2|true|true" {
		t.Errorf("in memory: %s", got)
	}
}

// fakeS3 serves dir as the bucket "logs", path style, as S3 would: HEAD
// and ranged GETs, for DuckDB's httpfs. It notes the requests.
type fakeS3 struct {
	dir  string
	addr string
	mu   sync.Mutex
	reqs []string
}

func newFakeS3(t *testing.T, dir string) *fakeS3 {
	f := &fakeS3{dir: dir}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	f.addr = ln.Addr().String()
	return f
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDTEST/") {
		http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/logs/")
	if !ok || !fs.ValidPath(key) {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", http.StatusNotFound)
		return
	}
	fh, err := os.Open(filepath.Join(f.dir, filepath.FromSlash(key)))
	if err != nil {
		http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
		return
	}
	defer fh.Close()
	st, _ := fh.Stat()
	http.ServeContent(w, r, "", st.ModTime(), fh)
}

func (f *fakeS3) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reqs...)
}

// fakeRemote lists the fake bucket from its folder, as s3sync.Remote
// lists S3.
type fakeRemote struct {
	s3       *fakeS3
	extra    []RemoteFile // listed too, with no file behind them
	prepared int
	mu       sync.Mutex // Head runs many at once
	heads    int
	headed   []string
}

func (r *fakeRemote) List(ctx context.Context, dates DateRange) ([]RemoteFile, error) {
	files, err := findLogFiles(r.s3.dir, dates, nil)
	if err != nil {
		return nil, err
	}
	var out []RemoteFile
	for _, p := range files {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		rel, _ := filepath.Rel(r.s3.dir, p)
		out = append(out, RemoteFile{Path: "s3://logs/" + filepath.ToSlash(rel), Size: st.Size(), Modified: st.ModTime()})
	}
	return append(out, r.extra...), nil
}

func (r *fakeRemote) Head(ctx context.Context, p string, n int) ([]byte, error) {
	r.mu.Lock()
	r.heads++
	r.headed = append(r.headed, p)
	r.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(r.s3.dir, filepath.FromSlash(strings.TrimPrefix(p, "s3://logs/"))))
	return b[:min(len(b), n)], err
}

func (r *fakeRemote) Prepare(ctx context.Context, secret string, exec func(context.Context, string) error) error {
	r.prepared++
	return exec(ctx, "CREATE OR REPLACE TEMPORARY SECRET "+secret+" (TYPE s3, KEY_ID 'AKIDTEST', SECRET 'sekrit', REGION 'us-east-1',"+
		" ENDPOINT '"+r.s3.addr+"', URL_STYLE 'path', USE_SSL false, SCOPE 's3://logs/')")
}

func TestRemoteEveryFormat(t *testing.T) {
	dir := t.TempDir()
	writeEveryFormat(t, dir)
	s3 := newFakeS3(t, dir)
	remote := &fakeRemote{s3: s3}
	cache := t.TempDir()
	o := withHTTPFS(t, Options{
		Sources:       []Source{{Path: "s3://logs/", Remote: remote}},
		DBPath:        filepath.Join(cache, "c.enc.duckdb"),
		EncryptionKey: testKey,
	})
	e := open(t, o)
	ctx := context.Background()
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]string{}
	for _, ts := range st.Tables {
		counts[ts.Table] = fmt.Sprintf("%d/%d", ts.Rows, ts.UnparsedRows)
	}
	// As read from the folder (TestEveryFormat).
	want := map[string]string{
		"alb_logs": "2/0", "alb_connection_logs": "3/1", "nlb_logs": "2/0", "elb_logs": "4/0", "cloudfront_logs": "5/2",
		"s3_access_logs": "3/0", "vpc_flow_logs": "7/2", "waf_logs": "2/2", "cloudtrail_logs": "7/1",
		"web_logs": "6/1", "apigw_logs": "7/1",
	}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("rows/unparsed per table:\n got %v\nwant %v", counts, want)
	}
	if st.FilesUnknown != 1 || !strings.HasSuffix(st.Unknown[0], "notes.log") || st.FilesSkipped != 0 {
		t.Errorf("unknown %v, skipped %v", st.Unknown, st.Skipped)
	}
	if got := rowString(t, e, "SELECT min(source_file), log_source(min(source_file)) FROM s3_access_logs"); got != "s3://logs/s3-logs/2026-12-01-00-00-38-E568B2907131C0C0|s3://logs" {
		t.Errorf("source_file: %s", got)
	}
	gets := 0
	for _, r := range s3.requests() {
		gets += strings.Count(r, "GET /logs/")
	}
	if gets == 0 || remote.prepared != 1 {
		t.Errorf("%d GETs, prepared %d times", gets, remote.prepared)
	}
	// Only the 9 files whose names tell nothing were looked into, once, and
	// one of each flow log, whose names are a VPC's and a transit gateway's.
	if remote.heads != 11 || len(slices.Compact(slices.Sorted(slices.Values(remote.headed)))) != 11 {
		t.Errorf("%d heads: %v", remote.heads, remote.headed)
	}

	// The lockdown keeps SQL to the bucket's prefix.
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rowString(t, e, "SELECT count(*) FROM read_text('s3://logs/README.md')"); got != "1" {
		t.Errorf("read under the prefix: %s", got)
	}
	for _, p := range []string{"s3://other/x.log", "s3://logs-other/x.log", "/etc/hostname"} {
		if _, err := e.Query(ctx, "SELECT * FROM read_text('"+p+"')", 1, ""); err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission") {
			t.Errorf("%s: %v", p, err)
		}
	}

	// A new file: only it is read, with fresh credentials.
	before := len(s3.requests())
	writeGz(t, filepath.Join(dir, "AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0100Z_10.0.0.1_z.log.gz"), lineEscaped)
	st, err = e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesLoadedNow != 1 || remote.prepared != 2 {
		t.Errorf("second load: %d files, prepared %d times", st.FilesLoadedNow, remote.prepared)
	}
	for _, r := range s3.requests()[before:] {
		if !strings.Contains(r, "_z.log.gz") {
			t.Errorf("the second load read %s", r)
		}
	}
	if got := rowString(t, e, "SELECT count(*) FROM alb_logs"); got != "3" {
		t.Errorf("alb rows: %s", got)
	}
	e.Close()
	noPlain(t, cache, "curl/7.46.0")
}

func TestRemoteRefused(t *testing.T) {
	s3 := newFakeS3(t, t.TempDir())
	for _, c := range []struct {
		src  Source
		lazy bool
		want string
	}{
		{Source{Path: "logs", Remote: &fakeRemote{s3: s3}}, false, "not a URI"},
		{Source{Path: "s3://logs/a*", Remote: &fakeRemote{s3: s3}}, false, "not a URI"},
		{Source{Path: "s3://logs/", Remote: &fakeRemote{s3: s3}}, true, "--lazy"},
	} {
		_, err := Open(Options{Sources: []Source{c.src}, Lazy: c.lazy})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.src, err)
		}
	}
	_, err := Open(Options{Sources: []Source{{Path: "s3://logs/a", Remote: &fakeRemote{s3: s3}}, {Path: "s3://logs/a/b", Remote: &fakeRemote{s3: s3}}}})
	if err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("nested: %v", err)
	}
	if !errors.Is(fmt.Errorf("x: %w", ErrNoHTTPFS), ErrNoHTTPFS) {
		t.Error("ErrNoHTTPFS")
	}
}

func TestRemoteNames(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "ok/AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/01/1_elasticloadbalancing_us-east-1_app.web.50dc_20261201T0000Z_10.0.0.1_a.log.gz"), lineFull)
	s3 := newFakeS3(t, dir)
	// Names S3 may hold but DuckDB wouldn't read by (and Windows can't
	// hold as files): listed, then skipped before anything reads them.
	var odd []RemoteFile
	for _, n := range []string{"ok/x[1].log.gz", "ok/what?.log.gz", "ok/a b.log.gz"} {
		odd = append(odd, RemoteFile{Path: "s3://logs/" + n, Size: 100, Modified: time.Now()})
	}
	e := open(t, withHTTPFS(t, Options{Sources: []Source{{Path: "s3://logs", Remote: &fakeRemote{s3: s3, extra: odd}}}, EncryptionKey: testKey}))
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 1 || st.FilesSkipped != 3 {
		t.Errorf("rows %d, skipped %+v", st.Rows, st.Skipped)
	}
}
