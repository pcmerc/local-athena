package s3sync

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/hidepaths"
)

// An object whose file was deleted once it was read isn't downloaded again,
// until the cache no longer has its rows or it is another one.
func TestSyncDeleted(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))

	base := "app/2026/12/"
	line := func(i string) string {
		return `203.0.113.9 - - [01/Dec/2026:10:00:0` + i + ` +0000] "GET /p` + i + `?who=quimby HTTP/1.1" 200 12 "-" "curl/8"` + "\n"
	}
	fake := &fakeS3{bucket: "logs", objects: map[string]string{base + "01/a.log": line("1"), base + "02/b.log": line("2") + line("3")}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	u, _ := ParseURI("s3://logs/app/")
	so := Options{URI: u, CacheDir: t.TempDir(), Endpoint: srv.URL}
	dir := LocalDir(so.CacheDir, u)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(rules, []byte("text quimby\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hide, err := hidepaths.Open(rules, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	opts := engine.Options{DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Hide: hide, RollupRows: -1,
		Sources: []engine.Source{{Path: dir, Label: "s3://logs/app/", Mirror: true, Fetched: &engine.Fetched{Dir: so.CacheDir}}},
		Refresh: func(ctx context.Context, d engine.DateRange) error {
			so.Dates = d
			_, err := Sync(ctx, so)
			return err
		}}
	var e *engine.Engine
	open := func() {
		t.Helper()
		if e != nil {
			e.Close()
		}
		if e, err = engine.Open(opts); err != nil {
			t.Fatal(err)
		}
	}
	open()
	defer func() { e.Close() }()
	load := func(what string, rows int64, gets int32) {
		t.Helper()
		before := fake.gets.Load()
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if n := fake.gets.Load() - before; st.Rows != rows || n != gets || st.DownloadsDeleted != int(gets) || st.DownloadsLeft != "" {
			t.Errorf("%s: %d rows, %d downloaded, %d deleted (%s); want %d, %d", what, st.Rows, n, st.DownloadsDeleted, st.DownloadsLeft, rows, gets)
		}
		filepath.WalkDir(so.CacheDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
				t.Errorf("%s: %s is left", what, p)
			}
			return nil
		})
	}
	load("the first", 3, 2)
	load("again", 3, 0)
	open()
	load("another run", 3, 0)
	fake.objects[base+"03/c.log"] = line("4")
	load("a new one", 4, 1)
	fake.objects[base+"01/a.log"] = line("1") + line("5")
	load("a changed one", 5, 1)
	opts.Rebuild = true
	open()
	load("--rebuild", 5, 3)
	load("after --rebuild", 5, 0)
	opts.Rebuild = false
	// Gone from S3: its rows stay, as with a file kept here.
	delete(fake.objects, base+"02/b.log")
	open()
	load("one S3 no longer has", 5, 0)
}
