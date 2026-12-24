package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/cache"
	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/filelock"
)

func TestDownloadsFor(t *testing.T) {
	dir := t.TempDir()
	write := func(p string) {
		t.Helper()
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	there := func(p string) bool {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p)))
		return err == nil
	}
	specs := []sourceSpec{{Source: "s3://logs/a/"}, {Source: "s3://logs/a/b/"}, {Source: "s3://other/x/y/"}, {Source: "./here"}}
	c := &cli{cacheDir: dir}
	db := filepath.Join(dir, "db", "logs-1.duckdb")

	// Nothing hidden: the shared folders, as ever, and one that runs holds them.
	d := c.placeDownloads(db, false, specs, nil)
	if d.own || d.dir != dir || d.using("s3") != filepath.Join(dir, "s3") {
		t.Fatalf("%+v", d)
	}
	write("s3/logs/a/1.gz")
	write("s3/logs/a/b/2.gz")
	write("s3/logs/c/3.gz")
	write("s3/other/x/y/4.gz")
	release := d.hold(specs, false)
	if there("cloudwatch") {
		t.Error("made a folder no source needs")
	}
	// Something hidden, while that one runs: they stay for now.
	if d = c.placeDownloads(db, true, specs, nil); d.own || !there("s3/logs/a/1.gz") || there("downloads") {
		t.Fatalf("while another reads them: %+v", d)
	}
	release()
	d = c.placeDownloads(db, true, specs, nil)
	if !d.own || d.dir != filepath.Join(dir, "downloads", "logs-1") || d.using("s3") != d.dir {
		t.Fatalf("%+v", d)
	}
	for _, p := range []string{"logs/a/1.gz", "logs/a/b/2.gz", "other/x/y/4.gz"} {
		if there("s3/"+p) || !there("downloads/logs-1/s3/"+p) {
			t.Errorf("%s wasn't moved", p)
		}
	}
	if !there("s3/logs/c/3.gz") || there("s3/other") {
		t.Error("another source's file went, or an empty folder stayed")
	}
	// Its own from then on, whatever is hidden. What came to be in the shared
	// folder since is deleted once something is.
	write("s3/logs/a/5.gz")
	if d = c.placeDownloads(db, false, specs, nil); !d.own || !there("s3/logs/a/5.gz") {
		t.Errorf("%+v", d)
	}
	l, err := filelock.Use(filepath.Join(dir, "s3"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if d = c.placeDownloads(db, true, specs, nil); !d.own || !there("s3/logs/a/5.gz") {
		t.Errorf("while another reads them: %+v", d)
	}
	l.Close()
	if d = c.placeDownloads(db, true, specs, nil); !d.own || there("s3/logs/a") || !there("downloads/logs-1/s3/logs/a/1.gz") || there("downloads/logs-1/s3/logs/a/5.gz") {
		t.Errorf("left over: %+v", d)
	}
	// No cache database (--no-cache, --lazy): they are read each time.
	if d = c.placeDownloads("", true, specs, nil); d.own {
		t.Errorf("%+v", d)
	}
	// A link out of the cache folder isn't followed.
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "mine"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(out, filepath.Join(dir, "s3", "linked")); err != nil {
		t.Skip(err)
	}
	c.placeDownloads(db, true, []sourceSpec{{Source: "s3://linked/"}, {Source: "s3://linked/sub/"}}, nil)
	if _, err := os.Stat(filepath.Join(out, "mine")); err != nil {
		t.Error(err)
	}
}

func TestDownloadsDir(t *testing.T) {
	a, b := cache.DownloadsDir("c", filepath.Join("c", "db", "logs-1.duckdb")), cache.DownloadsDir("c", filepath.Join("x", "logs-1.duckdb"))
	if a != filepath.Join("c", "downloads", "logs-1") || !strings.HasPrefix(b, filepath.Join("c", "downloads", "db-")) || b == cache.DownloadsDir("c", filepath.Join("y", "logs-1.duckdb")) {
		t.Errorf("%s, %s", a, b)
	}
}

func TestDownloadsLines(t *testing.T) {
	if got := downloadsLines(engine.LoadStats{}, "d", false); got != nil {
		t.Errorf("%q", got)
	}
	st := engine.LoadStats{DownloadsDeleted: 2, DownloadBytesDeleted: 2048, DownloadsLeft: "2 in use", DownloadsUnread: 1, MaskedFiles: 3}
	got := strings.Join(downloadsLines(st, "d", false), "\n")
	for _, want := range []string{"3 files had been deleted", "Deleted 2 downloaded files (2.0 KB)", "(2 in use)", "1 downloaded file couldn't be read, so they are kept as they are, in d"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if got := downloadsLines(engine.LoadStats{MaskedFiles: 1}, "d", true); len(got) != 1 || !strings.Contains(got[0], "stays hidden") || strings.Contains(got[0], "pattern") {
		t.Errorf("%q", got)
	}
}
