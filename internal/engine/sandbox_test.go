package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/sample"
)

func TestSandbox(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		base := t.TempDir()
		src := filepath.Join(base, "logs")
		if _, err := sample.Write(src, sample.Options{Days: 1, Rows: 200, FilesPerDay: 2}); err != nil {
			t.Fatal(err)
		}
		// A sibling whose name starts like the logs folder's.
		other := filepath.Join(base, "logs-other")
		if err := os.MkdirAll(other, 0o700); err != nil {
			t.Fatal(err)
		}
		secret := filepath.Join(other, "secret.txt")
		if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		o := Options{Source: src, Lazy: lazy}
		if !lazy {
			o.DBPath = filepath.Join(base, "cache", "x.duckdb")
		}
		// One file arrives after the sandbox is up, as with --follow.
		files, err := FindLogFiles(src, DateRange{})
		if err != nil || len(files) < 2 {
			t.Fatal(files, err)
		}
		late := files[len(files)-1]
		// Hidden files are skipped.
		hidden := filepath.Join(filepath.Dir(late), "."+filepath.Base(late))
		if err := os.Rename(late, hidden); err != nil {
			t.Fatal(err)
		}
		e := open(t, o)
		ctx := context.Background()
		if _, err := e.Load(ctx); err != nil {
			t.Fatal(err)
		}
		readSecret := "SELECT content FROM read_text(" + alb.SQLString(secret) + ")"
		if _, err := e.Query(ctx, readSecret, 10, ""); err != nil {
			t.Fatalf("before the sandbox: %v", err)
		}
		if err := e.Sandbox(ctx); err != nil {
			t.Fatal(err)
		}

		// What the UI needs still works, on new connections too.
		before := one(t, e, "SELECT count(*) FROM alb_logs")[0]
		if n, _ := before.(int64); n == 0 {
			t.Fatalf("lazy=%v: no rows after the sandbox", lazy)
		}
		if err := os.Rename(hidden, late); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Load(ctx); err != nil {
			t.Fatalf("lazy=%v: loading a new file in the sandbox: %v", lazy, err)
		}
		if after := one(t, e, "SELECT count(*) FROM alb_logs")[0]; after.(int64) <= before.(int64) {
			t.Errorf("lazy=%v: the new file was not read: %v rows, then %v", lazy, before, after)
		}
		if tz := one(t, e, "SELECT current_setting('TimeZone')")[0]; tz != "UTC" {
			t.Errorf("TimeZone = %v", tz)
		}
		if _, err := e.Dashboard(ctx, DashboardRequest{}); err != nil {
			t.Errorf("lazy=%v: dashboard: %v", lazy, err)
		}

		for _, q := range []string{
			readSecret,
			"SELECT content FROM read_text(" + alb.SQLString(filepath.Join(src, "..", "logs-other", "secret.txt")) + ")",
			"COPY (SELECT 1) TO " + alb.SQLString(filepath.Join(other, "out.csv")),
			"SET GLOBAL enable_external_access = true",
			"SET lock_configuration = false",
			"SET autoinstall_known_extensions = true",
			"INSTALL httpfs",
			"LOAD httpfs",
			"SELECT * FROM read_csv('https://example.com/x.csv')",
			"ATTACH " + alb.SQLString(filepath.Join(other, "x.duckdb")),
		} {
			if _, err := e.Query(ctx, q, 10, ""); err == nil {
				t.Errorf("lazy=%v: allowed in the sandbox: %s", lazy, q)
			}
		}
		if _, err := os.Stat(filepath.Join(other, "out.csv")); err == nil {
			t.Error("COPY wrote outside the logs folder")
		}
		if b, _ := os.ReadFile(secret); !strings.Contains(string(b), "secret") {
			t.Error("the secret changed")
		}
	}
}

func TestSandboxSingleFile(t *testing.T) {
	src := t.TempDir()
	if _, err := sample.Write(src, sample.Options{Days: 1, Rows: 100, FilesPerDay: 2}); err != nil {
		t.Fatal(err)
	}
	files, err := FindLogFiles(src, DateRange{})
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	e := open(t, Options{Source: files[0], Lazy: true})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	one(t, e, "SELECT count(*) FROM alb_logs")
	if len(files) < 2 {
		t.Fatalf("want two files, got %v", files)
	}
	if _, err := e.Query(ctx, "SELECT * FROM read_text("+alb.SQLString(files[1])+")", 1, ""); err == nil {
		t.Error("read a log file next to the one being served")
	}
}

func TestOpenSettings(t *testing.T) {
	src := t.TempDir()
	if _, err := sample.Write(src, sample.Options{Days: 1, Rows: 50, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: src})
	if v := one(t, e, "SELECT current_setting('allow_community_extensions')")[0]; v != false {
		t.Errorf("allow_community_extensions = %v", v)
	}
	if _, err := e.Query(context.Background(), "SET allow_community_extensions = true", 1, ""); err == nil {
		t.Error("community extensions could be turned back on")
	}
	// A "?" would make DuckDB read the rest of the path as settings.
	if _, err := Open(Options{Source: src, DBPath: filepath.Join(t.TempDir(), "x?access_mode=read_only")}); err == nil || !strings.Contains(err.Error(), "?") {
		t.Errorf("a cache path with ?: %v", err)
	}
}
