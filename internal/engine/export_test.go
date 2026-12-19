package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestAthenaType(t *testing.T) {
	for in, want := range map[string]string{
		"VARCHAR":                  "string",
		"JSON":                     "string",
		"INTEGER":                  "int",
		"TIMESTAMP":                "timestamp",
		"DECIMAL(18,3)":            "decimal(18,3)",
		"VARCHAR[]":                "array<string>",
		"BIGINT[][]":               "array<array<bigint>>",
		`STRUCT("name" VARCHAR)[]`: "array<struct<name:string>>",
		`STRUCT(clientIp VARCHAR, headers STRUCT("name" VARCHAR, "value" VARCHAR)[], n INTEGER)`: "struct<clientIp:string,headers:array<struct<name:string,value:string>>,n:int>",
		"MAP(VARCHAR, BIGINT)": "map<string,bigint>",
	} {
		if got, ok := athenaType(in); !ok || got != want {
			t.Errorf("athenaType(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"TIMESTAMP WITH TIME ZONE", "UBIGINT", "HUGEINT", `STRUCT("a b" VARCHAR)`, "STRUCT(a VARCHAR", "VARCHAR)", "UNION(a INTEGER)", ""} {
		if got, ok := athenaType(in); ok {
			t.Errorf("athenaType(%q) = %q, want no type", in, got)
		}
	}
}

func TestExportParquet(t *testing.T) {
	src := t.TempDir()
	if _, err := sample.Write(src, sample.Options{Days: 2, Rows: 400, FilesPerDay: 2, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: src})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "parquet")

	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Compression: "lz4"}); err == nil {
		t.Fatal("an unknown compression was taken")
	}
	for _, inside := range []string{src, filepath.Join(src, "parquet")} {
		if _, err := e.ExportParquet(ctx, ExportOptions{Dir: inside}); err == nil || !strings.Contains(err.Error(), "inside the logs folder") {
			t.Fatalf("an export into the logs folder: %v", err)
		}
	}
	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: "s3://bucket/x"}); err == nil {
		t.Fatal("an s3:// destination was taken")
	}
	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Tables: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), "alb_logs") {
		t.Fatalf("an unknown table: %v", err)
	}

	got, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Compression: "zstd"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(sample.Formats) {
		t.Fatalf("exported %d tables, want %d: %+v", len(got), len(sample.Formats), got)
	}
	for _, x := range got {
		if x.Rows == 0 || x.Days != 2 || x.Files < 2 || x.Bytes == 0 || x.DDL == "" {
			t.Errorf("%+v", x)
		}
		// Read back as DuckDB would, with day from the folder names.
		q := "SELECT count(*), count(DISTINCT day) FROM read_parquet(" + quoted(filepath.Join(x.Dir, "*", "*.parquet")) + ", hive_partitioning = true)"
		var n, days int64
		if err := e.db.QueryRow(q).Scan(&n, &days); err != nil || n != x.Rows || days != 2 {
			t.Errorf("%s read back: %d rows over %d days, %v; want %d over 2", x.Table, n, days, err, x.Rows)
		}
	}
	// Windows has no Unix permission bits to check.
	if fi, err := os.Stat(out); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700) {
		t.Errorf("the new folder: %v, %v", fi.Mode().Perm(), err)
	}

	// source_file carries no local folders.
	var srcFile string
	if err := e.db.QueryRow("SELECT any_value(source_file) FROM read_parquet(" + quoted(filepath.Join(out, "alb_logs", "*", "*.parquet")) + ")").Scan(&srcFile); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(srcFile, "AWSLogs/") || strings.Contains(srcFile, filepath.ToSlash(src)) {
		t.Errorf("source_file = %q", srcFile)
	}

	ddl, err := os.ReadFile(filepath.Join(out, "waf_logs.athena.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CREATE EXTERNAL TABLE IF NOT EXISTS waf_logs_parquet (", "`httprequest` struct<clientIp:string,", "PARTITIONED BY (`day` string)",
		"STORED AS PARQUET", "'projection.day.range' = '2026-12-14,NOW'", "s3://YOUR-BUCKET/YOUR-PREFIX/waf_logs/day=${day}/"} {
		if !strings.Contains(string(ddl), want) {
			t.Errorf("waf DDL lacks %q:\n%s", want, ddl)
		}
	}
	if strings.Contains(string(ddl), "`day` date") {
		t.Error("day is a column as well as the partition")
	}
	if ddl, err := os.ReadFile(filepath.Join(out, "web_logs.athena.sql")); err != nil || !strings.Contains(string(ddl), "`fields` map<string,string>") {
		t.Errorf("web DDL: %v\n%s", err, ddl)
	}

	// Again: refused without --overwrite, and nothing touched.
	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: out}); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("export over an export: %v", err)
	}
	// With it, replaced; and only the tables asked for.
	again, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Tables: []string{"ALB_LOGS"}, Overwrite: true})
	if err != nil || len(again) != 1 || again[0].Table != "alb_logs" {
		t.Fatalf("overwrite: %+v, %v", again, err)
	}
	ents, _ := os.ReadDir(out)
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".") {
			t.Errorf("left behind: %s", en.Name())
		}
	}

	// --overwrite leaves a folder that is not an export alone.
	if err := os.WriteFile(filepath.Join(out, "vpc_flow_logs", "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: out, Overwrite: true}); err == nil || !strings.Contains(err.Error(), "leaves it alone") {
		t.Fatalf("overwrite over other files: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "vpc_flow_logs", "notes.txt")); err != nil {
		t.Fatal("a file that was not ours went")
	}

	// A cancelled export leaves the previous one as it was.
	before, _ := os.ReadDir(filepath.Join(out, "alb_logs"))
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.ExportParquet(cctx, ExportOptions{Dir: out, Tables: []string{"alb_logs"}, Overwrite: true}); err == nil {
		t.Fatal("a cancelled export succeeded")
	}
	after, _ := os.ReadDir(filepath.Join(out, "alb_logs"))
	if len(before) != len(after) || len(after) != 2 {
		t.Errorf("after a cancelled export: %v, was %v", after, before)
	}
}

func quoted(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
