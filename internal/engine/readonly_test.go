package engine

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sample"
)

func TestReadOnly(t *testing.T) {
	src := t.TempDir()
	if _, err := sample.Write(src, sample.Options{Days: 1, Rows: 50, FilesPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: src})
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Sandbox(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SELECT count(*) FROM alb_logs",
		"FROM alb_logs SELECT elb_status_code, count(*) GROUP BY ALL",
		"WITH a AS (SELECT * FROM alb_logs) SELECT count(*) FROM a",
		"SELECT * FROM range(3)",
		"SELECT unnest([1, 2])",
		"SELECT 'a'.upper()",
		"SELECT list_transform([1], lambda x: x + 1)",
		"VALUES (1), (2)",
		"SUMMARIZE alb_logs",
		"DESCRIBE alb_logs",
		"SELECT count(*) FROM duckdb_columns() WHERE table_name = 'alb_logs'",
		"SELECT * FROM alb_logs LIMIT 1; ",
	} {
		if _, err := e.QueryReadOnly(ctx, q, 5, ""); err != nil {
			t.Errorf("%s: %v", q, err)
		}
		if err := e.CheckReadOnly(ctx, q); err != nil {
			t.Errorf("check %s: %v", q, err)
		}
	}
	for _, c := range []struct{ q, want string }{
		{"CREATE TABLE x AS SELECT 1", "only one SELECT"},
		{"SELECT 1; SELECT 2", "only one SELECT"},
		{"ATTACH ':memory:' AS x", "only one SELECT"},
		{"SELECT * FROM force_checkpoint()", "force_checkpoint()"},
		{"SELECT * FROM checkpoint()", "checkpoint()"},
		{"SELECT * FROM (SELECT * FROM system.main.force_checkpoint()) WHERE true", "force_checkpoint()"},
		{"WITH a AS (SELECT * FROM checkpoint()) SELECT * FROM a", "checkpoint()"},
		{"SELECT * FROM query('SELECT 42')", "query()"},
		{"SELECT * FROM query_table('alb_logs')", "query_table()"},
		{"SELECT * FROM json_execute_serialized_sql(json_serialize_sql('SELECT 1'))", "json_execute_serialized_sql()"},
		{"SELECT * FROM enable_logging()", "enable_logging()"},
		{"SELECT * FROM truncate_duckdb_logs()", "truncate_duckdb_logs()"},
		{"SELECT * FROM arrow_scan(1, 2, 3)", "arrow_scan()"},
		{"SELECT * FROM duckdb_settings()", "duckdb_settings()"},
		{"SELECT * FROM duckdb_databases()", "duckdb_databases()"},
		{"SELECT current_setting('allowed_directories')", "current_setting()"},
		{"SELECT upper(current_setting('temp_directory'))", "current_setting()"},
		{"SELECT 1 WHERE 'x'.current_setting() IS NULL", "current_setting()"},
		{"SELECT setseed(0.5)", "setseed()"},
		{"SELECT sleep_ms(10)", "sleep_ms()"},
	} {
		_, err := e.QueryReadOnly(ctx, c.q, 5, "")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.q, err, c.want)
		}
		if cerr := e.CheckReadOnly(ctx, c.q); cerr == nil {
			t.Errorf("check %s: allowed", c.q)
		}
		if strings.HasSuffix(c.want, "()") && !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: %v is not ErrNotAllowed", c.q, err)
		}
	}
	// Owner queries are not held to it.
	if _, err := e.Query(ctx, "SELECT current_setting('TimeZone')", 1, ""); err != nil {
		t.Errorf("owner query: %v", err)
	}

	var buf bytes.Buffer
	if err := e.ExportCSVReadOnly(ctx, "SELECT 1 AS one", "", &buf, false); err != nil || buf.String() != "one\n1\n" {
		t.Errorf("export: %q %v", buf.String(), err)
	}
	buf.Reset()
	if err := e.ExportCSVReadOnly(ctx, "SELECT * FROM checkpoint()", "", &buf, false); !errors.Is(err, ErrNotAllowed) || buf.Len() != 0 {
		t.Errorf("export of checkpoint(): %q %v", buf.String(), err)
	}
	if err := e.ExportCSVReadOnly(ctx, "SELECT 1", "", &buf, true); !errors.Is(err, ErrNoRedact) {
		t.Errorf("redacted export with no key: %v", err)
	}
}
