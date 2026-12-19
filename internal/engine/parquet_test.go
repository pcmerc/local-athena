package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/alb"
)

// writeALBParquet writes the ALB rows of the text logs in refDir as Parquet
// files in dir, in three shapes such files come in, and returns their names.
func writeALBParquet(t *testing.T, refDir, dir string) map[string]string {
	t.Helper()
	ref := open(t, Options{Source: refDir})
	if _, err := ref.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "exports"), 0o755); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{
		// Typed columns, under the name AWS gives text logs.
		"typed": "123_elasticloadbalancing_us-east-1_app.x.1_20261201T0000Z_10.0.0.1_typed.log.gz",
		// Every column text; the name says nothing, the columns do.
		"text": "exports/alb-export.parquet",
		// Zoned and epoch times, fields written as one, lists, a column
		// this tool doesn't know, and a row with no time.
		"mixed": "exports/mixed.parquet",
	}
	var text, mixed []string
	for _, c := range alb.Columns {
		if c.Name == "extra" || c.Name == "day" {
			continue
		}
		col := alb.SQLIdent(c.Name)
		switch c.Name {
		case "time", "request_creation_time":
			text = append(text, fmt.Sprintf("strftime(%s, '%%Y-%%m-%%dT%%H:%%M:%%S.%%fZ') AS %s", col, col))
		default:
			text = append(text, fmt.Sprintf("CAST(%s AS VARCHAR) AS %s", col, col))
		}
		switch c.Name {
		case "time":
			mixed = append(mixed, `CAST("time" AS TIMESTAMPTZ) AS "time"`)
		case "request_creation_time":
			mixed = append(mixed, `epoch_ms(request_creation_time) AS request_creation_time`)
		case "client_ip":
			mixed = append(mixed, `client_ip || ':' || client_port AS "client:port"`)
		case "target_ip":
			mixed = append(mixed, `target_ip || ':' || target_port AS "target:port"`)
		case "request_verb":
			mixed = append(mixed, `request_verb || ' ' || request_url || ' ' || request_proto AS request`)
		case "client_port", "target_port", "request_url", "request_proto":
		case "actions_executed":
			mixed = append(mixed, `string_split(actions_executed, ',') AS actions_executed`)
		case "target_port_list":
			mixed = append(mixed, `string_split(target_port_list, ' ') AS target_port_list`)
		default:
			mixed = append(mixed, col)
		}
	}
	// Column names come from the file: one that would break out of SQL if
	// it reached the query unquoted.
	mixed = append(mixed, `'x' AS brand_new`, `'y' AS "q""uo'te); DROP TABLE alb_logs; --"`)
	sels := map[string]string{
		"typed": "SELECT * EXCLUDE (extra, day, source_file) FROM alb_logs",
		"text":  "SELECT " + strings.Join(text, ", ") + " FROM alb_logs",
		"mixed": fmt.Sprintf(`SELECT * EXCLUDE (rn) REPLACE (CASE WHEN rn = 1 THEN NULL ELSE "time" END AS "time") FROM (
			SELECT %s, 0 AS rn FROM alb_logs UNION ALL (SELECT %s, 1 AS rn FROM alb_logs LIMIT 1))`,
			strings.Join(mixed, ", "), strings.Join(mixed, ", ")),
	}
	for k, sel := range sels {
		q := fmt.Sprintf("COPY (%s) TO %s (FORMAT parquet)", sel, alb.SQLString(filepath.Join(dir, names[k])))
		if _, err := ref.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
	return names
}

// Parquet ALB logs come out exactly as the same entries in text do.
func TestALBParquet(t *testing.T) {
	refDir := t.TempDir()
	writeGz(t, filepath.Join(refDir, "ref.log.gz"), lineFull, lineOld)
	for _, lazy := range []bool{false, true} {
		dir := t.TempDir()
		writeGz(t, filepath.Join(dir, "ref.log.gz"), lineFull, lineOld)
		names := writeALBParquet(t, refDir, dir)
		// Parquet that isn't ALB logs is left out.
		other := open(t, Options{Source: refDir})
		if _, err := other.db.Exec("COPY (SELECT 1 AS a, 'b' AS b) TO " + alb.SQLString(filepath.Join(dir, "exports", "other.parquet")) + " (FORMAT parquet)"); err != nil {
			t.Fatal(err)
		}

		o := Options{Source: dir, Lazy: lazy}
		if !lazy {
			o.DBPath = filepath.Join(t.TempDir(), "c.duckdb")
		}
		e := open(t, o)
		st, err := e.Load(context.Background())
		if err != nil {
			t.Fatalf("lazy=%v: %v", lazy, err)
		}
		if len(st.Tables) != 1 || st.Rows != 8 || st.UnparsedRows != 1 || st.FilesSkipped != 0 || st.FilesUnknown != 1 {
			t.Fatalf("lazy=%v: tables %d rows %d unparsed %d skipped %v unknown %v", lazy, len(st.Tables), st.Rows, st.UnparsedRows, st.Skipped, st.Unknown)
		}
		for k, name := range names {
			// Every column but extra matches the text log's rows, both ways.
			q := fmt.Sprintf(`SELECT
				(SELECT count(*) FROM (SELECT * EXCLUDE (source_file, extra) FROM alb_logs WHERE source_file LIKE '%%ref.log.gz'
				                       EXCEPT ALL SELECT * EXCLUDE (source_file, extra) FROM alb_logs WHERE source_file LIKE %[1]s)),
				(SELECT count(*) FROM (SELECT * EXCLUDE (source_file, extra) FROM alb_logs WHERE source_file LIKE %[1]s
				                       EXCEPT ALL SELECT * EXCLUDE (source_file, extra) FROM alb_logs WHERE source_file LIKE '%%ref.log.gz')),
				(SELECT count(*) FROM alb_logs WHERE source_file LIKE %[1]s)`, alb.SQLString("%"+filepath.ToSlash(name)))
			r := one(t, e, q)
			if fmt.Sprint(r) != "[0 0 2]" {
				t.Errorf("lazy=%v %s: rows missing from parquet, extra in parquet, total = %v", lazy, k, r)
				rows, _ := e.Query(context.Background(), "SELECT * EXCLUDE (extra) FROM alb_logs ORDER BY source_file, time", 20, "")
				for _, row := range rows.Rows {
					t.Logf("%v", row)
				}
			}
		}
		if r := one(t, e, `SELECT count(*) FILTER (WHERE json_extract_string(extra, '$.brand_new') = 'x'
				AND json_extract_string(extra, '$."q\"uo''te); DROP TABLE alb_logs; --"') = 'y'), count(extra) FROM alb_logs`); fmt.Sprint(r) != "[2 2]" {
			t.Errorf("lazy=%v: extra holds the unknown columns on the mixed rows only: %v", lazy, r)
		}
		if r := one(t, e, "SELECT count(*) FROM alb_logs_unparsed WHERE source_file LIKE '%mixed.parquet' AND line LIKE '%\"brand_new\":\"x\"%' AND line LIKE '%\"time\":null%'"); fmt.Sprint(r) != "[1]" {
			t.Errorf("lazy=%v: the row with no time is kept as JSON: %v", lazy, r)
		}
		// The dashboard reads Parquet rows like any others.
		if _, err := e.Dashboard(context.Background(), DashboardRequest{}); err != nil {
			t.Errorf("lazy=%v: dashboard: %v", lazy, err)
		}
	}
}

// A format read only as text skips Parquet files with a reason.
func TestParquetOfTextOnlyFormat(t *testing.T) {
	refDir, dir := t.TempDir(), t.TempDir()
	writeGz(t, filepath.Join(refDir, "ref.log.gz"), lineFull)
	names := writeALBParquet(t, refDir, dir)
	e := open(t, Options{Source: dir, Format: "vpc"})
	st, err := e.Load(context.Background())
	if err == nil {
		err = fmt.Errorf("no error")
	}
	// typed is named like an ALB log, so it counts as another format's file;
	// the others are skipped as Parquet that VPC logs never are.
	if st.FilesUnknown != 1 || st.FilesSkipped != 2 || !strings.Contains(st.Skipped[0].Reason, "a Parquet file, which local-athena reads only for Application Load Balancer logs") {
		t.Fatalf("unknown %d, skipped %v (%v)", st.FilesUnknown, st.Skipped, err)
	}
	_ = names
}
