package engine

import (
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sample"
)

// Lines covering the format's history and its awkward corners.
const (
	// 2016-era line: none of the optional fields.
	lineOld = `http 2016-08-10T22:08:42.945958Z app/my-loadbalancer/50dc6c495c0c9188 192.168.131.39:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 "GET http://www.example.com:80/ HTTP/1.1" "curl/7.46.0" - - arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067`
	// Current docs example (https), every field.
	lineFull = `https 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 192.168.131.39:2817 10.0.0.1:80 0.086 0.048 0.037 200 200 0 57 "GET https://www.example.com:443/?a=1&b=x%20y HTTP/1.1" "curl/7.46.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067 "Root=1-58337281-1d84f3d73c47ec4e58577259" "www.example.com" "arn:aws:acm:us-east-2:123456789012:certificate/12345678-1234-1234-1234-123456789012" 1 2018-07-02T22:22:48.364000Z "authenticate,forward" "-" "-" "10.0.0.1:80" "200" "-" "-" TID_1234abcd5678ef90 "-" "-" "-"`
	// Escaped quote inside the user agent, and a field AWS might add later.
	lineEscaped = `h2 2024-01-05T10:00:00.000000Z app/my-loadbalancer/50dc6c495c0c9188 [2001:db8::1]:443 - -1 -1 -1 460 - 10 0 "GET https://x.example.com:443/q?s=%22a%22 HTTP/2.0" "Mozilla \"quoted\" agent" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.3 - "-" "x.example.com" "-" 0 2024-01-05T09:59:59.900000Z "-" "-" "-" "-" "-" "-" "-" TID_00 "-" "-" "-" "brand-new-field"`
	lineJunk    = `this is not an ALB log line`
)

func writeGz(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(strings.Join(lines, "\n") + "\n"))
	zw.Close()
	f.Close()
}

func open(t *testing.T, o Options) *Engine {
	t.Helper()
	e, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func one(t *testing.T, e *Engine, q string) []any {
	t.Helper()
	r, err := e.Query(context.Background(), q, 10, "")
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	if len(r.Rows) != 1 {
		t.Fatalf("%s: want 1 row, got %d", q, len(r.Rows))
	}
	return r.Rows[0]
}

func TestParsesEveryFormat(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineOld, lineFull, lineEscaped, lineJunk, "")
	e := open(t, Options{Source: dir})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 3 || st.UnparsedRows != 1 {
		t.Fatalf("rows=%d unparsed=%d, want 3 and 1", st.Rows, st.UnparsedRows)
	}

	row := one(t, e, `SELECT type, client_ip, client_port, target_ip, elb_status_code, trace_id, request_creation_time IS NULL, day::VARCHAR FROM alb_logs WHERE type = 'http'`)
	want := []any{"http", "192.168.131.39", int32(2817), "10.0.0.1", int32(200), nil, true, "2016-08-10"}
	assertRow(t, row, want)

	row = one(t, e, `SELECT time, actions_executed, conn_trace_id, url_extract_parameter(request_url, 'b'), url_extract_host(request_url), matched_rule_priority, source_file FROM alb_logs WHERE type = 'https'`)
	assertRow(t, row, []any{"2018-07-02 22:23:00.186641", "authenticate,forward", "TID_1234abcd5678ef90", "x y", "www.example.com", "1", filepath.ToSlash(filepath.Join(dir, "a.log.gz"))})

	row = one(t, e, `SELECT client_ip, client_port, target_ip, target_status_code, user_agent, extra, request_url FROM alb_logs WHERE type = 'h2'`)
	assertRow(t, row, []any{"[2001:db8::1]", int32(443), nil, nil, `Mozilla \"quoted\" agent`, `"brand-new-field"`, "https://x.example.com:443/q?s=%22a%22"})

	row = one(t, e, `SELECT line FROM alb_logs_unparsed`)
	assertRow(t, row, []any{lineJunk})
}

func assertRow(t *testing.T, got, want []any) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d columns %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("column %d: got %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestIncrementalCache(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(t.TempDir(), "cache.duckdb")
	files, err := sample.Write(dir, sample.Options{Days: 2, Rows: 800, Seed: 1, FilesPerDay: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	e := open(t, Options{Source: dir, DBPath: db})
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesLoadedNow != 4 || st.Rows != 800 || st.UnparsedRows != 0 {
		t.Fatalf("first load: %+v", st)
	}
	// Nothing new: nothing re-read.
	st, _ = e.Load(ctx)
	if st.FilesLoadedNow != 0 || st.Rows != 800 {
		t.Fatalf("second load: %+v", st)
	}
	e.Close()

	// New file, a changed file and a deleted file, seen by a fresh process.
	writeGz(t, filepath.Join(dir, "extra", "new.log.gz"), lineFull, lineOld)
	writeGz(t, files[0], lineFull)
	os.Chtimes(files[0], time.Now(), time.Now().Add(time.Hour))
	os.Remove(files[1])

	e2 := open(t, Options{Source: dir, DBPath: db})
	st, err = e2.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesLoadedNow != 2 || st.FilesRemoved != 1 || st.Rows != 200+200+1+2 {
		t.Fatalf("after changes: %+v", st)
	}

	// Date filter drops files outside the range from the table.
	e2.Close()
	e3 := open(t, Options{Source: dir, DBPath: db, Dates: DateRange{Since: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}})
	st, err = e3.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := one(t, e3, "SELECT count(*) FILTER (WHERE day < DATE '2026-12-15' AND source_file LIKE '%/2026/%') FROM alb_logs")[0]; got != int64(0) {
		t.Fatalf("rows before --since remain: %v (%+v)", got, st)
	}
}

func TestLazyAndLabel(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "x", "a.log.gz"), lineFull)
	e := open(t, Options{Source: dir, Lazy: true, SourceLabel: "s3://bucket/prefix/"})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertRow(t, one(t, e, "SELECT source_file FROM alb_logs"), []any{"s3://bucket/prefix/x/a.log.gz"})
	s, err := e.Schema(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s[0].Name != "alb_logs" || s[0].Kind != "view" || s[0].Columns[1].Name != "time" || s[0].Columns[1].Type != "TIMESTAMP" {
		t.Fatalf("schema: %+v", s[0])
	}
}

func TestLatin1Fallback(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "good.log.gz"), lineOld)
	writeGz(t, filepath.Join(dir, "bad.log.gz"), strings.Replace(lineFull, "curl/7.46.0", "curl\xff\xfe", 1))
	// A plain (uncompressed) .log file too.
	os.WriteFile(filepath.Join(dir, "plain.log"), []byte(lineOld+"\n"), 0o644)
	e := open(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
	st, err := e.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Rows != 3 {
		t.Fatalf("rows=%d, want 3", st.Rows)
	}
	assertRow(t, one(t, e, "SELECT user_agent FROM alb_logs WHERE type = 'https'"), []any{"curl\u00ff\u00fe"})
}

func TestNoLogs(t *testing.T) {
	e := open(t, Options{Source: t.TempDir()})
	if _, err := e.Load(context.Background()); !errors.Is(err, ErrNoLogs) {
		t.Fatalf("got %v, want ErrNoLogs", err)
	}
}

func TestCancelAndProgress(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	e := open(t, Options{Source: dir})
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	id := NewQueryID()
	done := make(chan error, 1)
	go func() {
		_, err := e.Query(context.Background(), "SELECT count(*) FROM range(10000000000) a, range(10) b WHERE a.range % 7 = b.range", 10, id)
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for e.Progress(id).Done {
		if time.Now().After(deadline) {
			t.Fatal("query never showed as running")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if p := e.Progress(id); p.Done || p.ElapsedMS <= 0 {
		t.Fatalf("progress: %+v", p)
	}
	if !e.Cancel(id) {
		t.Fatal("cancel found nothing")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrCancelled) {
			t.Fatalf("got %v, want ErrCancelled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not stop the query")
	}
}

func TestQueryValuesAndLimit(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "a.log.gz"), lineFull)
	e := open(t, Options{Source: dir})
	e.Load(context.Background())
	r, err := e.Query(context.Background(), `SELECT 9007199254740993::BIGINT, 'nan'::DOUBLE, DATE '2026-01-02', INTERVAL 90 MINUTE, [1,2], {'a': 1}, 12.50::DECIMAL(5,2), gen_random_uuid() IS NOT NULL, from_iso8601_timestamp('2026-01-02T03:04:05Z');`, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	got := r.Rows[0]
	if got[0] != "9007199254740993" || got[1] != "NaN" || got[2] != "2026-01-02" || got[3] != "01:30:00" || got[6] != "12.5" || got[8] != "2026-01-02 03:04:05" {
		t.Fatalf("values: %#v", got)
	}
	r, err = e.Query(context.Background(), "SELECT * FROM range(50)", 10, "")
	if err != nil || len(r.Rows) != 10 || !r.Truncated {
		t.Fatalf("limit: %v %d %v", err, len(r.Rows), r.Truncated)
	}
	var sb strings.Builder
	if err := e.ExportCSV(context.Background(), "SELECT range AS n, 'a,b' AS s FROM range(3)", "", &sb); err != nil {
		t.Fatal(err)
	}
	if sb.String() != "n,s\n0,\"a,b\"\n1,\"a,b\"\n2,\"a,b\"\n" {
		t.Fatalf("csv: %q", sb.String())
	}
}

func TestPathDate(t *testing.T) {
	d, ok := PathDate("AWSLogs/1/elasticloadbalancing/us-east-1/2026/12/05/x.log.gz")
	if !ok || d.Format("2006-01-02") != "2026-12-05" {
		t.Fatal(d, ok)
	}
	r := DateRange{Since: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	if r.KeepPath("/2026/12/05/x.log") || !r.KeepPath("/2026/12/06/x.log") || !r.KeepPath("/flat/x.log") {
		t.Fatal("KeepPath")
	}
}

func TestFormulaSafe(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		"-":                       "-",
		"-1":                      "-1",
		"+2.5e3":                  "+2.5e3",
		"-.5":                     "-.5",
		"GET /":                   "GET /",
		"=HYPERLINK(\"x\",\"y\")": "'=HYPERLINK(\"x\",\"y\")",
		"@SUM(A1)":                "'@SUM(A1)",
		"+cmd|' /C calc'!A0":      "'+cmd|' /C calc'!A0",
		"-2+3":                    "'-2+3",
		"-inf":                    "'-inf",
		"\t=1":                    "'\t=1",
		"\r=1":                    "'\r=1",
	} {
		if got := FormulaSafe(in); got != want {
			t.Errorf("FormulaSafe(%q) = %q, want %q", in, got, want)
		}
	}
	var sb strings.Builder
	e := open(t, Options{Source: t.TempDir()})
	if err := e.ExportCSV(context.Background(), `SELECT -1 AS "=n", '=1+1' AS s, '-' AS d`, "", &sb); err != nil {
		t.Fatal(err)
	}
	if sb.String() != "'=n,s,d\n-1,'=1+1,-\n" {
		t.Fatalf("csv: %q", sb.String())
	}
}
