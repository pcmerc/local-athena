package engine

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/logformat"
	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/sample"
)

func hideFile(t *testing.T, rs *routes.Set, lines ...string) *hidepaths.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hide.txt")
	setHide(t, path, lines...)
	f, err := hidepaths.Open(path, rs, false)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func setHide(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func load(t *testing.T, o Options) *Engine {
	t.Helper()
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e
}

func query(t *testing.T, e *Engine, q string) *Result {
	t.Helper()
	r, err := e.Query(context.Background(), q, 1000, "")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Every column with text in it says how paths in it are hidden.
func TestHideColumnsKnown(t *testing.T) {
	e := open(t, Options{Source: t.TempDir()})
	for _, f := range logformat.All {
		spec, ok := hideSpecs[f.Name]
		if !ok {
			t.Errorf("%s: nothing says how its paths are hidden", f.Name)
			continue
		}
		cols, err := parquetColumns(context.Background(), e.db, "("+f.ParseSQL(emptyLines, "filename")+")")
		if err != nil {
			t.Fatal(err)
		}
		have := map[string]bool{}
		for _, c := range cols {
			have[c.Name] = true
			text := strings.Contains(c.Type, "VARCHAR") || strings.Contains(c.Type, "JSON") || strings.Contains(c.Type, "VARIANT")
			_, kind := spec.kinds[c.Name]
			_, custom := spec.custom[c.Name]
			n := 0
			for _, b := range []bool{kind, custom || slices.Contains(spec.structs, c.Name), slices.Contains(spec.shown, c.Name)} {
				if b {
					n++
				}
			}
			if text && n != 1 && c.Name != "source_file" {
				t.Errorf("%s: %s %s is named %d times in hideSpecs, not once", f.Name, c.Name, c.Type, n)
			}
			if slices.Contains(spec.shown, c.Name) && notText[c.Name] != (c.Type != "VARCHAR") {
				t.Errorf("%s: %s is %s; notText says %v", f.Name, c.Name, c.Type, notText[c.Name])
			}
		}
		names := append(slices.Clone(spec.shown), spec.urls...)
		names = append(names, spec.structs...)
		for n := range spec.kinds {
			names = append(names, n)
		}
		for _, n := range names {
			if !have[n] {
				t.Errorf("%s: hideSpecs names %s, which it doesn't have", f.Name, n)
			}
		}
		// The columns stay as they are, types and all.
		every := []string{}
		for _, c := range cols {
			if c.Name != "source_file" {
				every = append(every, "field "+c.Name)
			}
		}
		for _, rules := range [][]string{{"/*"}, {"text x"}, {"addresses"}, {"/*", "text x", "addresses", "field x"}, {"strict messages"}, {"strict messages", "/*", "text x", "addresses"}, every} {
			r := hideFile(t, nil, rules...).Rules()
			sql := hideParsed(f, f.ParseSQL(emptyLines, "filename"), r, false)
			hidden, err := parquetColumns(context.Background(), e.db, "("+sql+")")
			if err != nil {
				t.Errorf("%s with %q: %v", f.Name, rules, err)
			} else if fmt.Sprint(hidden) != fmt.Sprint(cols) {
				t.Errorf("%s with %q: columns with hiding\n%v\nwithout\n%v", f.Name, rules, hidden, cols)
			}
			// With codes for hidden records there are two more, last: theirs, and
			// the number of a watched one.
			r = r.WithRecords(func(string, string, string) int { return 1 }, "k")
			want := cols
			if hasRecords(f, r) {
				want = append(slices.Clone(cols), logformat.ParquetColumn{Name: recordCol, Type: "SMALLINT"}, logformat.ParquetColumn{Name: watchedCol, Type: "SMALLINT"})
			}
			hidden, err = parquetColumns(context.Background(), e.db, "("+hideParsed(f, f.ParseSQL(emptyLines, "filename"), r, false)+")")
			if err != nil || fmt.Sprint(hidden) != fmt.Sprint(want) {
				t.Errorf("%s with %q and codes: %v\n%v\nwant\n%v", f.Name, rules, err, hidden, want)
			}
		}
	}
}

// allText is every value in every table, each on a line after where it is.
func allText(t *testing.T, e *Engine) string {
	t.Helper()
	rows, err := e.db.Query(`SELECT table_name FROM information_schema.tables
		WHERE table_schema NOT IN ('information_schema', 'pg_catalog') AND table_name <> '` + filesTable + `' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, s)
	}
	rows.Close()
	var b strings.Builder
	for _, table := range tables {
		rows, err := e.db.Query(fmt.Sprintf("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM %q", table))
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		vals, into := make([]sql.NullString, len(cols)), make([]any, len(cols))
		for i := range vals {
			into[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				if v.Valid && cols[i] != "source_file" {
					b.WriteString(table + "." + cols[i] + "\t" + v.String + "\n")
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return b.String()
}

func lineWith(text, s string) string {
	i := strings.Index(text, s)
	from := strings.LastIndexByte(text[:i], '\n') + 1
	to := i + strings.IndexByte(text[i:], '\n')
	return text[from:min(to, from+400)]
}

// With every path hidden, none of the paths in the logs is in any column of
// any table.
func TestHideEveryFormat(t *testing.T) {
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 400, Seed: 3, FilesPerDay: 1, Format: "all", Scanners: true}); err != nil {
		t.Fatal(err)
	}
	ref := load(t, Options{Source: dir})
	secrets := map[string]bool{}
	for _, ts := range ref.Stats().Tables {
		f := logformat.ByName(ts.Format)
		if f.Dash == nil && f.Name != "waf" {
			continue
		}
		col := "uri"
		if f.Dash != nil {
			col = f.Dash.Path
		}
		rows, err := ref.db.Query("SELECT DISTINCT CAST(" + col + " AS VARCHAR) FROM " + ts.Table + " WHERE " + col + " IS NOT NULL")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				t.Fatal(err)
			}
			if i := strings.Index(p, "://"); i >= 0 {
				p = p[i+3:]
				p = p[max(strings.IndexByte(p, '/'), 0):]
			}
			p, _, _ = strings.Cut(p, "?")
			if d, err := url.PathUnescape(p); err == nil && len(d) > 4 {
				secrets[d] = true
			}
			if len(p) > 4 {
				secrets[p] = true
			}
		}
		rows.Close()
	}
	if len(secrets) < 40 {
		t.Fatalf("only %d paths in the sample", len(secrets))
	}
	rs, err := routes.Parse([]byte("/nothing/here\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"cache":  {DBPath: filepath.Join(t.TempDir(), "c.duckdb"), Hide: hideFile(t, nil, "/*"), RollupRows: 1},
		"lazy":   {Lazy: true, Hide: hideFile(t, nil, "/*")},
		"strict": {Hide: hideFile(t, rs, "strict"), Routes: rs, RollupRows: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o.Source = dir
			e := load(t, o)
			for i, ts := range e.Stats().Tables {
				if was := ref.Stats().Tables[i]; ts.Rows != was.Rows || ts.UnparsedRows != was.UnparsedRows {
					t.Errorf("%s: %d rows and %d unparsed, %d and %d with nothing hidden", ts.Table, ts.Rows, ts.UnparsedRows, was.Rows, was.UnparsedRows)
				}
			}
			// A field of AWS's in the Security Hub findings, not a path.
			text := strings.ReplaceAll(allText(t, e), `/rdsLoginAttemptAction/loginAttributes.`, "")
			bad := 0
			for s := range secrets {
				if strings.Contains(text, s) {
					if bad++; bad <= 12 {
						t.Errorf("%q is in %s", s, lineWith(text, s))
					}
				}
			}
			if bad > 12 {
				t.Errorf("and %d more", bad-12)
			}
			if !strings.Contains(text, hidepaths.Hidden) {
				t.Error("nothing reads as hidden")
			}
		})
	}
}

// fileHas says whether the database's files hold s.
func fileHas(t *testing.T, db, s string) bool {
	t.Helper()
	for _, p := range databaseFiles(db) {
		b, err := os.ReadFile(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(s)) {
			return true
		}
	}
	return false
}

const hideMark = "zq7mark"

// hideLog writes an ALB log of n requests to /patients/<mark…> and as many
// to /health.
func hideLog(t *testing.T, path string, n int) {
	t.Helper()
	var lines []string
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := range n {
		for _, p := range []string{fmt.Sprintf("/patients/%s-%d-%s", hideMark, i, strings.Repeat("x", i%40)), "/health"} {
			ts := at.Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000000Z")
			l := strings.Replace(lineFull, "https://www.example.com:443/?a=1&b=x%20y", "https://www.example.com:443"+p, 1)
			lines = append(lines, strings.Replace(l, "2018-07-02T22:23:00.186641Z", ts, 1))
		}
	}
	writeGz(t, path, append(lines, `GET /patients/`+hideMark+` of nobody`)...)
}

// A marker put everywhere a request to a hidden path can carry it: none of
// it is in the tables, and what isn't about the path stays.
func TestHideAwkwardLines(t *testing.T) {
	dir := t.TempDir()
	alb := func(req, ua string) string {
		l := strings.Replace(lineFull, "GET https://www.example.com:443/?a=1&b=x%20y HTTP/1.1", req, 1)
		return strings.Replace(l, "curl/7.46.0", ua, 1)
	}
	m := hideMark
	writeGz(t, filepath.Join(dir, "a.log.gz"),
		alb("GET https://www.example.com:443/patients/"+m+"?name="+m+" HTTP/1.1", "app /patients/"+m),
		alb("GET https://www.example.com:443/Patients/John "+m+" HTTP/1.1", "x"),
		alb("GET https://www.example.com:443/%70atients%2f"+m+" HTTP/1.1", "x"),
		alb("GET https://www.example.com:443/login?next=%2Fpatients%2F"+m+"&page=2 HTTP/1.1", "x"),
		alb("- http://www.example.com:80- -", "x"),
		lineFull+` "GET /patients/`+m+`"`,
		"GET /patients/"+m+" 200 not a line")
	writeGz(t, filepath.Join(dir, "web", "access.log"),
		`10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET /patients/`+m+`?q=`+m+` HTTP/1.1" 200 10 "https://www.example.com/patients/`+m+`" "Mozilla/5.0"`,
		`10.0.0.1 - - [01/Dec/2026:10:00:01 +0000] "GET /app.js HTTP/1.1" 200 10 "https://www.example.com/patients/`+m+`/notes" "Mozilla/5.0"`,
		`10.0.0.1 - - [01/Dec/2026:10:00:02 +0000] "GET /patients/John `+m+` HTTP/1.1" 200 10 "https://www.example.com/search?q=`+m+`" "Mozilla/5.0"`,
		`10.0.0.1 - - [01/Dec/2026:10:00:03 +0000] "GET /search?q=shoes HTTP/1.1" 200 10 "https://www.example.com/start?x=1" "Mozilla/5.0"`)
	for _, lazy := range []bool{false, true} {
		o := Options{Source: dir, Lazy: lazy, Hide: hideFile(t, nil, "/patients/*")}
		if !lazy {
			o.RollupRows = 1
		}
		e := load(t, o)
		if e.Stats().Rows != 10 || e.Stats().UnparsedRows != 1 {
			t.Errorf("lazy=%v: %d rows, %d unparsed", lazy, e.Stats().Rows, e.Stats().UnparsedRows)
		}
		if text := allText(t, e); strings.Contains(text, m) {
			t.Errorf("lazy=%v: %s", lazy, lineWith(text, m))
		}
		for q, want := range map[string]string{
			"SELECT count(*) FROM alb_logs WHERE request_url LIKE 'https://www.example.com:443/patients/{hidden}'":                 "[3]",
			"SELECT count(*) FROM alb_logs WHERE request_url = 'https://www.example.com:443/login?next=/patients/{hidden}&page=2'": "[1]",
			"SELECT count(*) FROM alb_logs WHERE request_url = 'https://www.example.com:443/?a=1&b=x%20y'":                         "[1]",
			"SELECT string_agg(DISTINCT request_verb) FROM alb_logs WHERE request_url LIKE '%hidden%'":                             "[GET]",
			"SELECT list(referrer ORDER BY time) FROM web_logs WHERE url NOT LIKE '%hidden%'":                                      "[[https://www.example.com/patients/{hidden} https://www.example.com/start?x=1]]",
			"SELECT count(*) FROM web_logs WHERE referrer LIKE '%/search%'":                                                        "[0]",
			"SELECT line FROM alb_logs_unparsed": "[GET /patients/{hidden} {hidden}]",
		} {
			if got := fmt.Sprint(one(t, e, q)); got != want {
				t.Errorf("lazy=%v: %s\n got %s\nwant %s", lazy, q, got, want)
			}
		}
	}
}

// The fields of a web server's own layout.
func TestHideWebFields(t *testing.T) {
	if err := logformat.ConfigureWeb(`$remote_addr [$time_local] "$request" $status "$request_filename" "$http_x_name" $gzip_ratio $connection`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logformat.ConfigureWeb(""); err != nil {
			t.Error(err)
		}
	}()
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "access.log"),
		`10.0.0.1 [01/Dec/2026:10:00:00 +0000] "GET /patients/`+hideMark+` HTTP/1.1" 200 "/srv/patients/`+hideMark+`" "`+hideMark+`" 1.5 7`,
		`10.0.0.1 [01/Dec/2026:10:00:01 +0000] "GET /app.js HTTP/1.1" 200 "/srv/app.js" "Ann" 2.5 8`)
	e := load(t, Options{Source: dir, Format: "web", Hide: hideFile(t, nil, "/patients/*")})
	if text := allText(t, e); strings.Contains(text, hideMark) || !strings.Contains(text, "/srv/app.js") || !strings.Contains(text, "Ann") {
		t.Errorf("web_logs:\n%s", text)
	}
}

// Parquet logs are hidden as the text ones are.
func TestHideParquet(t *testing.T) {
	ref, dir := t.TempDir(), t.TempDir()
	hideLog(t, filepath.Join(ref, "a.log.gz"), 3)
	writeALBParquet(t, ref, dir)
	for _, lazy := range []bool{false, true} {
		e := load(t, Options{Source: dir, Lazy: lazy, Hide: hideFile(t, nil, "/patients/*")})
		if e.Stats().Rows != 18 {
			t.Errorf("lazy=%v: %d rows", lazy, e.Stats().Rows)
		}
		if text := allText(t, e); strings.Contains(text, hideMark) {
			t.Errorf("lazy=%v: %s", lazy, lineWith(text, hideMark))
		}
		if got := fmt.Sprint(one(t, e, "SELECT count(*) FROM alb_logs WHERE request_url LIKE '%/patients/{hidden}'")); got != "[9]" {
			t.Errorf("lazy=%v: %s hidden", lazy, got)
		}
	}
}

// uncompressed makes DuckDB store text as it is, for looking for it in the
// file.
func uncompressed(t *testing.T, e *Engine) {
	t.Helper()
	if _, err := e.db.Exec("SET GLOBAL force_compression = 'uncompressed'"); err != nil {
		t.Fatal(err)
	}
}

// A cache made before the paths were hidden is made anew at the start, and
// one made with them hidden isn't added to by a run that hides nothing.
func TestHideCacheChanges(t *testing.T) {
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	hideLog(t, filepath.Join(dir, "a.log.gz"), 300)
	run := func(o Options, check func(e *Engine)) {
		t.Helper()
		o.Source, o.DBPath, o.RollupRows = dir, db, 1
		e, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		uncompressed(t, e)
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := e.exec(context.Background(), "CHECKPOINT"); err != nil {
			t.Fatal(err)
		}
		check(e)
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
	}
	loaded := func(want int) func(e *Engine) {
		return func(e *Engine) {
			t.Helper()
			if st := e.Stats(); st.FilesLoadedNow != want || st.Rows != 600 || st.HideProblem != "" {
				t.Errorf("%d files read, not %d (%d rows, %q)", st.FilesLoadedNow, want, st.Rows, st.HideProblem)
			}
		}
	}
	run(Options{}, loaded(1))
	if !fileHas(t, db, hideMark) {
		t.Fatal("the test can't see the paths in the file")
	}
	run(Options{}, func(e *Engine) {
		loaded(0)(e)
		if err := e.exec(context.Background(), createMeta, "INSERT INTO "+metaTable+" VALUES ('keep_probe', 'x')"); err != nil {
			t.Fatal(err)
		}
	})
	hide := hideFile(t, nil, "/patients/*")
	run(Options{Hide: hide}, loaded(1))
	if fileHas(t, db, hideMark) {
		t.Error("the paths are still in the file")
	}
	run(Options{Hide: hide}, loaded(0))
	// With codes for them, which need the paths: once for each key.
	run(Options{Hide: hide, HideKey: hideKeyFor("k")}, loaded(1))
	run(Options{Hide: hide, HideKey: hideKeyFor("k")}, func(e *Engine) {
		loaded(0)(e)
		if n := rowsText(t, query(t, e, "SELECT count(hidden_record) > 0 AS n FROM alb_logs"), "n"); n != "true" {
			t.Error("no codes in the cache")
		}
	})
	run(Options{Hide: hide, HideKey: hideKeyFor("l")}, loaded(1))
	if fileHas(t, db, hideMark) {
		t.Error("the paths are in the file with the codes")
	}
	run(Options{Hide: hide}, loaded(1))
	// Other rules, the same rules written otherwise, and none.
	run(Options{Hide: hideFile(t, nil, "/patients/*", "/x/*")}, loaded(1))
	run(Options{Hide: hideFile(t, nil, "# all", "/X/*", "/Patients/*")}, loaded(0))
	for name, o := range map[string]Options{"no file": {}, "an empty file": {Hide: hideFile(t, nil, "# none")}} {
		o.Source, o.DBPath = dir, db
		if e, err := Open(o); err == nil {
			e.Close()
			t.Errorf("%s: the cache with paths hidden was opened", name)
		} else if !strings.Contains(err.Error(), "--hide-paths off") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A version that knows nothing of rules left its tables.
	run(Options{Hide: hideFile(t, nil, "/patients/*")}, func(e *Engine) {
		loaded(1)(e)
		if err := e.exec(context.Background(), "UPDATE "+metaTable+" SET value = split_part(value, '+', 1) WHERE key = 'layout'"); err != nil {
			t.Fatal(err)
		}
	})
	run(Options{Hide: hideFile(t, nil, "/patients/*")}, loaded(1))
	run(Options{HideOff: true}, loaded(1))
	if !fileHas(t, db, hideMark) {
		t.Error("--hide-paths off shows nothing")
	}
	run(Options{}, loaded(0))
}

// The codes hidden records are counted by: the same for one path, client and
// day, others for any other, and none for a path that is shown.
func TestHiddenRecordCodes(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 12, 10, 23, 30, 0, 0, time.UTC)
	var lines []string
	add := func(client string, at time.Time, paths ...string) {
		for _, p := range paths {
			lines = append(lines, sizedLine(at, client, browser, "10.0.0.1:80", p, 200, 500))
		}
	}
	add("192.0.2.1", day, "/patients/7", "/patients/7/", "/patients/7?tab=2", "/patients/8", "/patients/view?patientId=7", "/health", "/search?q=doe", "/search?id=7", "/search?id=8")
	add("192.0.2.2", day, "/patients/7")
	add("192.0.2.1", day.Add(time.Hour), "/patients/7") // past midnight, UTC
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	for _, lazy := range []bool{false, true} {
		e := load(t, Options{Source: dir, Lazy: lazy, Hide: hideFile(t, nil, "/patients/*", "/search?*"), HideKey: hideKeyFor("k")})
		r := query(t, e, "SELECT client_ip, CAST(CAST(time AS DATE) AS VARCHAR) AS day, regexp_extract(request_url, '443([^?]*)', 1) AS path, request_url, hidden_record AS code FROM alb_logs ORDER BY source_file, client_ip, day")
		if len(r.Rows) != len(lines) {
			t.Fatalf("lazy %v: %d rows", lazy, len(r.Rows))
		}
		codes := map[string][]string{}
		for i := range r.Rows {
			k := col(t, r, i, "client_ip") + " " + col(t, r, i, "day") + " " + col(t, r, i, "path")
			codes[k] = append(codes[k], col(t, r, i, "code"))
			if s := fmt.Sprint(r.Rows[i]); strings.Contains(s, "doe") || strings.Contains(s, "id=") || strings.Contains(s, "patients/7") {
				t.Errorf("lazy %v: shown: %s", lazy, s)
			}
		}
		key := redact.New([]byte("k"))
		want := func(client, day, record string) string {
			return fmt.Sprint(key.RecordCode(client, day, record, hidepaths.Codes))
		}
		c1, d1 := "192.0.2.1", "2026-12-10"
		for k, w := range map[string][]string{
			c1 + " " + d1 + " /patients/{hidden}": {want(c1, d1, "/patients/7"), want(c1, d1, "/patients/7"), want(c1, d1, "/patients/7"), want(c1, d1, "/patients/8"), want(c1, d1, "/patients/view?patientId=7")},
			c1 + " " + d1 + " /health":            {"<nil>"},
			// Words searched for are no record: all of them are one.
			c1 + " " + d1 + " /search":                {"<nil>", want(c1, d1, "/search?id=7"), want(c1, d1, "/search?id=8")},
			"192.0.2.2 " + d1 + " /patients/{hidden}": {want("192.0.2.2", d1, "/patients/7")},
			c1 + " 2026-12-11 /patients/{hidden}":     {want(c1, "2026-12-11", "/patients/7")},
		} {
			got := codes[k]
			slices.Sort(got)
			slices.Sort(w)
			if !slices.Equal(got, w) {
				t.Errorf("lazy %v: %s: codes %v, want %v", lazy, k, got, w)
			}
		}
		// The schema says what the column is, once.
		infos, err := e.Schema(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ti := range infos {
			for _, c := range ti.Columns {
				if c.Name == recordCol && c.Doc == recordDoc && c.Type == "SMALLINT" || c.Name == watchedCol && c.Doc == watchedDoc {
					n++
				}
			}
		}
		if n != 2 {
			t.Errorf("lazy %v: %d documented columns with codes", lazy, n)
		}
	}
}

// What --keep cut isn't fetched again for a change of the rules.
func TestHideKeepsKeep(t *testing.T) {
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	hideLog(t, filepath.Join(dir, "a.log.gz"), 10)
	o := Options{Source: dir, DBPath: db, Keep: 24 * time.Hour}
	e := load(t, o)
	was := e.meta(context.Background(), keepNewestKey)
	e.Close()
	o.Hide = hideFile(t, nil, "/patients/*")
	e = open(t, o)
	if got := e.meta(context.Background(), keepNewestKey); was == "" || got != was {
		t.Errorf("the keep was %q and is %q", was, got)
	}
}

// Rules changed while running: the tables are filled again, and the old
// text is gone from the file, even with a query holding on to it at first.
func TestHideWhileRunning(t *testing.T) {
	ctx := context.Background()
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	hideLog(t, filepath.Join(dir, "a.log.gz"), 3000)
	hide := hideFile(t, nil, "# nothing yet")
	rule, err := ParseAlertRule("newpaths/5m")
	if err != nil {
		t.Fatal(err)
	}
	e := open(t, Options{Source: dir, DBPath: db, Hide: hide, RollupRows: 1, Alerts: []AlertRule{rule}})
	uncompressed(t, e)
	// On Windows no one else can read the database's file while it is open:
	// there, only the look at it after closing tells.
	canRead := runtime.GOOS != "windows"
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if h := e.AlertHistory(); len(h) == 0 || !strings.Contains(fmt.Sprint(h), hideMark) {
		t.Fatalf("no alert of the new paths: %+v", h)
	}
	if err := e.exec(ctx, "CHECKPOINT"); err != nil {
		t.Fatal(err)
	}
	if canRead && !fileHas(t, db, hideMark) {
		t.Fatal("the test can't see the paths in the file")
	}
	tmp, err := e.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.ExecContext(ctx, "CREATE TEMP TABLE mine AS SELECT request_url FROM alb_logs"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	if added, err := hide.Add("/patients/*"); err != nil || added != 1 {
		t.Fatal(added, err)
	}
	defer func(d time.Duration) { scrubFor = d }(scrubFor)
	scrubFor = 200 * time.Millisecond
	busy, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := busy.QueryRow("SELECT count(*) FROM alb_logs").Scan(&n); err != nil {
		t.Fatal(err)
	}
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.HideProblem == "" || st.Rows != 6000 || st.Rebuilt == "" || e.meta(ctx, hideKey) != hideRedo {
		t.Errorf("with a query holding on: %+v", st)
	}
	if text := allText(t, e); strings.Contains(text, hideMark) {
		t.Error(lineWith(text, hideMark))
	}
	busy.Rollback()
	if st, err = e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if st.HideProblem != "" || st.FilesLoadedNow != 0 || e.meta(ctx, hideKey) != e.HidePaths().Signature() {
		t.Errorf("the next load: %+v", st)
	}
	if canRead && fileHas(t, db, hideMark) {
		t.Error("the paths are still in the file")
	}
	if h := fmt.Sprintf("%+v %+v", e.AlertHistory(), e.Alerts()); strings.Contains(h, hideMark) {
		t.Errorf("the alerts still say %s", h)
	}
	var conns []*sql.Conn
	for range 4 {
		c, err := e.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		if _, err := c.ExecContext(ctx, "SELECT * FROM mine"); err == nil {
			t.Error("a temporary table with the paths is still there")
		}
	}
	for _, c := range conns {
		c.Close()
	}

	// A mistake in the file changes nothing.
	setHide(t, hide.Path(), "/patients/*", "not a path")
	if st, err = e.Load(ctx); err != nil || st.HideProblem == "" || st.Rebuilt != "" {
		t.Errorf("a mistake in the file: %+v %v", st, err)
	}
	setHide(t, hide.Path(), "")
	if st, err = e.Load(ctx); err != nil || st.HideProblem == "" || st.Rebuilt != "" || !e.HidePaths().Active() {
		t.Errorf("an emptied file: %+v %v", st, err)
	}
	e.Close()
	if fileHas(t, db, hideMark) {
		t.Error("the paths are in the file once it is closed")
	}
}

// The lowest and highest value of a column are in the database's metadata,
// parts of whose blocks can be free while others are used.
func TestHideMetadata(t *testing.T) {
	ctx := context.Background()
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	at := time.Now().Add(-time.Hour)
	for f := range 6 {
		var b strings.Builder
		for i := range 400 {
			line := albLine(at.Add(time.Duration(i)*time.Second), 200, "10.0.0.1:80", "/", 0.01)
			b.WriteString(strings.Replace(line, `"agent/`, fmt.Sprintf(`"MRN-%d%05d agent/`, f, i), 1) + "\n")
		}
		writeGz(t, filepath.Join(dir, fmt.Sprintf("%d.log.gz", f)), b.String())
	}
	// The free room is filled with random bytes, megabytes of them, in which
	// four letters turn up by chance: this many don't.
	number := regexp.MustCompile(`MRN-\d{4}`)
	left := func() string {
		t.Helper()
		for _, p := range databaseFiles(db) {
			b, err := os.ReadFile(p)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if at := number.FindIndex(b); at != nil {
				return fmt.Sprintf("%q at %d of %s", b[max(at[0]-20, 0):min(at[1]+20, len(b))], at[0], filepath.Base(p))
			}
		}
		return ""
	}
	hide := hideFile(t, nil, "# nothing yet")
	e := open(t, Options{Source: dir, DBPath: db, Hide: hide, RollupRows: 1})
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	const rule = `text MRN-\d+`
	for i := range 3 {
		setHide(t, hide.Path(), rule, fmt.Sprintf("/other/%d", i))
		if st, err := e.Load(ctx); err != nil || st.HideProblem != "" || st.Rebuilt == "" || st.Rows != 2400 {
			t.Fatalf("hidden: %+v %v", st, err)
		}
		if text := allText(t, e); strings.Contains(text, "MRN-") {
			t.Fatal(lineWith(text, "MRN-"))
		}
		if runtime.GOOS != "windows" {
			if s := left(); s != "" {
				t.Errorf("round %d: still in the file: %s", i, s)
			}
		}
		if i == 2 {
			break
		}
		setHide(t, hide.Path(), "/other/*")
		if st, err := e.Load(ctx); err != nil || st.HideProblem != "" {
			t.Fatalf("shown: %+v %v", st, err)
		}
		if err := e.exec(ctx, "CHECKPOINT"); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && left() == "" {
			t.Fatal("the test can't see them in the file")
		}
	}
	e.Close()
	if s := left(); s != "" {
		t.Errorf("in the file once it is closed: %s", s)
	}

	// An earlier version left some there: it goes at the next start, which
	// reads no log again for it.
	again := func(before ...string) {
		t.Helper()
		e, err := Open(Options{Source: dir, DBPath: db, Hide: hide, RollupRows: 1})
		if err != nil {
			t.Fatal(err)
		}
		if st, err := e.Load(ctx); err != nil || st.HideProblem != "" || st.FilesLoadedNow != 0 || st.Rows != 2400 {
			t.Errorf("a later start: %+v %v", st, err)
		}
		if got := e.meta(ctx, hideCleared); got != hideClearedAll {
			t.Errorf("a later start: cleared %q", got)
		}
		if err := e.exec(ctx, before...); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
	}
	again("CREATE TABLE left_over (a INTEGER)", "COMMENT ON TABLE left_over IS 'MRN-4471'", "CHECKPOINT", "DROP TABLE left_over",
		"DELETE FROM "+metaTable+" WHERE key = '"+hideCleared+"'", "CHECKPOINT")
	if left() == "" {
		t.Fatal("the test can't leave any in the file")
	}
	again()
	if s := left(); s != "" {
		t.Errorf("what an earlier version left is still there: %s", s)
	}
}

// Tables local-athena didn't make stay, and SQL from the page can't read
// them.
func TestHideOthersTables(t *testing.T) {
	ctx := context.Background()
	dir, db := t.TempDir(), filepath.Join(t.TempDir(), "c.duckdb")
	hideLog(t, filepath.Join(dir, "a.log.gz"), 5)
	e := load(t, Options{Source: dir, DBPath: db})
	if err := e.exec(ctx, "CREATE TABLE mine AS SELECT request_url FROM alb_logs"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	hide := hideFile(t, nil, "/patients/*")
	for i, want := range []int{1, 0} {
		e = load(t, Options{Source: dir, DBPath: db, Hide: hide})
		if st := e.Stats(); st.FilesLoadedNow != want || st.HideProblem != "" {
			t.Errorf("start %d: %+v", i, st)
		}
		if got := fmt.Sprint(one(t, e, "SELECT count(*) FROM mine")); got != "[10]" {
			t.Errorf("start %d: the table made in SQL has %s rows", i, got)
		}
		if _, err := e.QueryReadOnly(ctx, "SELECT 1", 1, ""); !errors.Is(err, ErrNotAllowed) || !strings.Contains(err.Error(), "mine") {
			t.Errorf("start %d: SQL from the page: %v", i, err)
		}
		if i == 1 {
			if err := e.exec(ctx, "DROP TABLE mine"); err != nil {
				t.Fatal(err)
			}
		}
		e.Close()
	}
	e = load(t, Options{Source: dir, DBPath: db, Hide: hide})
	if _, err := e.QueryReadOnly(ctx, "SELECT 1", 1, ""); err != nil || e.Stats().FilesLoadedNow != 1 {
		t.Errorf("with the table gone: %v, %+v", err, e.Stats())
	}
}

// SQL from the page can't read the log files while paths are hidden.
func TestHideSQLFence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 60, Seed: 3, FilesPerDay: 1, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(dir, "raw.csv")
	if err := os.WriteFile(raw, []byte("a,b\n/patients/"+hideMark+",1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*")})
	plain := load(t, Options{Source: dir})
	for _, e := range []*Engine{e, plain} {
		if err := e.Sandbox(ctx); err != nil {
			t.Fatal(err)
		}
	}
	q := "'" + raw + "'"
	for _, s := range []string{
		"SELECT * FROM read_csv(" + q + ")", "SELECT * FROM read_text(" + q + ")", "SELECT * FROM sniff_csv(" + q + ")",
		"SELECT * FROM " + q, "FROM " + q, `SELECT * FROM "` + raw + `"`, "SELECT (SELECT max(a) FROM " + q + ")",
		"WITH x AS (FROM " + q + ") SELECT * FROM x", "DESCRIBE " + q, "SUMMARIZE " + q, "SUMMARIZE FROM " + q,
		"SELECT 1 WHERE EXISTS (FROM read_csv(" + q + "))", "SELECT * FROM (VALUES (1)) v(x), LATERAL (SELECT * FROM " + q + ")",
		"SELECT * FROM histogram_values(" + q + ", a)", "FROM histogram(" + q + ", a)", "SELECT * FROM query_table(" + q + ")",
		"SELECT * FROM query('FROM " + raw + "')", "PIVOT (FROM " + q + ") ON a USING sum(b)", "UNPIVOT (FROM " + q + ") ON a",
		"SHOW TABLES FROM " + q, "SELECT * FROM glob('" + dir + "/*')", "EXPLAIN ANALYZE FROM " + q,
	} {
		res, err := e.QueryReadOnly(ctx, s, 10, "")
		if err == nil {
			t.Errorf("%s ran: %v", s, res.Rows)
		} else if strings.Contains(err.Error(), hideMark) {
			t.Errorf("%s: the error says %v", s, err)
		}
	}
	if _, err := plain.QueryReadOnly(ctx, "FROM "+q, 10, ""); err != nil {
		t.Errorf("with nothing hidden: %v", err)
	}
	for _, s := range e.Samples() {
		if _, err := e.QueryReadOnly(ctx, s.SQL, 10, ""); err != nil {
			t.Errorf("the sample %q can't run while paths are hidden: %v", s.Name, err)
		}
	}
	for _, s := range []string{"SHOW TABLES", "DESCRIBE alb_logs", "SUMMARIZE alb_logs", "SELECT * FROM main.alb_logs", "SELECT 'a.csv' AS x FROM range(3)"} {
		if _, err := e.QueryReadOnly(ctx, s, 10, ""); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// The parts of the dashboard that name paths or send requests again leave
// the hidden ones out.
func TestHideNewPathsCurlReplay(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var lines []string
	add := func(min int, id, p string) {
		l := strings.Replace(lineFull, "https://www.example.com:443/?a=1&b=x%20y", "https://www.example.com:443"+p, 1)
		l = strings.Replace(l, "Root=1-58337281-1d84f3d73c47ec4e58577259", "Root=1-58337281-"+id, 1)
		lines = append(lines, strings.Replace(l, "2018-07-02T22:23:00.186641Z", at.Add(time.Duration(min)*time.Minute).Format("2006-01-02T15:04:05.000000Z"), 1))
	}
	for i := range 60 {
		add(i, fmt.Sprintf("%024x", i), "/health")
	}
	add(55, "aaaaaaaaaaaaaaaaaaaaaaaa", "/patients/"+hideMark)
	add(56, "bbbbbbbbbbbbbbbbbbbbbbbb", "/brand-new")
	add(57, "cccccccccccccccccccccccc", "/odd?{hidden}")
	writeGz(t, filepath.Join(dir, "a.log.gz"), lines...)
	e := load(t, Options{Source: dir, Hide: hideFile(t, nil, "/patients/*")})
	list, err := e.newPathsIn(ctx, e.tableNamed(""), at.Add(50*time.Minute), at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range list {
		got = append(got, p.path)
	}
	slices.Sort(got)
	if fmt.Sprint(got) != "[/brand-new /odd]" {
		t.Errorf("new paths: %v", got)
	}
	if _, err := e.Curl(ctx, TraceRequest{ID: "Root=1-58337281-aaaaaaaaaaaaaaaaaaaaaaaa"}); !errors.Is(err, ErrHidden) {
		t.Errorf("curl of a hidden path: %v", err)
	}
	if c, err := e.Curl(ctx, TraceRequest{ID: "Root=1-58337281-bbbbbbbbbbbbbbbbbbbbbbbb"}); err != nil || !strings.Contains(c.Command, "/brand-new") {
		t.Errorf("curl of a path that isn't: %+v %v", c, err)
	}
	tr, err := e.Trace(ctx, TraceRequest{ID: "Root=1-58337281-aaaaaaaaaaaaaaaaaaaaaaaa"})
	if err != nil || tr.Curl != nil {
		t.Errorf("trace of a hidden path: %+v %v", tr, err)
	}
	r, err := e.Replay(ctx, ReplayRequest{DashboardRequest: DashboardRequest{Last: 7200}, Base: "https://staging.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.Script, hidepaths.Hidden) || !strings.Contains(fmt.Sprint(r.Notes), "is hidden (--hide-paths)") || r.Requests != 61 {
		t.Errorf("replay: %d requests, %v", r.Requests, r.Notes)
	}
	d, err := e.SuggestRoutes(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d.Text, "patients") {
		t.Errorf("routes drafted from hidden paths:\n%s", d.Text)
	}
}

// TestHideRuleRoutes: a rule or objective for one path is written for a
// hidden one as it reads, and one whose path gets hidden while local-athena
// runs says so rather than find no requests and nothing wrong.
func TestHideRuleRoutes(t *testing.T) {
	ctx := context.Background()
	rule := func(s string) AlertRule {
		t.Helper()
		r, err := ParseAlertRule(s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	slo, err := ParseSLO("/patients/{hidden} availability=99%")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := routes.Parse([]byte("/patients/{id}\n/patients/{id}/notes\n/health\n"))
	if err != nil {
		t.Fatal(err)
	}
	plain, withRoutes := hideFile(t, nil, "/patients/*"), hideFile(t, rs, "/patients/*")
	for _, c := range []struct {
		route string
		rs    *routes.Set
		hide  *hidepaths.File
		want  string // in the error; "" for none
	}{
		{"/patients/{hidden}", nil, plain, ""},
		{"/health", nil, plain, ""},
		{"/patients/{n}", nil, plain, "/patients/{hidden}; write that"},
		{"/patients/jane", nil, plain, "/patients/{hidden}; write that"},
		{"/health/{hidden}", nil, plain, "nothing is hidden"},
		{"/patients/{hidden}", nil, nil, "nothing is hidden"},
		// Routes group the hidden paths as they do the others.
		{"/patients/{id}", rs, withRoutes, ""},
		{"/patients/{hidden}", rs, withRoutes, "/patients/{id}; write that"},
		{"/patients/{id}/notes", rs, withRoutes, "/patients/{id}; write that"},
		{"/patients/{id}/notes", rs, hideFile(t, rs, "strict"), ""},
		{"/other", rs, hideFile(t, rs, "strict"), "/{hidden}; write that"},
	} {
		var hide *hidepaths.Rules
		if c.hide != nil {
			hide = c.hide.Rules()
		}
		err := checkRuleRoute(c.route, c.rs, hide)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.route, err, c.want)
		}
	}

	dir := t.TempDir()
	hideLog(t, filepath.Join(dir, "a.log.gz"), 200)
	if e, err := Open(Options{Source: dir, Hide: plain, Alerts: []AlertRule{rule("/patients/{n} 5xx>1%")}}); err == nil {
		e.Close()
		t.Error("a rule on a path that is hidden was taken")
	}
	e := load(t, Options{Source: dir, Hide: plain, Alerts: []AlertRule{rule("/patients/{hidden} requests>10/5m")}, SLOs: []SLO{slo}})
	if a := e.Alerts(); len(a) != 1 || !a[0].Firing || a[0].Error != "" {
		t.Errorf("a rule on the hidden path: %+v", a)
	}
	if s, err := e.SLOs(ctx, ""); err != nil || len(s) != 1 || s[0].Requests != 200 {
		t.Errorf("an objective on the hidden path: %+v %v", s, err)
	}

	hide := hideFile(t, nil, "# nothing yet")
	e = load(t, Options{Source: dir, Hide: hide, Alerts: []AlertRule{rule("/health requests>10/5m")}})
	if a := e.Alerts(); len(a) != 1 || !a[0].Firing {
		t.Fatalf("alerts: %+v", a)
	}
	if _, err := hide.Add("/health"); err != nil {
		t.Fatal(err)
	}
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.HideProblem, `"/health requests>10" isn't checked any more`) || !strings.Contains(st.HideProblem, "/{hidden}; write that") {
		t.Errorf("problem: %q", st.HideProblem)
	}
	if a := e.Alerts(); len(a) != 1 || !strings.Contains(a[0].Error, "is hidden") {
		t.Errorf("alerts: %+v", a)
	}
}
