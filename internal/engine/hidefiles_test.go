package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/redact"
	"github.com/pcmerc/local-athena/internal/sample"
)

// plant puts path in place of /api/ in the logs of every format in dir, and
// is how many files it is in.
func plant(t *testing.T, dir, path string) int {
	t.Helper()
	planted := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		zipped := strings.HasSuffix(p, ".gz")
		if zipped {
			zr, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return err
			}
			if b, err = io.ReadAll(zr); err != nil {
				return err
			}
		}
		n := bytes.ReplaceAll(b, []byte("/api/"), []byte(path))
		if bytes.Equal(n, b) {
			return nil
		}
		planted++
		if zipped {
			var z bytes.Buffer
			zw := gzip.NewWriter(&z)
			if _, err := zw.Write(n); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			n = z.Bytes()
		}
		return os.WriteFile(p, n, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return planted
}

// With files, the names of uploaded files are in no column of any table of
// any format; without, the search finds them, and a redacted copy of each
// column that can be shared hasn't them either.
func TestHideFilesEveryFormat(t *testing.T) {
	everyFormat(t, "files", "/clinics/Documents/Zelda_Quimby%20Log%2012_17-24.pdf/", "/clinics/Documents/{hidden}.pdf/", "Quimby", "Zelda", "12_17-24")
}

// The same for names, and people's names as folders and in a query string.
func TestHideNamesEveryFormat(t *testing.T) {
	everyFormat(t, "names", "/clinics/Zelda_Quimby/quimby-zelda/ZELDA%5EQUIMBY/", "/clinics/{hidden}/{hidden}/{hidden}/", "quimby", "zelda")
}

// everyFormat plants path in logs of every format, to be found, hidden with
// line and redacted: none of what is secret in it is left, in any case.
func everyFormat(t *testing.T, line, path, shown string, secret ...string) {
	has := func(s string) string {
		s = strings.ToLower(s)
		for _, x := range secret {
			if strings.Contains(s, strings.ToLower(x)) {
				return x
			}
		}
		return ""
	}
	dir := t.TempDir()
	if _, err := sample.Write(dir, sample.Options{Days: 1, Rows: 120, Seed: 5, FilesPerDay: 1, Format: "all"}); err != nil {
		t.Fatal(err)
	}
	if n := plant(t, dir, path); n < 10 {
		t.Fatalf("planted in %d files", n)
	}
	for name, o := range map[string]Options{
		"cache": {DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: 1},
		"lazy":  {Lazy: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o.Source, o.Hide = dir, hideFile(t, nil, line)
			e := load(t, o)
			// Without the columns that have what someone set up.
			cols, _ := columnText(t, e)
			var b strings.Builder
			for at, vs := range cols {
				for _, v := range vs {
					b.WriteString(at + "\t" + v + "\n")
				}
			}
			all := b.String()
			if s := has(all); s != "" {
				t.Errorf("%s is in %.400s", s, lineWith(strings.ToLower(all)+"\n", strings.ToLower(s)))
			}
			if !strings.Contains(all, shown) {
				t.Error("no path is left to see")
			}
		})
	}
	t.Run("found and redacted", func(t *testing.T) {
		t.Parallel()
		e := load(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: -1})
		r, err := e.FindHide(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		if f := findLine(t, r, line); !f.Sure || f.Rows == 0 || len(f.Columns) < 10 {
			t.Errorf("found %+v", f)
		}
		rd, seen := redact.New([]byte("k")), 0
		for _, l := range strings.Split(allText(t, e), "\n") {
			at, v, _ := strings.Cut(l, "\t")
			if has(v) == "" {
				continue
			}
			seen++
			_, col, _ := strings.Cut(at, ".")
			if got := rd.Value(redact.ColumnRole(col), v); has(got) != "" {
				t.Fatalf("%s redacted is %.400s", at, got)
			}
		}
		if seen == 0 {
			t.Error("nothing to redact")
		}
	})
}

// A request line with spaces in its path is cut up in different ways by the
// logs' formats: no piece of the name is left in any column.
func TestHideFilesSpaces(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const p = "/clinics/Documents/Zelda Quimby EEG.pdf"
	write("access.log", `203.0.113.7 - - [02/Dec/2024:10:10:10 +0000] "GET `+p+` HTTP/1.1" 400 12 "https://x.example`+p+`" "curl/8"`+"\n")
	write("proxy.log", `[2024-12-02T10:10:10.000Z] "GET `+p+` HTTP/1.1" 400 - 0 12 5 4 "203.0.113.7" "curl/8" "9f0c1d2e-aaaa-4bbb-8ccc-0123456789ab" "x.example" "10.0.0.9:8080"`+"\n")
	write("elb.log", `2024-12-02T10:10:10.000000Z my-lb 203.0.113.7:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 0 29 "GET http://x.example:80`+p+` HTTP/1.1" "curl/8" - -`+"\n")
	write("broken.log", `203.0.113.8 - - [02/Dec/2024:10:10:11 +0000] "GET /clinics/Documents/Zelda Quimby" 400 12 "-" "curl/8"`+"\n")
	write("alb.log", strings.Replace(lineFull, "https://www.example.com:443/?a=1&b=x%20y", "https://www.example.com:443"+p, 1)+"\n")
	e := load(t, Options{Source: dir, DBPath: filepath.Join(t.TempDir(), "c.duckdb"), RollupRows: -1, Hide: hideFile(t, nil, "files")})
	if n := len(e.Stats().Tables); n < 4 {
		t.Errorf("only %d of the logs were read: %+v", n, e.Stats().Tables)
	}
	all := allText(t, e)
	for _, s := range []string{"Quimby", "Zelda", "EEG"} {
		if strings.Contains(all, s) {
			t.Errorf("%s is in %.400s", s, lineWith(all+"\n", s))
		}
	}
}
