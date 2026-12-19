package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/alb"
)

// severalSources writes three sources: two folders that end in the same
// name, and one as an S3 sync leaves it, with a day picked by NamePrefix.
func severalSources(t *testing.T) (base string, srcs []Source) {
	t.Helper()
	base = t.TempDir()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	lines := func(n, status int) []string {
		var l []string
		for i := 0; i < n; i++ {
			l = append(l, albLine(at.Add(time.Duration(i)*time.Minute), status, "10.0.0.1:80", "/x", 0.01))
		}
		return l
	}
	writePlain(t, filepath.Join(base, "east", "logs", "2026/12/10/a.log"), lines(3, 200)...)
	writePlain(t, filepath.Join(base, "west", "logs", "2026/12/10/a.log"), lines(5, 502)...)
	s3 := filepath.Join(base, "cache", "s3", "bucket", "AWSLogs")
	writePlain(t, filepath.Join(s3, "2026/12/10/b.log"), lines(7, 200)...)
	writePlain(t, filepath.Join(s3, "2026/12/11/c.log"), lines(100, 200)...) // left out by NamePrefix
	return base, []Source{
		{Path: filepath.Join(base, "east", "logs")},
		{Path: filepath.Join(base, "west", "logs")},
		{Path: s3, Label: "s3://bucket/AWSLogs/", NamePrefix: "2026/12/10"},
	}
}

func TestSeveralSources(t *testing.T) {
	ctx := context.Background()
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprint("lazy=", lazy), func(t *testing.T) {
			base, srcs := severalSources(t)
			o := Options{Sources: srcs, Lazy: lazy}
			if !lazy {
				o.DBPath = filepath.Join(base, "c.duckdb")
			}
			e := open(t, o)
			st, err := e.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.FilesTotal != 3 || st.Rows != 15 || len(st.Tables) != 1 || st.Tables[0].Table != "alb_logs" {
				t.Fatalf("%+v", st)
			}
			wantNames := []SourceInfo{
				{Name: "east/logs", Label: filepath.ToSlash(srcs[0].Path)},
				{Name: "west/logs", Label: filepath.ToSlash(srcs[1].Path)},
				{Name: "s3://bucket/AWSLogs", Label: "s3://bucket/AWSLogs"},
			}
			if got := e.Info().Sources; !reflect.DeepEqual(got, wantNames) {
				t.Fatalf("sources %+v, want %+v", got, wantNames)
			}

			r, err := e.Query(ctx, "SELECT log_source(source_file) AS s, count(*) AS n, min(source_file) AS f FROM alb_logs GROUP BY 1 ORDER BY 1", 10, "")
			if err != nil {
				t.Fatal(err)
			}
			got := fmt.Sprint(r.Rows)
			want := fmt.Sprintf("[[east/logs 3 %s/2026/12/10/a.log] [s3://bucket/AWSLogs 7 s3://bucket/AWSLogs/2026/12/10/b.log] [west/logs 5 %s/2026/12/10/a.log]]",
				filepath.ToSlash(srcs[0].Path), filepath.ToSlash(srcs[1].Path))
			if got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}

			// The dashboard covers them all, or the one picked.
			req := DashboardRequest{From: "2026-12-10T10:00:00Z", To: "2026-12-10T11:00:00Z"}
			d, err := e.Dashboard(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if n := col(t, d.Panels["totals"].Result, 0, "requests"); n != "15" {
				t.Fatalf("all sources: %s requests", n)
			}
			if c := d.Panels["changes"]; c == nil || c.Result == nil || !strings.Contains(c.SQL, "log_source(source_file)") {
				t.Errorf("what changed does not look at sources: %+v", c)
			}
			req.Filter.Source = "west/logs"
			if d, err = e.Dashboard(ctx, req); err != nil {
				t.Fatal(err)
			}
			if n := col(t, d.Panels["totals"].Result, 0, "requests"); n != "5" {
				t.Fatalf("west only: %s requests", n)
			}
			req.Filter.Source = "nowhere"
			if _, err := e.Dashboard(ctx, req); err == nil || !strings.Contains(err.Error(), "east/logs") {
				t.Fatalf("an unknown source: %v", err)
			}

			found := false
			for _, s := range e.Samples() {
				found = found || s.Name == "Rows per source"
			}
			if !found {
				t.Error("no Rows per source sample")
			}

			// The sandbox lets SQL read every source and nothing beside them.
			if err := e.Sandbox(ctx); err != nil {
				t.Fatal(err)
			}
			for _, s := range srcs {
				f := filepath.Join(s.Path, "2026/12/10")
				ents, _ := os.ReadDir(f)
				q := "SELECT count(*) FROM read_text(" + alb.SQLString(filepath.Join(f, ents[0].Name())) + ")"
				if _, err := e.Query(ctx, q, 10, ""); err != nil {
					t.Errorf("reading %s in the sandbox: %v", f, err)
				}
			}
			secret := filepath.Join(base, "east", "secret.txt")
			if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Query(ctx, "SELECT * FROM read_text("+alb.SQLString(secret)+")", 10, ""); err == nil {
				t.Error("the sandbox let a file beside the sources be read")
			}
		})
	}
}

func TestSeveralSourcesCacheAndExport(t *testing.T) {
	ctx := context.Background()
	base, srcs := severalSources(t)
	o := Options{Sources: srcs, DBPath: filepath.Join(base, "c.duckdb")}
	e := open(t, o)
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	// A file gone from one source leaves the others' rows as they were.
	if err := os.Remove(filepath.Join(srcs[1].Path, "2026/12/10/a.log")); err != nil {
		t.Fatal(err)
	}
	st, err := e.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.FilesRemoved != 1 || st.FilesLoadedNow != 0 || st.Rows != 10 {
		t.Fatalf("%+v", st)
	}

	for _, s := range srcs {
		if _, err := e.ExportParquet(ctx, ExportOptions{Dir: filepath.Join(s.Path, "out")}); err == nil || !strings.Contains(err.Error(), "inside the logs folder") {
			t.Fatalf("an export into %s: %v", s.Path, err)
		}
	}
	out := filepath.Join(base, "parquet")
	if _, err := e.ExportParquet(ctx, ExportOptions{Dir: out}); err != nil {
		t.Fatal(err)
	}
	// Local folders become the sources' short names; S3 keeps its URI.
	r, err := e.Query(ctx, "SELECT DISTINCT source_file FROM read_parquet("+quoted(filepath.Join(out, "alb_logs", "*", "*.parquet"))+") ORDER BY 1", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(r.Rows); got != "[[east/logs/2026/12/10/a.log] [s3://bucket/AWSLogs/2026/12/10/b.log]]" {
		t.Fatalf("exported source_file: %s", got)
	}
}

func TestSourcesChecked(t *testing.T) {
	base := t.TempDir()
	logs := filepath.Join(base, "logs")
	writePlain(t, filepath.Join(logs, "sub", "a.log"), albLine(time.Now(), 200, "10.0.0.1:80", "/", 0.01))
	writePlain(t, filepath.Join(logs, "sub", "b.log"), albLine(time.Now(), 200, "10.0.0.1:80", "/", 0.01))

	for _, bad := range [][]Source{
		{{Path: logs}, {Path: filepath.Join(logs, "sub")}},          // one inside the other
		{{Path: filepath.Join(logs, "sub", "a.log")}, {Path: logs}}, // a file inside a folder
		{{Path: logs, Label: "s3://a/x"}, {Path: logs, Label: "s3://b/y"}},
		{{Path: filepath.Join(base, "missing")}},
		{{Path: ""}},
	} {
		if _, err := Open(Options{Sources: bad}); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if err := os.Symlink(logs, filepath.Join(base, "link")); err == nil {
		if _, err := Open(Options{Sources: []Source{{Path: filepath.Join(base, "link", "sub")}, {Path: logs}}}); err == nil {
			t.Error("a folder inside another by a link was taken")
		}
	}

	// One folder twice, as two days of one S3 prefix: read once, both days.
	e := open(t, Options{Sources: []Source{
		{Path: logs, Label: "s3://b/p", NamePrefix: "sub/a"},
		{Path: logs, Label: "s3://b/p", NamePrefix: "sub/b"},
	}})
	st, err := e.Load(context.Background())
	if err != nil || st.FilesTotal != 2 || len(e.SourceList()) != 1 {
		t.Fatalf("%v %+v %+v", err, st, e.SourceList())
	}

	// Two files side by side are one source.
	e = open(t, Options{Sources: []Source{{Path: filepath.Join(logs, "sub", "a.log")}, {Path: filepath.Join(logs, "sub", "b.log")}}})
	if st, err := e.Load(context.Background()); err != nil || st.FilesTotal != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	if l := e.SourceList(); len(l) != 1 || l[0].Name != "sub" {
		t.Fatalf("%+v", l)
	}
}

func TestNameSources(t *testing.T) {
	mk := func(roots ...string) []*source {
		var l []*source
		for _, r := range roots {
			l = append(l, &source{root: r, label: r})
		}
		return l
	}
	for _, c := range []struct {
		roots []string
		want  []string
	}{
		{[]string{"/a/logs"}, []string{"logs"}},
		{[]string{"/a/alb", "/a/waf"}, []string{"alb", "waf"}},
		{[]string{"/x/a/logs", "/y/a/logs", "/z/logs"}, []string{"x/a/logs", "y/a/logs", "z/logs"}},
		{[]string{"", "/logs"}, []string{"/", "logs"}},
	} {
		l := mk(c.roots...)
		nameSources(l)
		var got []string
		for _, s := range l {
			got = append(got, s.name)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v, want %v", c.roots, got, c.want)
		}
	}
	l := []*source{{root: "/c", label: "s3://b/x"}, {root: "/d", label: "/d"}}
	nameSources(l)
	if l[0].name != "s3://b/x" || l[1].name != "d" {
		t.Errorf("%s, %s", l[0].name, l[1].name)
	}
}
