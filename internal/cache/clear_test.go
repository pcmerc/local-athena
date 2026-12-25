package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/filelock"
)

// clearable is a cache with some of everything in it.
func clearable(t *testing.T) (dir string, j func(...string) string) {
	t.Helper()
	dir = t.TempDir()
	j = func(p ...string) string { return filepath.Join(append([]string{dir}, p...)...) }
	now := time.Now()
	for _, f := range []string{
		"db/a.duckdb", "db/a.duckdb.wal", "db/a.duckdb.tmp/spill", "db/b.enc.duckdb",
		"db/gone.duckdb.wal", "db/gone.duckdb.tmp/x", "db/.copy-1/a.duckdb", "db/notes.txt",
		"downloads/a/s3/bucket/x/1.gz", "downloads/a/" + Marker, "downloads/a/" + filelock.Name,
		"downloads/db-0123456789abcdef/s3/bucket/x/1.gz",
		"s3/bucket/logs/1/a.gz", "s3/bucket/logs/1/" + Marker, "s3/bucket/logs/10/a.gz", "s3/bucket/" + Marker, "s3/other/logs/1/a.gz",
		"cloudwatch/1/us-east-1/~2Fapp/x.gz", "cloudwatch/1/us-east-1/~2Fapp/.state.json", "cloudwatch/1/us-west-2/~2Fapp/x.gz", "cloudwatch/2/us-east-1/other/x.gz",
		"cloudwatch-enc/1/us-east-1/~2Fapp/x.sealed",
		"geoip/db.mmdb", "events/a.json", "reports/r.html", "redact.key", ".history",
	} {
		write(t, j(filepath.FromSlash(f)), 10, now)
	}
	return dir, j
}

func told(list []Cleared) string {
	var out []string
	for _, c := range list {
		s := fmt.Sprintf("%s %s %d", c.Kind, c.Name, c.Bytes)
		if c.InUse {
			s += " in use"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// left are the files in dir, other than markers and locks.
func left(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != Marker && d.Name() != filelock.Name {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, " ")
}

func TestClear(t *testing.T) {
	named := func(want string) func(string) bool { return func(s string) bool { return s == want } }
	for name, c := range map[string]struct {
		o    ClearOptions
		gone string // what is told
		left string
	}{
		"a database": {ClearOptions{Databases: []string{"a.duckdb"}},
			"database a.duckdb 30\ndownloads for a 10", ""},
		"a prefix":                   {ClearOptions{S3: []string{"bucket/logs/1/"}}, "s3 s3://bucket/logs/1/ 10", ""},
		"a prefix that is no folder": {ClearOptions{S3: []string{"bucket/logs/1"}}, "s3 s3://bucket/logs/1 20", ""},
		"a log group":                {ClearOptions{Groups: []GroupMatch{{Folder: named("~2Fapp")}}}, "cloudwatch cloudwatch:/app (1, us-east-1) 20\ncloudwatch cloudwatch:/app (1, us-east-1, encrypted) 10\ncloudwatch cloudwatch:/app (1, us-west-2) 10", ""},
		"in one region":              {ClearOptions{Groups: []GroupMatch{{Region: "us-west-2", Folder: named("~2Fapp")}}}, "cloudwatch cloudwatch:/app (1, us-west-2) 10", ""},
		"what is plain": {ClearOptions{All: true, Plain: true}, `cloudwatch cloudwatch:/app (1, us-east-1) 20
cloudwatch cloudwatch:/app (1, us-west-2) 10
cloudwatch cloudwatch:other (2, us-east-1) 10
database a.duckdb 30
downloads for a 10
downloads for db-0123456789abcdef 10
s3 s3://bucket/ 10
s3 s3://bucket/logs/1/ 10
s3 s3://other/ 10`, ".history cloudwatch-enc/1/us-east-1/~2Fapp/x.sealed db/.copy-1/a.duckdb db/b.enc.duckdb db/gone.duckdb.tmp/x db/gone.duckdb.wal db/notes.txt events/a.json geoip/db.mmdb redact.key reports/r.html"},
		"plain of a log group": {ClearOptions{Databases: []string{"b.enc.duckdb"}, Plain: true, Groups: []GroupMatch{{Region: "us-east-1", Folder: named("~2Fapp")}}}, "cloudwatch cloudwatch:/app (1, us-east-1) 20", ""},
		"nothing":              {ClearOptions{Databases: []string{"c.duckdb", "../redact.key", "notes.txt"}, S3: []string{"buck/", "../db/"}}, "", ""},
		"all": {ClearOptions{All: true}, `cloudwatch cloudwatch:/app (1, us-east-1) 20
cloudwatch cloudwatch:/app (1, us-east-1, encrypted) 10
cloudwatch cloudwatch:/app (1, us-west-2) 10
cloudwatch cloudwatch:other (2, us-east-1) 10
database a.duckdb 30
database b.enc.duckdb 10
downloads for a 10
downloads for db-0123456789abcdef 10
s3 s3://bucket/ 10
s3 s3://bucket/logs/1/ 10
s3 s3://other/ 10`, ".history db/notes.txt events/a.json geoip/db.mmdb redact.key reports/r.html"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := clearable(t)
			before := left(t, dir)
			o := c.o
			o.DryRun = true
			if list, err := Clear(dir, o); err != nil || told(list) != c.gone {
				t.Errorf("dry run: %v\n%s\nwant\n%s", err, told(list), c.gone)
			}
			if got := left(t, dir); got != before {
				t.Fatalf("a dry run left %s", got)
			}
			list, err := Clear(dir, c.o)
			if err != nil || told(list) != c.gone {
				t.Errorf("%v\n%s\nwant\n%s", err, told(list), c.gone)
			}
			want := c.left
			if want == "" { // all but what was told
				var stay []string
				for _, f := range strings.Fields(before) {
					abs := filepath.Join(dir, filepath.FromSlash(f))
					if !slices.ContainsFunc(list, func(c Cleared) bool {
						if c.Kind == "s3" {
							return strings.HasPrefix("s3://"+strings.TrimPrefix(f, "s3/"), c.Name)
						}
						return strings.HasPrefix(abs, c.Path)
					}) {
						stay = append(stay, f)
					}
				}
				want = strings.Join(stay, " ")
			}
			if got := left(t, dir); got != want {
				t.Errorf("left\n%s\nwant\n%s", got, want)
			}
			if list, err := Clear(dir, c.o); err != nil || len(list) > 0 {
				t.Errorf("again: %v, %v", list, err)
			}
		})
	}
	if list, err := Clear(filepath.Join(t.TempDir(), "none"), ClearOptions{All: true}); err != nil || len(list) > 0 {
		t.Errorf("no cache folder: %v, %v", list, err)
	}
}

// What is left empty goes too, with the marks that said when it was used.
func TestClearLeavesNoFolders(t *testing.T) {
	dir, j := clearable(t)
	if _, err := Clear(dir, ClearOptions{S3: []string{"bucket/logs/"}, Groups: []GroupMatch{{Folder: func(string) bool { return true }}}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{j("s3", "bucket"), j("cloudwatch", "1"), j("cloudwatch", "2"), j("cloudwatch-enc", "1")} {
		if exists(p) {
			t.Errorf("%s is left", p)
		}
	}
	if !exists(j("s3", "other", "logs", "1", "a.gz")) {
		t.Error("the other bucket's went")
	}
}

// A log group's plain events that a cache decrypt was cut short writing are
// listed, and go with the group and with age.
func TestUnfinished(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for name, remove := range map[string]func(dir string) error{
		"cleared": func(dir string) error {
			_, err := Clear(dir, ClearOptions{Plain: true, Groups: []GroupMatch{{Folder: func(s string) bool { return s == "~2Fapp" }}}})
			return err
		},
		"old": func(dir string) error {
			_, err := Prune(dir, PruneOptions{OlderThan: 30 * 24 * time.Hour, Now: now})
			return err
		},
	} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, sinceFile), 1, now.Add(-100*24*time.Hour))
		at := filepath.Join(dir, "cloudwatch", "1", "us-east-1", Unfinished+"~2Fapp")
		write(t, filepath.Join(at, "2026", "a.gz"), 10, now)
		other := filepath.Join(dir, "cloudwatch", "1", "us-east-1", ".other")
		write(t, filepath.Join(other, "a.gz"), 10, now)
		if err := os.Chtimes(at, now.Add(-40*24*time.Hour), now.Add(-40*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		list, err := List(dir)
		if want := "cloudwatch:/app (1, us-east-1, left by a cache decrypt that was cut short)"; err != nil || len(list) != 1 || list[0].Name != want || list[0].Bytes != 10 {
			t.Errorf("%+v, %v", list, err)
		}
		if err := remove(dir); err != nil || exists(at) || !exists(other) {
			t.Errorf("%s: %v, it is there: %v, the other: %v", name, err, exists(at), exists(other))
		}
	}
}

// What another local-athena reads stays.
func TestClearInUse(t *testing.T) {
	dir, j := clearable(t)
	for _, d := range []string{j("s3"), j("downloads", "db-0123456789abcdef")} {
		l, err := filelock.Use(d, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}
	for _, dry := range []bool{true, false} {
		list, err := Clear(dir, ClearOptions{All: true, DryRun: dry})
		if err != nil {
			t.Fatal(err)
		}
		var used []string
		for _, c := range list {
			if c.InUse {
				used = append(used, c.Name)
			}
		}
		slices.Sort(used)
		if got := strings.Join(used, " "); got != "for db-0123456789abcdef s3://bucket/ s3://bucket/logs/1/ s3://other/" {
			t.Errorf("dry %v: in use %q", dry, got)
		}
	}
	if got := left(t, dir); !strings.Contains(got, "s3/bucket/logs/1/a.gz") || !strings.Contains(got, "downloads/db-0123456789abcdef/s3/bucket/x/1.gz") || strings.Contains(got, "a.duckdb") || strings.Contains(got, "cloudwatch") {
		t.Errorf("left %s", got)
	}
}

// Links are not followed, and a cache folder others can change is refused.
func TestClearLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a privilege there, and there are no modes")
	}
	dir, j := clearable(t)
	mine := filepath.Join(t.TempDir(), "mine")
	write(t, filepath.Join(mine, "letter.gz"), 1, time.Now())
	for _, at := range []string{j("s3", "bucket", "logs", "1", "link"), j("cloudwatch", "1", "us-east-1", "link"), j("downloads", "link"), j("db", ".copy-link")} {
		if err := os.Symlink(mine, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(mine, "letter.gz"), j("db", "link.duckdb")); err != nil {
		t.Fatal(err)
	}
	if _, err := Clear(dir, ClearOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(mine, "letter.gz")) {
		t.Fatal("what a link led to is gone")
	}
	dir, j = clearable(t)
	if err := os.Chmod(j("s3"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Clear(dir, ClearOptions{All: true}); err == nil || !exists(j("db", "a.duckdb")) {
		t.Errorf("a folder others can change: %v", err)
	}
}

func TestLogGroupPlaces(t *testing.T) {
	dir, j := clearable(t)
	write(t, j("downloads", "a", "cloudwatch", "3", "eu-west-1", "g", ".state.json"), 1, time.Now())
	got, err := LogGroupPlaces(dir)
	if err != nil || strings.Join(got, " ") != "1/us-east-1 1/us-west-2 2/us-east-1 3/eu-west-1" {
		t.Errorf("%q, %v", got, err)
	}
}
