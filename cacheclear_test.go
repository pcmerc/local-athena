package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/cache"
)

func cached(t *testing.T, dir string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWhatToClear(t *testing.T) {
	dir, logs := t.TempDir(), t.TempDir()
	web := filepath.Join(logs, "web")
	db := func(srcs ...string) string { return filepath.Base(defaultDBPath(dir, srcs...)) }
	enc := func(srcs ...string) string { return strings.TrimSuffix(db(srcs...), ".duckdb") + ".enc.duckdb" }
	group := func(place, name string) string { return "cloudwatch://" + place + "/" + name }
	const bucket = "s3://logs/AWSLogs/"
	east, west := "111111111111/us-east-1", "222222222222/us-west-2"
	for _, name := range []string{db(web), enc(web), db(bucket), db(web, bucket),
		db(group(east, "/app")), db(group(west, "/app")), enc(group(east, "/aws/lambda/*")),
		db(web, group(east, "/app"), group(west, "/web")), db(group(east, "/app"), group(east, "/web"))} {
		cached(t, dir, "db/"+name)
	}
	cached(t, dir, "s3/logs/AWSLogs/1/a.gz", "s3/logs/other/a.gz", "cloudwatch/"+east+"/~2Fapp/a.gz",
		"cloudwatch-enc/"+east+"/~2Faws~2Flambda~2Fpay/a", "downloads/x/cloudwatch/"+west+"/~2Fapp/.state.json")

	for in, want := range map[string]string{
		web:                                db(web) + " " + enc(web),
		web + "/":                          db(web) + " " + enc(web),
		bucket:                             db(bucket) + " s3:logs/AWSLogs/",
		bucket + "?profile=prod&label=x":   db(bucket) + " s3:logs/AWSLogs/",
		"s3://logs/oth":                    "s3:logs/oth",
		web + " " + bucket:                 db(web, bucket) + " " + db(web) + " " + enc(web) + " " + db(bucket) + " s3:logs/AWSLogs/",
		"cloudwatch:/app":                  db(group(east, "/app")) + " " + db(group(west, "/app")) + " 1 group",
		"cloudwatch:/app?region=us-west-2": db(group(west, "/app")) + " 1 group",
		"cloudwatch:/aws/lambda/*":         enc(group(east, "/aws/lambda/*")) + " 1 group",
		"cloudwatch:/aws/lam*":             "1 group",
		db(web):                            db(web),
		db(web) + " " + bucket:             db(web) + " " + db(bucket) + " s3:logs/AWSLogs/",
		"cloudwatch:/app cloudwatch:/web":  db(group(east, "/app"), group(east, "/web")) + " " + db(group(east, "/app")) + " " + db(group(west, "/app")) + " 2 groups",
		web + " cloudwatch:/app?profile=a cloudwatch:/web?profile=b": db(web, group(east, "/app"), group(west, "/web")) + " " + db(web) + " " + enc(web) + " " + db(group(east, "/app")) + " " + db(group(west, "/app")) + " 2 groups",
	} {
		o, err := whatToClear(dir, strings.Fields(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		got := o.Databases
		for _, p := range o.S3 {
			got = append(got, "s3:"+p)
		}
		if len(o.Groups) > 0 {
			got = append(got, plural(len(o.Groups), "group"))
		}
		if s := strings.Join(got, " "); s != want || o.All || o.DryRun {
			t.Errorf("%s:\ngot  %s\nwant %s", in, s, want)
		}
	}
	for _, in := range []string{logs, web + "x", "s3://logs/none/", "s3://log/", "cloudwatch:/nope", "cloudwatch:/web", "nope.duckdb", web + " " + logs} {
		if o, err := whatToClear(dir, strings.Fields(in)); err == nil || !strings.Contains(err.Error(), "nothing is cached of") {
			t.Errorf("%s: %+v, %v", in, o, err)
		}
	}
	for _, in := range []string{"s3://logs/../db/", "cloudwatch:", "cloudwatch:/a?x=1"} {
		if _, err := whatToClear(dir, []string{in}); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

func TestClearCache(t *testing.T) {
	dir, logs := t.TempDir(), t.TempDir()
	db := defaultDBPath(dir, logs)
	name := filepath.Base(db)
	there := func(p string) bool { _, err := os.Stat(p); return err == nil }
	cached(t, dir, "db/"+name, "db/other-0123456789.duckdb", "cloudwatch/1/us-east-1/g/a.gz", "redact.key")
	var asked string
	answer := func(yes bool, err error) func(string) (bool, error) {
		return func(q string) (bool, error) { asked = q; return yes, err }
	}
	run := func(all, dry bool, ask func(string) (bool, error), sources ...string) (string, error) {
		asked = ""
		var b strings.Builder
		err := clearCache(&b, dir, sources, cache.ClearOptions{All: all, DryRun: dry}, ask)
		return b.String(), err
	}
	line := "database         10 B  " + name + "\n"
	if out, err := run(false, true, answer(false, errors.New("asked")), logs); err != nil || out != line || !there(db) || asked != "" {
		t.Errorf("dry run: %q, %v", out, err)
	}
	if out, err := run(false, false, answer(false, nil), logs); err != nil || out != line || !there(db) ||
		asked != "The logs are read, downloaded or pulled again when they are next opened.\nRemove 1 entry (10 B)? [y/N] " {
		t.Errorf("no: %q, %q, %v", out, asked, err)
	}
	if _, err := run(false, false, answer(false, errors.New("nobody")), logs); err == nil || !there(db) {
		t.Errorf("nobody to ask: %v", err)
	}
	if _, err := run(false, false, answer(true, nil), logs, logs+"/nope"); err == nil || !there(db) || asked != "" {
		t.Errorf("one that isn't there: %v", err)
	}
	if out, err := run(false, false, answer(true, nil), logs); err != nil || out != line || there(db) || !there(filepath.Join(dir, "db", "other-0123456789.duckdb")) {
		t.Errorf("yes: %q, %v", out, err)
	}
	if _, err := run(true, false, answer(true, nil)); err != nil || !strings.Contains(asked, "that CloudWatch no longer keeps") || there(filepath.Join(dir, "db", "other-0123456789.duckdb")) || !there(filepath.Join(dir, "redact.key")) {
		t.Errorf("all: %q, %v", asked, err)
	}
	if out, err := run(true, false, answer(false, errors.New("asked"))); err != nil || out != "" {
		t.Errorf("nothing left: %q, %v", out, err)
	}

	for in, want := range map[string]bool{"y\n": true, "Yes\n": true, " y ": true, "\n": false, "": false, "n\n": false, "yep\n": false, "\ny\n": false} {
		if got, err := askYes(strings.NewReader(in)); err != nil || got != want {
			t.Errorf("askYes(%q) = %v, %v", in, got, err)
		}
	}
}

// What it removes is said on the command line alone.
func TestClearCacheFlags(t *testing.T) {
	dir := t.TempDir()
	cached(t, dir, "db/a-0123456789.duckdb")
	t.Setenv("LOCAL_ATHENA_CACHE_DIR", dir)
	for _, k := range []string{"ALL", "YES"} {
		t.Setenv("LOCAL_ATHENA_"+k, "true")
	}
	t.Setenv("LOCAL_ATHENA_SOURCES", filepath.Join(dir, "sources.txt"))
	for _, args := range [][]string{{"clear"}, {"clear", "--yes"}, {"clear", "--all", "a-0123456789.duckdb", "--yes"}} {
		if err := runCache(args); err == nil {
			t.Errorf("%q: no error", args)
		}
		if list, err := cache.List(dir); err != nil || len(list) != 1 {
			t.Fatalf("%q: %v, %v", args, list, err)
		}
	}
	file := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(file, []byte("# mine\na-0123456789.duckdb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCache([]string{"clear", "--sources", file, "--yes"}); err != nil {
		t.Error(err)
	}
	if list, err := cache.List(dir); err != nil || len(list) != 0 {
		t.Errorf("%v, %v", list, err)
	}
}
