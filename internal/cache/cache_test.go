package cache

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path string, size int, at time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestPrune(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	dir := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{dir}, p...)...) }

	// Before tracking: everything is old, and gets a fresh start.
	write(t, j("db", "old-1.duckdb"), 100, days(90))
	write(t, j("s3", "bucket", "AWSLogs", "a.log.gz"), 10, days(90))
	if err := Use(dir, "", nil, days(40)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(j("db", "old-1.duckdb")); !fi.ModTime().Equal(days(40)) {
		t.Fatalf("not given a fresh start: %v", fi.ModTime())
	}
	if !exists(j("s3", "bucket", Marker)) || !exists(j(sinceFile)) {
		t.Fatal("no marker for the bucket, or no start file")
	}
	// The fresh start happens once.
	write(t, j("db", "old-2.duckdb"), 100, days(90))
	Use(dir, "", nil, days(39))
	if fi, _ := os.Stat(j("db", "old-2.duckdb")); !fi.ModTime().Equal(days(90)) {
		t.Fatal("a second fresh start")
	}

	write(t, j("db", "old-1.duckdb.wal"), 5, days(40))
	write(t, j("db", "old-1.duckdb.tmp", "spill"), 7, days(40))
	write(t, j("db", "recent.duckdb"), 100, days(50))
	write(t, j("db", "current.duckdb"), 100, days(60))
	if err := Use(dir, j("db", "recent.duckdb"), nil, days(2)); err != nil {
		t.Fatal(err)
	}
	// An old source, and a newer one inside it (a longer prefix).
	outer, inner := j("s3", "bucket", "AWSLogs"), j("s3", "bucket", "AWSLogs", "123", "elb")
	write(t, filepath.Join(outer, "b.log.gz"), 10, days(45))
	write(t, filepath.Join(inner, "2026", "c.log.gz"), 20, days(45))
	Use(dir, "", []string{outer}, days(35))
	Use(dir, "", []string{inner}, days(1))
	// Downloaded just now, in an old source: stays.
	write(t, filepath.Join(outer, "new.log.gz"), 10, now)
	// Things that are not ours to remove.
	for _, p := range [][]string{{"geoip", "dbip-country.mmdb"}, {"events", "x.json"}, {"history"}, {"queries", "q.sql"}, {"db", "notes.txt"}} {
		write(t, j(p...), 1, days(400))
	}
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "keep.log.gz")
		write(t, outside, 1, days(400))
		if err := os.Symlink(filepath.Dir(outside), j("s3", "bucket", "link")); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if !exists(outside) {
				t.Error("a file outside the cache, behind a link, went")
			}
		}()
	}

	if _, err := Prune(dir, PruneOptions{OlderThan: time.Minute, Now: now}); err == nil {
		t.Fatal("an age under an hour was taken")
	}
	list, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Kind+" "+e.Name)
	}
	want := []string{"s3 s3://bucket/AWSLogs/", "s3 s3://bucket/AWSLogs/123/elb/", "database recent.duckdb",
		"database old-1.duckdb", "database current.duckdb", "database old-2.duckdb"}
	if strings.Join(names, "|") != strings.Join(want, "|") {
		t.Fatalf("List:\n%s\nwant\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}

	o := PruneOptions{OlderThan: 30 * 24 * time.Hour, Now: now, Keep: []string{j("db", "current.duckdb")}, DryRun: true}
	dry, err := Prune(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(j("db", "old-1.duckdb")) {
		t.Fatal("a dry run removed something")
	}
	o.DryRun = false
	gone, err := Prune(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != len(dry) {
		t.Errorf("dry run said %d, the real one %d", len(dry), len(gone))
	}
	var got []string
	for _, e := range gone {
		got = append(got, e.Name)
	}
	sort.Strings(got)
	if strings.Join(got, "|") != "old-1.duckdb|old-2.duckdb|s3://bucket/AWSLogs/" {
		t.Errorf("removed %v", got)
	}
	for _, p := range [][]string{{"db", "old-1.duckdb"}, {"db", "old-1.duckdb.wal"}, {"db", "old-1.duckdb.tmp"}, {"db", "old-2.duckdb"},
		{"s3", "bucket", "AWSLogs", "a.log.gz"}, {"s3", "bucket", "AWSLogs", "b.log.gz"}} {
		if exists(j(p...)) {
			t.Errorf("%s is still there", filepath.Join(p...))
		}
	}
	for _, p := range [][]string{{"db", "recent.duckdb"}, {"db", "current.duckdb"}, {"s3", "bucket", "AWSLogs", "new.log.gz"},
		{"s3", "bucket", "AWSLogs", Marker}, {"s3", "bucket", "AWSLogs", "123", "elb", "2026", "c.log.gz"}, {"s3", "bucket", "AWSLogs", "123", "elb", Marker},
		{"geoip", "dbip-country.mmdb"}, {"events", "x.json"}, {"history"}, {"queries", "q.sql"}, {"db", "notes.txt"}, {sinceFile}} {
		if !exists(j(p...)) {
			t.Errorf("%s went", filepath.Join(p...))
		}
	}

	// Everything older than a day, with nothing kept: the empty folders go too.
	os.Remove(j("s3", "bucket", "AWSLogs", "new.log.gz"))
	if _, err := Prune(dir, PruneOptions{OlderThan: 12 * time.Hour, Now: now}); err != nil {
		t.Fatal(err)
	}
	if exists(j("s3", "bucket", "AWSLogs", "123")) || exists(j("db", "current.duckdb")) || exists(j("db", "recent.duckdb")) {
		t.Error("left over after pruning everything")
	}
	if !exists(j("s3")) {
		t.Error("the s3 folder itself went")
	}
}

// Someone else who can write to the cache folder could point s3/ at any of
// the user's folders; Prune must refuse such a cache, not empty the folder.
func TestPruneRefusesSharedCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits to check on Windows")
	}
	base := t.TempDir()
	victim := filepath.Join(base, "docs")
	os.MkdirAll(victim, 0o700)
	doc := filepath.Join(victim, "notes.txt")
	os.WriteFile(doc, []byte("keep"), 0o600)
	old := time.Now().Add(-90 * 24 * time.Hour)
	os.Chtimes(doc, old, old)

	cache := filepath.Join(base, "cache")
	os.MkdirAll(cache, 0o777)
	os.Chmod(cache, 0o777) // whatever the umask
	if err := os.Symlink(victim, filepath.Join(cache, "s3")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cache, sinceFile), []byte("2020-01-01T00:00:00Z\n"), 0o600)
	if _, err := Prune(cache, PruneOptions{OlderThan: 30 * 24 * time.Hour}); err == nil || !strings.Contains(err.Error(), "not safe") {
		t.Fatalf("a cache anyone can change: %v", err)
	}
	if _, err := List(cache); err == nil {
		t.Fatal("List took a cache anyone can change")
	}
	if err := Use(cache, "", nil, time.Now()); err == nil {
		t.Fatal("Use took a cache anyone can change")
	}
	if _, err := os.Stat(doc); err != nil {
		t.Fatalf("the user's file went: %v", err)
	}

	// s3/ leading to a folder anyone can change is refused too.
	os.Chmod(cache, 0o700)
	os.Chmod(victim, 0o777)
	if err := Check(cache); err == nil {
		t.Fatal("s3/ leading to a folder anyone can change")
	}
	os.Chmod(victim, 0o700)
	if err := Check(cache); err != nil {
		t.Fatalf("a private cache: %v", err)
	}
	if err := Check(filepath.Join(base, "none")); err != nil {
		t.Fatalf("a cache not made yet: %v", err)
	}
}

// A log group's folder is used when its marker or state file was last
// written; Prune removes the whole folder, and the account's and region's
// once empty.
func TestPruneCloudWatch(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	dir := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{dir}, p...)...) }
	write(t, j(sinceFile), 1, days(100))
	lambda := j("cloudwatch", "123456789012", "us-east-1", "~2Faws~2Flambda~2Fcheckout")
	write(t, filepath.Join(lambda, "2026", "11", "01", "20261101T10_x_000001.cw-cloudwatch.gz"), 300, days(48))
	write(t, filepath.Join(lambda, ".state.json"), 20, days(45))
	waf := j("cloudwatch-enc", "123456789012", "eu-west-1", "aws-waf-logs-Shop=0123456789abcdef")
	write(t, filepath.Join(waf, "2026", "12", "17", "20261217T10_x_000001.cw-waf.gz.sealed"), 500, days(3))
	write(t, filepath.Join(waf, ".state.sealed"), 40, days(9))
	write(t, filepath.Join(waf, Marker), 0, days(2))
	kept := j("cloudwatch", "123456789012", "us-east-1", "vpc-flow")
	write(t, filepath.Join(kept, ".state.json"), 20, days(90))

	list, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, en := range list {
		got = append(got, en.Kind+" "+en.Name+" "+en.LastUsed.Format("01-02")+" "+strconv.FormatInt(en.Bytes, 10))
	}
	sort.Strings(got)
	want := []string{
		"cloudwatch cloudwatch:/aws/lambda/checkout (123456789012, us-east-1) 11-04 320",
		"cloudwatch cloudwatch:aws-waf-logs-Shop… (123456789012, eu-west-1, encrypted) 12-17 540",
		"cloudwatch cloudwatch:vpc-flow (123456789012, us-east-1) 09-20 20",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("list:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	gone, err := Prune(dir, PruneOptions{OlderThan: 30 * 24 * time.Hour, Now: now, Keep: []string{kept}})
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 1 || gone[0].Path != lambda || exists(lambda) {
		t.Fatalf("pruned %+v", gone)
	}
	if !exists(waf) || !exists(kept) || !exists(j("cloudwatch", "123456789012", "us-east-1")) {
		t.Fatal("removed what was used, or the region's folder with a group in it")
	}
	// Once the last group goes, so do its region's and account's folders.
	if _, err := Prune(dir, PruneOptions{OlderThan: 30 * 24 * time.Hour, Now: now}); err != nil {
		t.Fatal(err)
	}
	if exists(kept) || exists(j("cloudwatch", "123456789012")) || !exists(j("cloudwatch")) || !exists(waf) {
		t.Fatal("after the last group in us-east-1 went")
	}
}

func TestCheckCloudWatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits to check on Windows")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "cloudwatch"), 0o700)
	if err := Check(dir); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, "cloudwatch"), 0o777)
	if err := Check(dir); err == nil {
		t.Fatal("a cloudwatch folder anyone can change")
	}
}

func TestGroupName(t *testing.T) {
	for dir, want := range map[string]string{
		"~2Faws~2Flambda~2Fcheckout": "/aws/lambda/checkout",
		"vpc-flow":                   "vpc-flow",
		"Trail=0123456789abcdef":     "Trail…",
		"a~2Eb~23c":                  "a.b#c",
		"bad~2":                      "bad~2",
		"~zz":                        "~zz",
	} {
		if got := groupName(dir); got != want {
			t.Errorf("groupName(%q) = %q, want %q", dir, got, want)
		}
	}
}

func TestPruneCopies(t *testing.T) {
	dir := t.TempDir()
	if err := PruneCopies(dir, time.Now()); err != nil {
		t.Errorf("no caches yet: %v", err)
	}
	now := time.Now()
	old := now.Add(-2 * MinAge)
	db := filepath.Join(dir, "db")
	left, used, other := filepath.Join(db, CopyPrefix+"left"), filepath.Join(db, CopyPrefix+"used"), filepath.Join(db, "mine")
	for _, d := range []string{left, used, other} {
		write(t, filepath.Join(d, "logs.duckdb"), 10, old)
		write(t, filepath.Join(d, "logs.duckdb.tmp", "spill"), 10, old)
	}
	cp := filepath.Join(db, "logs.duckdb")
	write(t, cp, 10, old)
	if err := Use(dir, filepath.Join(used, "logs.duckdb"), nil, now); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{left, used, other} {
		for _, p := range []string{filepath.Join(d, "logs.duckdb.tmp"), d} {
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := PruneCopies(dir, now); err != nil {
		t.Fatal(err)
	}
	if exists(left) || !exists(used) || !exists(other) || !exists(cp) {
		t.Errorf("left %v, used %v, another folder %v, the cache %v", exists(left), exists(used), exists(other), exists(cp))
	}
}

func TestPruneDownloads(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	dir := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{dir, "downloads"}, p...)...) }
	write(t, filepath.Join(dir, sinceFile), 0, days(90))
	for name, used := range map[string]int{"old": 50, "emptied": 50, "recent": 2, "current": 60} {
		if err := Use(dir, "", []string{j(name)}, days(used)); err != nil {
			t.Fatal(err)
		}
		write(t, j(name, ".using"), 0, days(1))
		write(t, j(name, "cloudwatch", "1", "us-east-1", "g", ".state.json"), 50, days(used))
		write(t, j(name, "cloudwatch", "1", "us-east-1", "g", ".lock"), 0, days(used))
		if name != "emptied" {
			write(t, j(name, "s3", "bucket", "AWSLogs", "a.log.gz"), 10, days(1))
			write(t, j(name, "s3", "bucket", "AWSLogs", ".part-1"), 5, days(1))
		}
	}
	list, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, en := range list {
		got = append(got, en.Kind+" "+en.Name+" "+strconv.FormatInt(en.Bytes, 10))
	}
	if want := "downloads for recent 15, downloads for old 15, downloads for current 15"; strings.Join(got, ", ") != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	opts := PruneOptions{OlderThan: 30 * 24 * time.Hour, Now: now, DryRun: true, Keep: []string{j("current")}}
	if gone, err := Prune(dir, opts); err != nil || len(gone) != 1 || gone[0].Name != "for old" || !exists(j("old")) {
		t.Errorf("dry run: %v, %v", gone, err)
	}
	opts.DryRun = false
	if gone, err := Prune(dir, opts); err != nil || len(gone) != 1 || gone[0].Bytes != 15 {
		t.Errorf("%v, %v", gone, err)
	}
	for name, want := range map[string]bool{"old": false, "emptied": false, "recent": true, "current": true} {
		if exists(j(name)) != want {
			t.Errorf("%s is there: %v", name, !want)
		}
	}
}
