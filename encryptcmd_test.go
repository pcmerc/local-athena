package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/settings"
	"github.com/pcmerc/local-athena/internal/team"
)

const testCacheKey = "0123456789abcdefghijklmnopqrstuvwxyzABCD"

// ownConfig gives the test a config folder of its own.
func ownConfig(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	for _, v := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(v, home)
	}
	def := queries.DefaultDir()
	if rel, err := filepath.Rel(home, def); err != nil || !filepath.IsLocal(rel) {
		t.Fatalf("the default folder %s isn't under %s", def, home)
	}
}

func TestOpenSaved(t *testing.T) {
	ownConfig(t)
	cacheDir, project := t.TempDir(), t.TempDir()
	enc := &encryption{key: testCacheKey}
	for _, dir := range []string{queries.DefaultDir(), filepath.Join(cacheDir, "queries"), project} {
		own := dir != project
		plain, err := openSaved(dir, cacheDir, "", nil)
		if err != nil || plain.Sealed() {
			t.Fatal(err)
		}
		if _, err := plain.Save("Jane Doe", "SELECT 1", false); err != nil {
			t.Fatal(err)
		}
		st, err := openSaved(dir, cacheDir, "", enc)
		if err != nil || st.Sealed() != own {
			t.Fatalf("%s: encrypted %v, want %v (%v)", dir, st.Sealed(), own, err)
		}
		if q, err := st.Get("Jane Doe"); err != nil || q.SQL != "SELECT 1\n" {
			t.Errorf("%s: %+v %v", dir, q, err)
		}
		if isFile(filepath.Join(dir, "Jane Doe.sql")) == own {
			t.Errorf("%s: the plain file: there %v", dir, !own)
		}
		note := lockedNote(plain)
		if own != strings.Contains(note, "1 saved query here can't be read, being encrypted") || !own && note != "" || lockedNote(st) != "" {
			t.Errorf("%s: %q, %q", dir, note, lockedNote(st))
		}
		if own {
			other, err := openSaved(dir, cacheDir, "", &encryption{key: testCacheKey + "2"})
			if err != nil || !strings.Contains(lockedNote(other), "another key") {
				t.Errorf("%s: with another key: %q %v", dir, lockedNote(other), err)
			}
		}
	}
	if lockedNote(nil) != "" {
		t.Error("a note with saved queries off")
	}
}

func TestQueriesExport(t *testing.T) {
	ownConfig(t)
	t.Setenv("TEST_CACHE_KEY", testCacheKey)
	cacheDir := t.TempDir()
	st, err := openSaved("", cacheDir, "", nil)
	if st != nil || err != nil {
		t.Fatal(st, err)
	}
	if st, err = openSaved(queries.DefaultDir(), cacheDir, "", &encryption{key: testCacheKey}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b"} {
		if _, err := st.Save(n, "SELECT '"+n+"'", false); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		var b bytes.Buffer
		err := runQueries(append(args, "--cache-dir", cacheDir), &b)
		return b.String(), err
	}
	to := filepath.Join(t.TempDir(), "out")
	if _, err := run("export", to); err == nil || !strings.Contains(err.Error(), "2 saved queries can't be read") {
		t.Errorf("without the key: %v", err)
	}
	if _, err := os.Stat(to); err == nil {
		t.Error("without the key it made the folder")
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(to, "b.sql"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run("export", to, "--encrypt-cache=env:TEST_CACHE_KEY")
	if err == nil || !strings.Contains(out, "Wrote 1 saved query to ") || !strings.Contains(out, "b.sql is there already") {
		t.Errorf("%v\n%s", err, out)
	}
	for name, want := range map[string]string{"a.sql": "SELECT 'a'\n", "b.sql": "mine"} {
		if b, err := os.ReadFile(filepath.Join(to, name)); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	if out, err := run("export", "-", "--encrypt-cache=env:TEST_CACHE_KEY"); err != nil || out != "-- saved query: a\nSELECT 'a'\n;\n\n-- saved query: b\nSELECT 'b'\n;\n" {
		t.Errorf("printed: %q %v", out, err)
	}
	if l, _ := st.List(); len(l) != 2 {
		t.Errorf("after the export there are %d", len(l))
	}
	for _, args := range [][]string{{}, {"import", "x"}, {"export"}, {"export", "a", "b"}, {"export", queries.DefaultDir()}, {"export", to, "--queries", "off"},
		{"export", to, "--encrypt-cache=env:TEST_NO_KEY"}} {
		if _, err := run(args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestTeamEncrypted(t *testing.T) {
	ownConfig(t)
	t.Setenv("TEST_CACHE_KEY", testCacheKey)
	dir, cacheDir := filepath.Join(t.TempDir(), "team"), t.TempDir()
	c := cli{teamAddr: ":8643", teamURL: "https://athena.example.com:8643/", teamDir: dir}
	enc := &encryption{key: testCacheKey}
	start := func(enc *encryption, sql string) {
		t.Helper()
		srv := server.New(nil)
		srv.AllowedHosts = []string{"athena.example.com"}
		var err error
		if srv.Queries, err = openSaved(queries.DefaultDir(), cacheDir, dir, enc); err != nil {
			t.Fatal(err)
		}
		ts, err := startTeam(c, srv, nil, enc, true)
		if err != nil {
			t.Fatal(err)
		}
		ts.log.Write(team.Entry{Time: time.Now(), Who: "ann", Method: "POST", Path: "/api/query", Status: 200, SQL: sql})
		if enc == nil {
			if _, err := srv.Queries.Save("Jane Doe", "SELECT 1", true); err != nil {
				t.Fatal(err)
			}
			if err := ts.store.SetQueryAuthor(srv.Queries.Dir(), "Jane Doe", "ann"); err != nil {
				t.Fatal(err)
			}
		} else if by := ts.store.QueryAuthor(srv.Queries.Dir(), srv.Queries.Ref("Jane Doe")); by != "ann" {
			t.Errorf("who saved it: %q", by)
		}
		ts.close()
	}
	start(nil, "SELECT 'plain MRN-1'")
	start(enc, "SELECT 'sealed MRN-2'")
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if bytes.Contains(b, []byte("MRN-")) || bytes.Contains(b, []byte("Jane")) {
			t.Errorf("%s has plain text in it", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		var b bytes.Buffer
		if err := runTeam(append(args, "--team-dir", dir), &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	refused := func(args ...string) {
		t.Helper()
		var b bytes.Buffer
		if err := runTeam(append(args, "--team-dir", dir), &b); !errors.Is(err, settings.ErrLocked) || b.Len() > 0 {
			t.Errorf("%s without the key: %v\n%s", args[0], err, &b)
		}
	}
	for _, args := range [][]string{{"add", "ann"}, {"list"}, {"log"}, {"revoke", "ann"}} {
		refused(args...)
	}
	const key = "--encrypt-cache=env:TEST_CACHE_KEY"
	run("add", "ann", key)
	if b, err := os.ReadFile(filepath.Join(dir, "people.json")); err != nil || bytes.Contains(b, []byte("ann")) {
		t.Errorf("the team list: %v %q", err, b)
	}
	if out := run("log", "--encrypt-cache=env:TEST_CACHE_KEY"); !strings.Contains(out, "MRN-1") || !strings.Contains(out, "MRN-2") {
		t.Errorf("log:\n%s", out)
	}
	if out := run("list", "--encrypt-cache=env:TEST_CACHE_KEY"); !strings.Contains(out, "just now") {
		t.Errorf("list:\n%s", out)
	}
	// As Docker Compose gives it, to every command in the container.
	t.Setenv("LOCAL_ATHENA_ENCRYPT_CACHE", "env:TEST_CACHE_KEY")
	if out := run("log"); !strings.Contains(out, "MRN-2") {
		t.Errorf("log with the key from the environment:\n%s", out)
	}
	t.Setenv("LOCAL_ATHENA_ENCRYPT_CACHE", "")
	refused("log")
}

// A teammate's plain query with the name of an encrypted one of the owner's
// doesn't make that one theirs.
func TestTakenAuthors(t *testing.T) {
	ownConfig(t)
	cacheDir, teamDir, qdir := t.TempDir(), filepath.Join(t.TempDir(), "team"), queries.DefaultDir()
	enc := &encryption{key: testCacheKey}
	list, err := team.Open(teamDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := list.Add("ann", nil, ""); err != nil {
		t.Fatal(err)
	}
	st, err := openSaved(qdir, cacheDir, teamDir, enc)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := openSaved(qdir, cacheDir, teamDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	save := func(s *queries.Store, name, sql, author string) {
		t.Helper()
		if _, err := s.Save(name, sql, true); err != nil {
			t.Fatal(err)
		}
		if err := list.SetQueryAuthor(s.Dir(), s.Ref(name), author); err != nil {
			t.Fatal(err)
		}
	}
	save(st, "errors", "SELECT 'mine'", "")
	save(st, "same", "SELECT 1", "")
	save(plain, "errors", "SELECT 'hers'", "ann")
	save(plain, "same", "SELECT 1", "ann")
	save(plain, "new", "SELECT 2", "ann")
	save(plain, "gone", "SELECT 3", "ann")
	if err := os.Remove(filepath.Join(qdir, "gone.sql")); err != nil {
		t.Fatal(err)
	}
	if st, err = openSaved(qdir, cacheDir, teamDir, enc); err != nil {
		t.Fatal(err)
	}
	save(st, "gone", "SELECT 'mine'", "")
	srv := server.New(nil)
	srv.AllowedHosts, srv.Queries = []string{"athena.example.com"}, st
	ts, err := startTeam(cli{teamAddr: ":8643", teamURL: "https://athena.example.com:8643/", teamDir: teamDir}, srv, nil, enc, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ts.close()
	for name, want := range map[string]string{"errors": "", "errors 2": "ann", "same": "", "new": "ann", "gone": ""} {
		if got := ts.store.QueryAuthor(st.Dir(), st.Ref(name)); got != want {
			t.Errorf("%s is %q's, want %q", name, got, want)
		}
	}
	if m := ts.store.QueryAuthors(st.Dir()); len(m) != 2 {
		t.Errorf("recorded: %v", m)
	}
}

func TestTakenLines(t *testing.T) {
	if l := takenLines(engine.TakenOver{}); l != nil {
		t.Errorf("nothing taken: %q", l)
	}
	l := takenLines(engine.TakenOver{Events: 2, Silences: 1, Problem: "x stays"})
	if len(l) != 2 || !strings.Contains(l[0], "2 events and 1 silence") || l[1] != "warning: x stays" {
		t.Errorf("%q", l)
	}
	if l := takenLines(engine.TakenOver{Blocked: 7}); len(l) != 1 || !strings.Contains(l[0], "the block list or country rule that is watched") {
		t.Errorf("%q", l)
	}
	if l := takenLines(engine.TakenOver{Watched: 2}); len(l) != 1 || l[0] != "Encrypted 2 watched records added before; the plain copies are deleted." {
		t.Errorf("watched records: %q", l)
	}
	l = takenLines(engine.TakenOver{Events: 2, Silences: 1, Closed: 3})
	if len(l) != 1 || !strings.Contains(l[0], "2 events, 1 silence and 3 closed findings") {
		t.Errorf("%q", l)
	}
}
