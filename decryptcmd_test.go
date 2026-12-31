package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/cachekey"
	"github.com/pcmerc/local-athena/internal/filelock"
	"github.com/pcmerc/local-athena/internal/queries"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

func (r *rekeyRig) decrypt(out *bytes.Buffer, ask func(string) (bool, error)) error {
	return decryptCache(context.Background(), out, decryptOptions{cacheDir: r.o.cacheDir, queries: r.o.queries, teamDir: r.o.teamDir,
		reportDir: r.o.reportDir, hide: r.o.hide, allow: r.o.allow, from: r.o.from, dryRun: r.o.dryRun}, ask)
}

// sealedFiles are the files of the rig that are encrypted, but for the
// databases.
func (r *rekeyRig) sealedFiles() (out []string) {
	r.t.Helper()
	for _, dir := range []string{r.o.cacheDir, r.o.teamDir, filepath.Dir(r.o.hide), r.o.reportDir} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() && (strings.Contains(d.Name(), ".sealed") || settings.IsSealed(p)) {
				out = append(out, p)
			}
			return nil
		})
	}
	return out
}

func TestCacheDecrypt(t *testing.T) {
	r := newRekeyRig(t)
	r.run(testCacheKey, true)
	useMemKeyring(t, memKeyring{})
	t.Setenv("TEST_KEY", testCacheKey)
	r.o.from = cachekey.Flag{On: true, From: "env:TEST_KEY"}
	n := len(r.sealedFiles())
	if n != 10 {
		t.Fatalf("%d are encrypted: %v", n, r.sealedFiles())
	}
	never := func(string) (bool, error) { t.Error("it asked"); return true, nil }
	same := func(what string) {
		t.Helper()
		if l := r.sealedFiles(); len(l) != n {
			t.Errorf("%s: %d are encrypted: %v", what, len(l), l)
		}
		r.noPlain()
		r.run(testCacheKey, false)
	}

	var out bytes.Buffer
	r.o.dryRun = true
	if err := r.decrypt(&out, never); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"list of what to hide", "allowlist", "team list", "saved query", "line of the team's access log", "file of events and notes", "file of silences", "file of closed findings", "block list that is watched", "kept report"} {
		if !strings.Contains(out.String(), line+strings.Repeat(" ", 33-len(line))+"1\n") {
			t.Errorf("no line for the %s in:\n%s", line, out.String())
		}
	}
	r.o.dryRun = false
	same("a dry run")
	if err := r.decrypt(&out, func(q string) (bool, error) {
		if !strings.Contains(q, "plain text") {
			t.Errorf("it asks %q", q)
		}
		return false, nil
	}); err != nil {
		t.Error(err)
	}
	same("a no")

	// Not while it runs, with the key or without.
	release, err := holdKey(r.o.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.decrypt(&out, never); !errors.Is(err, errDecryptInUse) {
		t.Errorf("while another runs: %v", err)
	}
	release()

	// Nor with a key it hasn't, or in the middle of a change of the key.
	from := r.o.from
	t.Setenv("TEST_WRONG_KEY", strings.Repeat("w", 40))
	r.o.from.From = "env:TEST_WRONG_KEY"
	if err := r.decrypt(&out, never); err == nil || !strings.Contains(err.Error(), "opens nothing") {
		t.Errorf("another key: %v", err)
	}
	r.o.from = from
	if err := writeRekeyMark(r.o.cacheDir, &cachekey.Change{Old: []string{testCacheKey}, New: testNewKey}); err != nil {
		t.Fatal(err)
	}
	if err := r.decrypt(&out, never); err == nil || !strings.Contains(err.Error(), "was cut short") {
		t.Errorf("in the middle of a change: %v", err)
	}
	if err := os.Remove(filepath.Join(r.o.cacheDir, rekeyMark)); err != nil {
		t.Fatal(err)
	}
	same("refused")

	if err := r.decrypt(&out, func(string) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if l := r.sealedFiles(); len(l) != 0 {
		t.Errorf("still encrypted: %v", l)
	}
	if _, err := os.Stat(r.db); err != nil {
		t.Errorf("the encrypted database: %v", err)
	}
	// All of it is there without the key, down to who saved the query.
	r.run("", false)
	if err := r.decrypt(&out, never); err != nil {
		t.Errorf("again: %v", err)
	}
	r.run("", false)

	// And with the key it is encrypted again.
	r.run(testCacheKey, false)
	r.noPlainBut("x.duckdb") // which local-athena says is there
}

// Cut short, some of it is in plain text and some isn't: it starts neither
// way without a word, and the next go does the rest.
func TestCacheDecryptCutShort(t *testing.T) {
	r := newRekeyRig(t)
	r.run(testCacheKey, true)
	useMemKeyring(t, memKeyring{cachekey.Account: testNewKey, cachekey.PreviousAccount: testCacheKey})

	// The access log can't be read, so it ends in the middle.
	path := filepath.Join(r.o.teamDir, "access.sealed.log")
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	plan, err := r.o.from.Keys()
	if err != nil || len(plan) != 2 {
		t.Fatal(len(plan), err)
	}
	parts, err := decryptParts(context.Background(), decryptOptions{cacheDir: r.o.cacheDir, hide: r.o.hide, allow: r.o.allow, teamDir: r.o.teamDir, queries: r.o.queries}, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range parts[:4] {
		if u, err := p.do(false); err != nil || u.Done != 1 {
			t.Fatalf("%s: %+v %v", p.name, u, err)
		}
	}
	if err := os.Rename(path+".away", path); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.decrypt(&out, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "what to hide") || !strings.Contains(out.String(), "access log") {
		t.Errorf("the second go lists\n%s", out.String())
	}
	r.run("", false)

	// What can't be written stays encrypted, and the rest isn't kept waiting.
	two := newRekeyRig(t)
	two.run(testCacheKey, true)
	if err := os.WriteFile(filepath.Join(two.o.cacheDir, "events", "x.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := two.decrypt(&out, nil); err == nil || !strings.Contains(err.Error(), "not all of it") {
		t.Errorf("a file in the way: %v", err)
	}
	if l := two.sealedFiles(); len(l) != 1 || filepath.Base(l[0]) != "x.sealed" {
		t.Errorf("still encrypted: %v", l)
	}
	if err := os.Remove(filepath.Join(two.o.cacheDir, "events", "x.json")); err != nil {
		t.Fatal(err)
	}
	if err := two.decrypt(&out, nil); err != nil {
		t.Error(err)
	}
	two.run("", false)
}

func TestCacheDecryptArgs(t *testing.T) {
	ownConfig(t)
	useMemKeyring(t, memKeyring{})
	dir := t.TempDir()
	t.Setenv("TEST_KEY", testCacheKey)
	for _, c := range []struct {
		args []string
		err  string
	}{
		{[]string{"./logs"}, "takes no sources"},
		{[]string{"--encrypt-cache", "env:TEST_KEY"}, "with an ="},
		{[]string{"--encrypt-cache=env:TEST_NONE"}, "TEST_NONE is not set"},
		{nil, "no key in this machine's keychain"},
		{[]string{"--cache-dir", filepath.Join(dir, "none")}, "no cache folder"},
	} {
		err := runCache(append([]string{"decrypt", "--cache-dir", dir}, c.args...))
		if err == nil || !strings.Contains(err.Error(), c.err) || strings.Contains(err.Error(), testCacheKey) {
			t.Errorf("%v: %v, want %q", c.args, err, c.err)
		}
	}
	// As Docker Compose gives it. Nothing says yes for it there.
	t.Setenv("LOCAL_ATHENA_ENCRYPT_CACHE", "env:TEST_KEY")
	t.Setenv("LOCAL_ATHENA_YES", "true")
	if err := runCache([]string{"decrypt", "--cache-dir", dir}); err != nil {
		t.Errorf("an empty cache: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 || ents[0].Name() != filelock.Name {
		t.Errorf("the empty cache has %v", ents)
	}
	k, err := sealed.NewKey(testCacheKey, queriesPurpose)
	if err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(t.TempDir(), "queries")
	if _, err := queries.NewSealed(saved, k).Save("q", "select 1", false); err != nil {
		t.Fatal(err)
	}
	args := []string{"decrypt", "--cache-dir", dir, "--queries", saved}
	if err := runCache(args); err == nil || !strings.Contains(err.Error(), "nobody here to ask") || !queries.HasSealed(saved) {
		t.Errorf("with nobody to ask: %v", err)
	}
	if err := runCache(append(args, "--yes")); err != nil || queries.HasSealed(saved) {
		t.Errorf("--yes: %v", err)
	}
}

func TestDecryptDone(t *testing.T) {
	dir := t.TempDir()
	o := decryptOptions{cacheDir: dir, hide: filepath.Join(dir, "hide.txt")}
	writeFile(t, o.hide, "# nothing yet\n")
	if err := os.Mkdir(filepath.Join(dir, "cloudwatch"), 0o700); err != nil {
		t.Fatal(err)
	}
	has := func(what string, want bool, text string, lines []string) {
		t.Helper()
		if got := strings.Contains(strings.Join(lines, "\n"), text); got != want {
			t.Errorf("%s: %q is there: %v\n%s", what, text, got, strings.Join(lines, "\n"))
		}
	}
	has("a reports folder may be missing", true, "--alert-report-dir", decryptDone(o, nil, 0, false))
	has("nothing was done", false, "browsers", decryptDone(o, nil, 0, false))
	has("nothing hidden", false, "what you hide", decryptDone(o, nil, 0, true))
	writeFile(t, o.hide, "/patients/*\n")
	has("something hidden", true, "what you hide", decryptDone(o, nil, 0, true))
	o.reportDir = dir
	has("the reports folder is named", false, "--alert-report-dir", decryptDone(o, nil, 0, true))
	has("one database", true, "remove it: local-athena cache clear a.enc.duckdb", decryptDone(o, []string{"a.enc.duckdb"}, 1<<20, true))
	has("many", true, "remove them: local-athena cache clear a b c …", decryptDone(o, []string{"a", "b", "c", "d"}, 1<<20, true))
	o.from.From = "env:LOG_CACHE_KEY"
	has("a key of one's own", true, "take LOCAL_ATHENA_ENCRYPT_CACHE out", decryptDone(o, nil, 0, true))
	t.Setenv("LOCAL_ATHENA_CONTAINER", "1")
	has("docker-compose.yml", true, "take LOG_CACHE_KEY out", decryptDone(o, nil, 0, true))
}
