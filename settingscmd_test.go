package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/allowlist"
	"github.com/pcmerc/local-athena/internal/hidepaths"
	"github.com/pcmerc/local-athena/internal/kept"
	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// local-athena's own settings files are encrypted, and the user's aren't.
func TestOwnSettings(t *testing.T) {
	ownConfig(t)
	cacheDir, project := t.TempDir(), t.TempDir()
	enc := &encryption{key: testCacheKey}
	for _, own := range []bool{true, false} {
		for _, path := range []string{hidepaths.DefaultPath(), filepath.Join(cacheDir, "hide-paths.txt"), filepath.Join(project, "hide.txt")} {
			if (filepath.Dir(path) != project) != own {
				continue
			}
			writeFile(t, path, "/patients/*\n")
			c := cli{hidePaths: path, cacheDir: cacheDir}
			f, err := c.openHide(nil, enc)
			if err != nil || f.Sealed() != own || settings.IsSealed(path) != own || f.Rules().Len() != 1 {
				t.Fatalf("%s: encrypted %v, want %v (%v)", path, f.Sealed(), own, err)
			}
			// Without the key, or with another, nothing starts: it isn't as
			// if there were no patterns.
			for _, other := range []*encryption{nil, {key: testNewKey}} {
				f, err := c.openHide(nil, other)
				if own && (err == nil || !strings.Contains(err.Error(), "--hide-paths off") || !errors.Is(err, settings.ErrLocked) && !errors.Is(err, sealed.ErrKey)) || !own && err != nil {
					t.Errorf("%s: %v %v", path, f, err)
				}
			}
			if f, err := (&cli{hidePaths: "off", cacheDir: cacheDir}).openHide(nil, nil); f != nil || err != nil {
				t.Errorf("off: %v %v", f, err)
			}
		}
		for _, path := range []string{allowlist.DefaultPath(), filepath.Join(cacheDir, "allowlist.txt"), filepath.Join(project, "allow.txt")} {
			if (filepath.Dir(path) != project) != own {
				continue
			}
			writeFile(t, path, "192.0.2.1\n")
			c := cli{allowlist: path, cacheDir: cacheDir}
			f, err := c.openAllowlist(allowlist.Options{}, enc)
			if err != nil || f.Sealed() != own || settings.IsSealed(path) != own {
				t.Fatalf("%s: encrypted %v, want %v (%v)", path, f.Sealed(), own, err)
			}
			if _, err := c.openAllowlist(allowlist.Options{}, nil); own && (!errors.Is(err, settings.ErrLocked) || !strings.Contains(err.Error(), "--allowlist off")) || !own && err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
	}

	// In a container the default is in the cache folder.
	t.Setenv("LOCAL_ATHENA_CONTAINER", "1")
	c := cli{cacheDir: cacheDir}
	if f, err := c.openHide(nil, enc); err != nil || f.Path() != filepath.Join(cacheDir, "hide-paths.txt") || !f.Sealed() || f.Rules().Len() != 1 {
		t.Errorf("in a container: %v", err)
	}
	t.Setenv("LOCAL_ATHENA_CONTAINER", "")

	// The default file, when it is a link to one kept elsewhere, isn't.
	if runtime.GOOS == "windows" {
		return
	}
	dotfile := filepath.Join(project, "dotfile.txt")
	writeFile(t, dotfile, "/patients/*\n")
	if err := os.Remove(hidepaths.DefaultPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dotfile, hidepaths.DefaultPath()); err != nil {
		t.Fatal(err)
	}
	if f, err := (&cli{hidePaths: hidepaths.DefaultPath(), cacheDir: cacheDir}).openHide(nil, enc); err != nil || f.Sealed() || settings.IsSealed(dotfile) {
		t.Errorf("a link: %v", err)
	}
}

func TestSettingsCommand(t *testing.T) {
	ownConfig(t)
	t.Setenv("TEST_CACHE_KEY", testCacheKey)
	t.Setenv("TEST_OTHER_KEY", testNewKey)
	cacheDir, dir := t.TempDir(), t.TempDir()
	const key = "--encrypt-cache=env:TEST_CACHE_KEY"
	run := func(in string, args ...string) (string, error) {
		t.Helper()
		var b bytes.Buffer
		err := runSettings(append(args, "--cache-dir", cacheDir), strings.NewReader(in), &b)
		return b.String(), err
	}
	hide := hidepaths.DefaultPath()
	if _, err := run("", "print", "hide-paths", key); err == nil || !strings.Contains(err.Error(), "nothing at") {
		t.Errorf("no file: %v", err)
	}
	// Made, printed, and written again from a file.
	if out, err := run("# jane's\n/patients/*\n", "replace", "hide-paths", "-", key); err != nil || !strings.Contains(out, "Wrote 1 pattern to "+hide+", encrypted.") {
		t.Fatalf("%s %v", out, err)
	}
	if !settings.IsSealed(hide) {
		t.Error("in plain text")
	}
	if out, err := run("", "print", "hide-paths", key); err != nil || out != "# jane's\n/patients/*\n" {
		t.Errorf("%q %v", out, err)
	}
	file := filepath.Join(dir, "edited.txt")
	writeFile(t, file, "/patients/*\n/b/*\n")
	if out, err := run("", "replace", "hide-paths", file, key); err != nil || !strings.Contains(out, "2 patterns") || !strings.Contains(out, file+" is still there") {
		t.Errorf("%s %v", out, err)
	}
	was, err := os.ReadFile(hide)
	if err != nil {
		t.Fatal(err)
	}
	// What would hide nothing any more, or has a mistake in it, changes nothing.
	for in, want := range map[string]string{"": "there is nothing in stdin", " \n": "there is nothing in stdin", "# none\n": "nothing would be hidden", "/a/*\npatients\n": "line 2"} {
		if out, err := run(in, "replace", "hide-paths", "-", key); err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("%q: %q %v", in, out, err)
		}
	}
	for _, args := range [][]string{{"print", "hide-paths"}, {"replace", "hide-paths", file}, {"print", "hide-paths", "--encrypt-cache=env:TEST_OTHER_KEY"}, {"replace", "hide-paths", file, "--encrypt-cache=env:TEST_OTHER_KEY"}} {
		if out, err := run("", args...); !errors.Is(err, settings.ErrLocked) && !errors.Is(err, sealed.ErrKey) || out != "" {
			t.Errorf("%v: %q %v", args, out, err)
		}
	}
	if b, _ := os.ReadFile(hide); !bytes.Equal(b, was) {
		t.Error("the file was changed")
	}
	// Fewer than there were is said, in case one was added in between.
	if out, err := run("/patients/*\n", "replace", "hide-paths", "-", key); err != nil || !strings.HasSuffix(out, "encrypted. There were 2 before.\n") {
		t.Errorf("%s %v", out, err)
	}
	if out, err := run("/patients/*\n/b/*\n", "replace", "hide-paths", "-", key); err != nil || strings.Contains(out, "before") {
		t.Errorf("%s %v", out, err)
	}
	// A run has what it says.
	if f, err := (&cli{hidePaths: hide, cacheDir: cacheDir}).openHide(nil, &encryption{key: testCacheKey}); err != nil || f.Rules().Len() != 2 {
		t.Error(err)
	}

	// The allowlist, with what only a run knows whether it is there.
	const list = "192.0.2.1 # office\nlist:googlebot\nasn:64500 path:/health\n"
	if out, err := run(list, "replace", "allowlist", "-", key); err != nil || !strings.Contains(out, "Wrote 3 entries") {
		t.Errorf("%s %v", out, err)
	}
	if out, err := run("", "print", "allowlist", key); err != nil || out != list {
		t.Errorf("%q %v", out, err)
	}
	if b, _ := os.ReadFile(allowlist.DefaultPath()); bytes.Contains(b, []byte("office")) {
		t.Errorf("in plain text: %q", b)
	}
	if out, err := run("192.0.2.1\n", "replace", "allowlist", "-", key); err != nil || !strings.HasSuffix(out, "Wrote 1 entry to "+allowlist.DefaultPath()+", encrypted. There were 3 before.\n") {
		t.Errorf("%s %v", out, err)
	}
	if _, err := run("192.0.2.300\n", "replace", "allowlist", "-", key); err == nil {
		t.Error("a wrong address was written")
	}

	// A file of one's own stays in plain text.
	mine := filepath.Join(dir, "mine.txt")
	writeFile(t, mine, "/a/*\n")
	if out, err := run("/b/*\n", "replace", "hide-paths", "-", key, "--hide-paths", mine); err != nil || !strings.Contains(out, "in plain text") {
		t.Errorf("%s %v", out, err)
	}
	if out, err := run("", "print", "hide-paths", "--hide-paths", mine); err != nil || out != "/b/*\n" {
		t.Errorf("%q %v", out, err)
	}
	for _, args := range [][]string{nil, {"edit", "allowlist"}, {"print"}, {"print", "team"}, {"print", "allowlist", "x"}, {"replace", "allowlist"}, {"replace", "allowlist", "a", "b"},
		{"print", "allowlist", "--allowlist", "off"}, {"replace", "hide-paths", filepath.Join(dir, "none"), key}} {
		if out, err := run("", args...); err == nil {
			t.Errorf("%v: %q", args, out)
		}
	}
	if es, _ := os.ReadDir(filepath.Dir(hide)); len(es) != 2 {
		t.Errorf("left behind: %v", es)
	}
}

func TestReportsCommand(t *testing.T) {
	ownConfig(t)
	t.Setenv("TEST_CACHE_KEY", testCacheKey)
	t.Setenv("TEST_OTHER_KEY", testNewKey)
	cacheDir, dir, out := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "out")
	const one, two = "incident-alb_logs-jane.html", "incident-waf_logs.md"
	const key = "--encrypt-cache=env:TEST_CACHE_KEY"
	writeFile(t, filepath.Join(dir, one), "Jane \x1b[2J")
	st, err := openKept(dir, &encryption{key: testCacheKey}) // which encrypts it
	if err != nil || isFile(filepath.Join(dir, one)) {
		t.Fatal(err)
	}
	if _, err := st.Save(two, "# Two"); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		var b bytes.Buffer
		err := runReports(append(args, "--alert-report-dir", dir, "--cache-dir", cacheDir), &b)
		return b.String(), err
	}
	if got, err := run("list", key); err != nil || strings.Count(got, "\n") != 2 || !strings.Contains(got, one) || !strings.Contains(got, two) {
		t.Errorf("%s %v", got, err)
	}
	if got, err := run("export", "-", one, key); err != nil || got != "Jane \x1b[2J" {
		t.Errorf("%q %v", got, err)
	}
	if got, err := run("export", out, two, key); err != nil || !strings.Contains(got, "Wrote 1 report to "+out) {
		t.Errorf("%s %v", got, err)
	}
	writeFile(t, filepath.Join(out, two), "mine")
	if got, err := run("export", out, key); err == nil || !strings.Contains(got, two+" is there already") || !strings.Contains(got, "Wrote 1 report") {
		t.Errorf("%s %v", got, err)
	}
	for name, want := range map[string]string{one: "Jane \x1b[2J", two: "mine"} {
		p := filepath.Join(out, name)
		b, err := os.ReadFile(p)
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if fi, err := os.Stat(p); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi.Mode(), err)
		}
	}
	for _, args := range [][]string{{"list"}, {"export", out}, {"list", "--encrypt-cache=env:TEST_OTHER_KEY"}} {
		if got, err := run(args...); err == nil || !strings.Contains(err.Error(), "can't be read") || got != "" {
			t.Errorf("%v: %q %v", args, got, err)
		}
	}
	for _, args := range [][]string{nil, {"write"}, {"list", "x"}, {"export"}, {"export", "-", key}, {"export", dir, key}, {"export", "-", "incident-none.html", key},
		{"export", out, "../" + one, key}} {
		if got, err := run(args...); err == nil {
			t.Errorf("%v: %q", args, got)
		}
	}
	if err := runReports([]string{"list"}, new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "--alert-report-dir") {
		t.Errorf("no folder: %v", err)
	}
	// In plain text, it needs no key.
	writeFile(t, filepath.Join(dir, "incident-plain.html"), "p")
	if got, err := run("list"); err != nil || !strings.Contains(got, "incident-plain.html") {
		t.Errorf("%s %v", got, err)
	}
	if !kept.HasSealed(dir) {
		t.Error("the encrypted ones are gone")
	}
}
