package hidepaths

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/routes"
)

func TestChange(t *testing.T) {
	for _, c := range []struct {
		name, was string
		line      int
		old, to   string
		want      string
		err       error
	}{
		{"remove", "# mine\n/a/*\n/b/* # why\n", 3, "/b/*", "", "# mine\n/a/*\n", nil},
		{"the last one", "# mine\n/a/*\n", 2, "/a/*", "", "# mine\n", nil},
		{"the only line", "/a/*", 1, "/a/*", "", "", nil},
		{"with spaces around", "  /a/*  \n/b/*\n", 1, "/a/*", " ", "/b/*\n", nil},
		{"those that hide the same too", "/a/{id}\n/b/*\n/A/{x}\n/a/* \n/a/{hidden}", 1, "/a/{id}", "", "/b/*\n/a/* ", nil},
		{"text", "text MRN-\\d+ # record numbers\nfield mrn, dob\n", 1, "text MRN-\\d+", "", "field mrn, dob\n", nil},
		{"field", "text MRN-\\d+\nfield mrn, dob\n", 2, "field mrn dob", "field mrn", "text MRN-\\d+\nfield mrn\n", nil},
		{"change", "/a/*\n/b/* # why\n/c/*\n", 2, "/b/*", " /b/{id} ", "/a/*\n/b/{id} # why\n/c/*\n", nil},
		{"change to another kind", "/a/*\n/b/* # why\n", 2, "/b/*", "strict messages", "/a/*\nstrict messages\n", nil},
		{"change to one there is", "/a/*\n/b/*\n/c/*\n", 2, "/b/*", "/C/*", "/a/*\n/c/*\n", nil},
		{"change how it is written", "/a/{id}\n/a/{x}\n", 1, "/a/{id}", "/a/{patient}", "/a/{patient}\n", nil},
		{"Windows line ends", "/a/*\r\n/b/*\r\n/c/*\r\n", 2, "/b/*", "/d/*", "/a/*\r\n/d/*\r\n/c/*\r\n", nil},
		{"a byte order mark", "\uFEFF/a/*\n/b/*\n", 1, "/a/*", "/c/*", "\uFEFF/c/*\n/b/*\n", nil},
		{"a byte order mark, removed", "\uFEFF/a/*\n/b/*\n", 1, "/a/*", "", "\uFEFF\n/b/*\n", nil},
		{"strict stays", "strict\n/a/*\n", 2, "/a/*", "", "strict\n", nil},
		{"another line", "/a/*\n/b/*\n", 1, "/b/*", "", "", ErrChanged},
		{"past the end", "/a/*\n", 9, "/a/*", "", "", ErrChanged},
		{"a comment", "# /a/*\n/b/*\n", 1, "/a/*", "", "", ErrChanged},
		{"line 0", "/a/*\n", 0, "/a/*", "", "", ErrChanged},
		{"not a pattern", "/a/*\n", 1, "/a/*", "/", "", errors.New("")},
		{"two lines", "/a/*\n", 1, "/a/*", "/b/*\n/c/*", "", errors.New("")},
	} {
		path := filepath.Join(t.TempDir(), "hide.txt")
		if err := os.WriteFile(path, []byte(c.was), 0o640); err != nil {
			t.Fatal(err)
		}
		rs, err := routes.Parse([]byte("/x\n"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := Open(path, rs, false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		before := f.Rules()
		err = f.Change(c.line, c.old, c.to)
		b, _ := os.ReadFile(path)
		if c.err != nil {
			if err == nil || errors.Is(c.err, ErrChanged) && !errors.Is(err, ErrChanged) {
				t.Errorf("%s: %v", c.name, err)
			}
			if string(b) != c.was || f.Rules().Signature() != before.Signature() {
				t.Errorf("%s: changed to %q", c.name, b)
			}
			continue
		}
		if err != nil || string(b) != c.want {
			t.Errorf("%s: %q, want %q (%v)", c.name, b, c.want, err)
			continue
		}
		if err := f.Reload(); err != nil {
			t.Errorf("%s: read again: %v", c.name, err)
		}
		if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v %v", c.name, fi.Mode(), err)
		}
	}
}

func TestChangeRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("/patients/*\n/staff/{id}\n")
	f, err := Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Rules().Label("/patients/7/scans"); got != "/patients/{hidden}" {
		t.Fatal(got)
	}
	if err := f.Change(1, "/patients/*", "/patients/{id}/scans/*"); err != nil {
		t.Fatal(err)
	}
	if got := f.Rules().Label("/patients/7/about"); got != "" {
		t.Errorf("after the change: %q", got)
	}
	if got := f.Rules().Label("/staff/7"); got != "/staff/{hidden}" {
		t.Errorf("the other line's: %q", got)
	}

	// The last one goes, as someone said so; by hand it takes a restart.
	write("/patients/*\n")
	if err := f.Change(1, "/patients/*", ""); err != nil || f.Rules().Active() {
		t.Errorf("still hiding %d: %v", f.Rules().Len(), err)
	}
	write("/patients/*\n")
	if err := f.Reload(); err != nil {
		t.Fatal(err)
	}
	write("")
	if err := f.Change(1, "/patients/*", ""); !errors.Is(err, ErrFewer) || !f.Rules().Active() {
		t.Errorf("emptied by hand: %v", err)
	}
	// A mistake elsewhere in it: nothing is changed until that is right.
	write("/patients/*\nnot a path\n")
	if err := f.Change(1, "/patients/*", ""); err == nil || !f.Rules().Active() {
		t.Errorf("with a mistake in the file: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "/patients/*\nnot a path\n" {
		t.Errorf("file: %q", b)
	}
}

func TestChangeLinkAndReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights there")
	}
	dir, repo := t.TempDir(), t.TempDir()
	target, link := filepath.Join(repo, "hide.txt"), filepath.Join(dir, "hide-paths.txt")
	if err := os.WriteFile(target, []byte("/a/*\n/b/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := Open(link, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Change(1, "/a/*", ""); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is gone: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "/b/*\n" {
		t.Errorf("file: %q", b)
	}
	if ents, _ := os.ReadDir(repo); len(ents) != 1 {
		t.Errorf("files left: %v", ents)
	}
	if os.Getuid() == 0 {
		return // who can write it anyway
	}
	if err := os.Chmod(target, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := f.Change(1, "/b/*", ""); err == nil || !strings.Contains(err.Error(), "line 1 of it yourself") || !f.Rules().Active() {
		t.Errorf("a file that can't be written: %v", err)
	}
}
