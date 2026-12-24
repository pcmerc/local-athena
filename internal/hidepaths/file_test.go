package hidepaths

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conf", "hide.txt")
	f, err := Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if f.Rules().Active() {
		t.Error("a file that isn't there hides something")
	}
	if added, err := f.Add(" /patients/* "); err != nil || added != 1 {
		t.Fatal(added, err)
	}
	if added, err := f.Add("/PATIENTS/*"); err != nil || added != 0 {
		t.Errorf("the same rule was added again: %v %v", added, err)
	}
	if _, err := f.Add("/"); err == nil {
		t.Error("a pattern that hides nothing was added")
	}
	if _, err := f.Add("/a\n/b"); err == nil {
		t.Error("two lines were added as one pattern")
	}
	if got := f.Rules().Label("/patients/1"); got != "/patients/{hidden}" {
		t.Errorf("label after Add: %q", got)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("file: %v %v", fi.Mode(), err)
	}

	// Edited by hand, with no newline at the end.
	if err := os.WriteFile(path, []byte("/a/*"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Add("/b/*"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "/a/*\n/b/*\n" {
		t.Errorf("file: %q", b)
	}

	// A mistake, or nothing left, keeps what is hidden hidden.
	for _, bad := range []string{"not a path\n", "", "# all gone\n", "strict\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.Reload(); err == nil {
			t.Errorf("%q was read", bad)
		} else if bad == "" && !errors.Is(err, ErrFewer) {
			t.Errorf("%q: %v", bad, err)
		}
		if f.Rules().Label("/b/1") == "" {
			t.Errorf("%q: the rules are gone", bad)
		}
		if _, err := f.Add("/c/*"); err == nil && strings.TrimSpace(bad) == "strict" {
			t.Errorf("%q: a rule was added to a file with a mistake", bad)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(); !errors.Is(err, ErrFewer) || !f.Rules().Active() {
		t.Errorf("the file went: %v", err)
	}
}

func TestFileOthersCanChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	path := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(path, []byte("/a/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, nil, false); err == nil {
		t.Error("a file anyone can change was trusted")
	}
	// In a container, whose file it is says nothing.
	if f, err := Open(path, nil, true); err != nil || f.Rules().Len() != 1 {
		t.Errorf("a file mounted into a container: %v", err)
	}
	if _, err := Open(filepath.Dir(path), nil, true); err == nil {
		t.Error("a folder was read as the file")
	}
}

// TestFileReadOnly: a file that can't be written (a mount, or the
// administrator's) says what to do instead.
func TestFileReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("file modes, which don't hold root back")
	}
	path := filepath.Join(t.TempDir(), "hide.txt")
	if err := os.WriteFile(path, []byte("/a/*\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	f, err := Open(path, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Add("/b/*"); err == nil || !strings.Contains(err.Error(), "Add the line /b/* to it yourself") {
		t.Errorf("err = %v", err)
	}
	if f.Rules().Len() != 1 {
		t.Error("a pattern that isn't in the file is in use")
	}
}
