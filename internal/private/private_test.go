package private

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "q.sql")
	if err := os.WriteFile(f, []byte("SELECT 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(f); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(f); err == nil {
		t.Error("a file passed as a folder")
	}
	if err := CheckDir(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.sql")
		if err := os.Symlink(f, link); err != nil {
			t.Fatal(err)
		}
		if err := CheckFile(link); err == nil {
			t.Error("a link passed as a file")
		}
		// A link to a folder counts as the folder.
		dl := filepath.Join(t.TempDir(), "dl")
		if err := os.Symlink(dir, dl); err != nil {
			t.Fatal(err)
		}
		if err := CheckDir(dl); err != nil {
			t.Errorf("a link to a private folder: %v", err)
		}
		for _, mode := range []os.FileMode{0o777, 0o703} {
			os.Chmod(dir, mode)
			if err := CheckDir(dir); !errors.Is(err, ErrNotPrivate) {
				t.Errorf("mode %v: %v", mode, err)
			}
		}
		os.Chmod(dir, 0o700)
		os.Chmod(f, 0o666)
		if err := CheckFile(f); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("a file anyone can change: %v", err)
		}
		// Group write in the user's own group is fine.
		os.Chmod(f, 0o660)
		if fi, _ := os.Stat(f); fileGid(fi) == os.Getgid() {
			if err := CheckFile(f); err != nil {
				t.Errorf("group write, own group: %v", err)
			}
		}
		if os.Getuid() != 0 {
			// Owned by someone else: root's /.
			if err := CheckDir("/"); !errors.Is(err, ErrNotPrivate) {
				t.Errorf("/: %v", err)
			}
		}
	}
}
