package settings

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func key(t *testing.T, k string) *sealed.Key {
	t.Helper()
	key, err := sealed.NewKey(strings.Repeat(k, 32), "allowlist")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSeal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new", "list.txt")
	s := Seal{Key: key(t, "a"), Own: true}
	if done, err := s.TakeOver(path); done || err != nil {
		t.Errorf("no file: %v %v", done, err)
	}
	if err := s.Write(path, nil, []byte("Jane Doe\r\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte("Jane")) || !IsSealed(path) {
		t.Errorf("%q %v", b, err)
	}
	if len(b) > len("Jane Doe\r\n")+Overhead {
		t.Errorf("%d bytes longer", len(b)-10)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi.Mode(), err)
	}
	if got, was, err := s.Open(b); string(got) != "Jane Doe\r\n" || !was || err != nil {
		t.Errorf("%q %v %v", got, was, err)
	}
	// Without the key it is said to be encrypted: it isn't an empty file.
	if got, was, err := (Seal{}).Open(b); got != nil || !was || !errors.Is(err, ErrLocked) {
		t.Errorf("no key: %q %v %v", got, was, err)
	}
	if got, was, err := (Seal{Key: key(t, "b")}).Open(b); got != nil || !was || !errors.Is(err, sealed.ErrKey) {
		t.Errorf("another key: %q %v %v", got, was, err)
	}
	if got, was, err := s.Open([]byte("plain")); string(got) != "plain" || was || err != nil {
		t.Errorf("plain: %q %v %v", got, was, err)
	}
	if err := (Seal{}).Write(path, b, nil); !errors.Is(err, ErrLocked) {
		t.Errorf("writing with no key: %v", err)
	}
	// Not over what somebody else wrote meanwhile.
	for _, was := range [][]byte{nil, []byte("Jane Doe\r\n"), b[:len(b)-1], append(bytes.Clone(b), 0)} {
		if err := errors.Join(s.Write(path, was, nil), WritePlain(path, was, nil)); err == nil || err.Error() != ErrChanged.Error()+"\n"+ErrChanged.Error() {
			t.Errorf("another file there: %v", err)
		}
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, b) {
		t.Error("it was written")
	}
	if err := WritePlain(path, b, []byte("plain")); err != nil || IsSealed(path) {
		t.Errorf("%v", err)
	}
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Errorf("left behind: %v", es)
	}
	if IsSealed(dir) || IsSealed(filepath.Join(dir, "none")) {
		t.Error("a folder, or nothing, is encrypted")
	}
}

func TestLock(t *testing.T) {
	name := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(name)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error)
	go func() {
		unlock, err := Lock(name)
		if err == nil {
			unlock()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Errorf("had it twice: %v", err)
	case <-time.After(50 * time.Millisecond):
		unlock()
		if err := <-got; err != nil {
			t.Error(err)
		}
	}
	// What a crash left.
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(name, old, old); err != nil {
		t.Fatal(err)
	}
	if unlock, err = Lock(name); err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("it is still there: %v", err)
	}
}

func TestTakeOver(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.txt")
	k := key(t, "a")
	for _, c := range []struct {
		s    Seal
		want bool
	}{{Seal{}, false}, {Seal{Key: k}, false}, {Seal{Own: true}, false}, {Seal{Key: k, Own: true}, true}, {Seal{Key: k, Own: true}, false}} {
		if c.s.New() != (c.s.Own && c.s.Key != nil) {
			t.Errorf("%+v: new ones: %v", c.s, c.s.New())
		}
		was := IsSealed(path)
		if !was {
			if err := os.WriteFile(path, []byte("Jane"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if done, err := c.s.TakeOver(path); done != c.want || err != nil || IsSealed(path) != (was || c.want) {
			t.Errorf("%+v: %v %v", c.s, done, err)
		}
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte("Jane")) {
		t.Errorf("%q", b)
	}
	if runtime.GOOS == "windows" {
		return
	}

	// Reached by a link, the file it leads to is encrypted, and it is a link
	// still.
	real, link := filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")
	if err := os.WriteFile(real, []byte("Jane"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if done, err := (Seal{Key: k, Own: true}).TakeOver(link); !done || err != nil || !IsSealed(real) {
		t.Errorf("%v %v", done, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("the link: %v %v", fi.Mode(), err)
	}

	// Where nothing can be put next to it, it stays as it is, whole.
	if os.Getuid() == 0 {
		return // who can write anywhere
	}
	ro := t.TempDir()
	path = filepath.Join(ro, "list.txt")
	if err := os.WriteFile(path, []byte("Jane"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(ro, 0o700)
	if done, err := (Seal{Key: k, Own: true}).TakeOver(path); done || err == nil {
		t.Errorf("%v %v", done, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "Jane" {
		t.Errorf("%q", b)
	}
}

func TestUnseal(t *testing.T) {
	dir := t.TempDir()
	path, keys := filepath.Join(dir, "list.txt"), sealed.Keys{key(t, "b"), key(t, "a")}
	if u, err := Unseal(path, keys, false); err != nil || u.Done+u.Locked != 0 {
		t.Errorf("no file: %+v %v", u, err)
	}
	if err := (Seal{Key: key(t, "a")}).Write(path, nil, []byte("Jane Doe\r\n")); err != nil {
		t.Fatal(err)
	}
	if u, err := Unseal(path, keys[:1], false); err != nil || u.Done != 0 || u.Locked != 1 || !IsSealed(path) {
		t.Errorf("another key: %+v %v", u, err)
	}
	if u, err := Unseal(path, keys, true); err != nil || u.Done != 1 || !IsSealed(path) {
		t.Errorf("a look: %+v %v", u, err)
	}
	if u, err := Unseal(path, keys, false); err != nil || u.Done != 1 || u.Locked+len(u.Left) != 0 {
		t.Errorf("%+v %v", u, err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "Jane Doe\r\n" {
		t.Errorf("%q %v", b, err)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi.Mode(), err)
	}
	if u, err := Unseal(path, keys, false); err != nil || u.Done+u.Locked != 0 {
		t.Errorf("again: %+v %v", u, err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("left behind: %v", es)
	}
}
