package sealed

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A file gets the new key once, keeps its time, and is left as it is when
// neither key opens it, it isn't sealed, or it is only looked at.
func TestChangeFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	was, now, other := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	key := func(k string) *Key {
		t.Helper()
		out, err := NewKey(k, "test")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	put := func(name string, b []byte, err error) {
		t.Helper()
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), b, 0o600)
		}
		if err == nil {
			err = os.Chtimes(filepath.Join(dir, name), at, at)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	text := []byte("saved by quimby")
	b, err := key(was).SealFor(text, "a")
	put("a", b, err)
	b, err = key(was).Seal(text)
	put("whole", b, err)
	b, err = key(other).SealFor(text, "x")
	put("x", b, err)
	put("plain", text, nil)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}

	c, err := NewChange([]string{was}, now, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, look := range []bool{true, false, false} {
		for file, name := range map[string]string{"a": "a", "whole": ""} {
			before := read(file)
			want := Old
			if _, _, st, err := c.Open(before, name); err != nil {
				t.Fatal(err)
			} else if st == New {
				want = New
			}
			st, err := c.File(root, file, name, look)
			if err != nil || st != want {
				t.Errorf("%s, look %v: %v %v, want %v", file, look, st, err, want)
			}
			if same := bytes.Equal(before, read(file)); same != (look || want == New) {
				t.Errorf("%s, look %v: the same is %v", file, look, same)
			}
			if fi, err := os.Stat(filepath.Join(dir, file)); err != nil || !fi.ModTime().Equal(at) {
				t.Errorf("%s: its time: %v %v", file, fi.ModTime(), err)
			}
		}
	}
	if got, err := key(now).OpenFor(read("a"), "a"); err != nil || !bytes.Equal(got, text) {
		t.Errorf("with the new key: %q %v", got, err)
	}
	if _, err := key(was).OpenFor(read("a"), "a"); !errors.Is(err, ErrKey) {
		t.Errorf("with the old one: %v", err)
	}

	for name, want := range map[string]error{"x": nil, "plain": ErrNotSealed, "none": os.ErrNotExist} {
		if st, err := c.File(root, name, name, false); st != Unknown || !errors.Is(err, want) {
			t.Errorf("%s: %v %v, want %v", name, st, err, want)
		}
	}
	if _, err := c.File(root, "sub", "sub", false); err == nil {
		t.Error("a folder was read as a file")
	}
	// A file moved to another name isn't taken for that one's.
	put("moved", read("a"), nil)
	if st, _ := c.File(root, "moved", "moved", false); st != Unknown {
		t.Errorf("moved: %v", st)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".rekey-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestKeys(t *testing.T) {
	ks, err := NewKeys([]string{"one", "two"}, "notes")
	if err != nil || len(ks) != 2 {
		t.Fatal(ks, err)
	}
	for i, want := range []error{nil, nil, ErrKey} {
		k, err := NewKey([]string{"one", "two", "three"}[i], "notes")
		if err != nil {
			t.Fatal(err)
		}
		a, err1 := k.Seal([]byte("Jane"))
		b, err2 := k.SealFor([]byte("Jane"), "x")
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		text := "Jane"
		if want != nil {
			text = ""
		}
		if got, err := ks.Open(a, ""); string(got) != text || !errors.Is(err, want) {
			t.Errorf("%d: %q %v", i, got, err)
		}
		if got, err := ks.Open(b, "x"); string(got) != text || !errors.Is(err, want) {
			t.Errorf("%d for x: %q %v", i, got, err)
		}
		if got, err := ks.Open(b, "y"); got != nil || !errors.Is(err, ErrKey) {
			t.Errorf("%d for another name: %q %v", i, got, err)
		}
	}
	if _, err := ks.Open([]byte("plain"), ""); !errors.Is(err, ErrNotSealed) {
		t.Errorf("not sealed: %v", err)
	}
	if _, err := (Keys)(nil).Open(nil, ""); !errors.Is(err, ErrKey) {
		t.Errorf("no keys: %v", err)
	}
}
