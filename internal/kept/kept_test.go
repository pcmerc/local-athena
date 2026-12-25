package kept

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestIsName(t *testing.T) {
	for name, want := range map[string]bool{
		"incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-5xx-over-2.html": true,
		"incident-waf_logs-2026-12-19T08-20-2026-12-19T09-21-alert-1-p95.md":  true,
		"incident-a.html": true,
		"":                false, "incident-.html": false, "incident-..html": false, "incident-a.txt": false, "incident-a.html.exe": false,
		"incident-../x.html": false, "../incident-a.html": false, "incident-a/b.html": false, `incident-a\b.html`: false, "incident-a:b.html": false,
		"incident-a.html\n": false, "Incident-a.html": false, ".incident-a.html": false, "notes.html": false, "incident-é.html": false,
		"incident-" + strings.Repeat("a", 300) + ".html": false,
	} {
		if got := IsName(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}

func TestWriteFile(t *testing.T) {
	dir, other := t.TempDir(), filepath.Join(t.TempDir(), "mine")
	if err := os.WriteFile(other, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link by the report's name is replaced, not written through.
	if err := os.Symlink(other, filepath.Join(dir, "r.html")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, text := range []string{"one", "two"} {
		p, err := WriteFile(dir, "../x/r.html", []byte(text))
		b, _ := os.ReadFile(filepath.Join(dir, "r.html"))
		if err != nil || p != filepath.Join(dir, "r.html") || string(b) != text {
			t.Errorf("%s: %s %v: %q", text, p, err, b)
		}
	}
	if b, _ := os.ReadFile(other); string(b) != "mine" {
		t.Errorf("wrote through a link: %q", b)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "r.html")); err != nil || runtime.GOOS != "windows" && fi.Mode() != 0o600 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("left behind: %v", es)
	}
	if _, err := WriteFile(filepath.Join(dir, "none"), "r.html", []byte("x")); err == nil {
		t.Error("no folder: no error")
	}
}

func TestSharedFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes there")
	}
	for mode, want := range map[fs.FileMode]fs.FileMode{0o700: 0o600, 0o775: 0o600, 0o755 | fs.ModeSetgid: 0o600, 0o770 | fs.ModeSetgid: 0o640} {
		dir := t.TempDir()
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(dir); fi.Mode()&fs.ModeSetgid != mode&fs.ModeSetgid {
			continue // not one of this user's groups
		}
		path, err := WriteFile(dir, "a.html", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("folder %v: %v, %v; want %v", mode, fi.Mode(), err, want)
		}
	}
}

func key(t *testing.T, k string) *sealed.Key {
	t.Helper()
	key, err := sealed.NewKey(strings.Repeat(k, 32), "kept reports")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

const (
	one = "incident-alb_logs-2026-12-19T08-20-2026-12-19T09-21-users-jane-doe-5xx-over-2.html"
	two = "incident-waf_logs-2026-12-20T08-20-2026-12-20T09-21.md"
)

// read is a report's text, or its error.
func read(t *testing.T, s *Store, name string) (string, error) {
	t.Helper()
	r, f, err := s.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != name || r.Size != int64(len(b)) || r.At.IsZero() {
		t.Errorf("%s: %+v, and it has %d bytes", name, r, len(b))
	}
	return string(b), nil
}

func names(t *testing.T, s *Store) (list []string, locked int) {
	t.Helper()
	l, locked, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range l {
		list = append(list, r.Name)
	}
	return list, locked
}

// told lists what is in the folder in plain text of words.
func told(t *testing.T, dir string, words ...string) (out []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		for _, w := range words {
			if strings.Contains(e.Name(), w) || strings.Contains(string(b), w) {
				out = append(out, e.Name()+": "+w)
			}
		}
	}
	return out
}

func put(t *testing.T, dir, name, text string, at time.Time) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
}

// Encrypted ones say nothing without the key, not even what they are called or
// how long that is, and the store with it works as one in plain text does.
func TestSealed(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, key(t, "a"))
	for name, text := range map[string]string{one: "Jane Doe", two: ""} {
		path, err := s.Save(name, text)
		if err != nil || filepath.Dir(path) != dir || !sealedName.MatchString(filepath.Base(path)) {
			t.Fatalf("%s: %s, %v", name, path, err)
		}
	}
	if got := told(t, dir, "Jane", "jane", "alb", "waf", "5xx", "2026"); got != nil {
		t.Errorf("in plain text: %q", got)
	}
	if got, err := read(t, s, one); got != "Jane Doe" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := read(t, s, two); got != "" || err != nil {
		t.Errorf("empty: %q, %v", got, err)
	}
	if r, err := s.Get(one); r.Name != one || r.Size != 8 || err != nil {
		t.Errorf("get: %+v, %v", r, err)
	}
	// Written again, it is the one there is.
	if _, err := s.Save(one, "Again"); err != nil {
		t.Fatal(err)
	}
	if got, _ := read(t, s, one); got != "Again" {
		t.Errorf("again: %q", got)
	}
	if l, locked := names(t, s); len(l) != 2 || locked != 0 {
		t.Errorf("%q, %d locked", l, locked)
	}
	// With no key, or another, they are there, and nothing of them is said.
	for who, other := range map[string]*Store{"no key": New(dir, nil), "another": New(dir, key(t, "b"))} {
		if l, locked := names(t, other); l != nil || locked != 2 {
			t.Errorf("%s: %q, %d locked", who, l, locked)
		}
		if _, err := read(t, other, one); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", who, err)
		}
		if err := other.Delete(one); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: deleting: %v", who, err)
		}
	}
	// By its file's name it isn't one, whoever asks.
	file := s.sealedFile(one)
	if _, err := read(t, s, file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("by its file: %v", err)
	}
	if err := s.Delete(file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("deleting it so: %v", err)
	}
	if err := s.Delete(one); err != nil {
		t.Error(err)
	}
	if l, _ := names(t, s); !slices.Equal(l, []string{two}) {
		t.Errorf("after deleting: %q", l)
	}
	if err := s.Delete(one); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("deleting it again: %v", err)
	}
	if _, err := s.Save("notes.html", "x"); err == nil {
		t.Error("saved what the page can't open")
	}
}

// What was changed, cut short or put in another's place doesn't open.
func TestSealedDamaged(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, key(t, "a"))
	for _, n := range []string{one, two} {
		if _, err := s.Save(n, "text of "+n); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(dir, s.sealedFile(one)), filepath.Join(dir, s.sealedFile(two))
	was, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := os.ReadFile(b)
	head := headSize(s.key)
	flip := func(i int) []byte { c := slices.Clone(was); c[i] ^= 1; return c }
	for how, c := range map[string]struct {
		b      []byte
		listed bool // the part with the name is as it was
	}{
		"another's":             {other, false},
		"the name changed":      {flip(head - 1), false},
		"the text changed":      {flip(len(was) - 1), true},
		"cut short":             {was[:len(was)-1], true},
		"only the name":         {was[:head], true},
		"half the name":         {was[:head/2], false},
		"empty":                 {nil, false},
		"plain":                 {[]byte("<!DOCTYPE html>"), false},
		"another's text":        {append(slices.Clone(was[:head]), other[head:]...), true},
		"another's name":        {append(slices.Clone(other[:head]), was[head:]...), false},
		"the name for the text": {append(slices.Clone(was[:head]), was[:head]...), true},
	} {
		if err := os.WriteFile(a, c.b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := read(t, s, one); !errors.Is(err, sealed.ErrKey) {
			t.Errorf("%s: %v", how, err)
		}
		l, locked := names(t, s)
		if slices.Contains(l, one) != c.listed || (locked == 1) == c.listed {
			t.Errorf("%s: %q, %d locked", how, l, locked)
		}
	}
}

// Plain ones from before are encrypted, with their times, and what isn't a
// report stays as it is.
func TestTakePlain(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	put(t, dir, one, "Jane Doe", at)
	put(t, dir, two, "Jane too", at.Add(time.Hour))
	put(t, dir, "notes.html", "mine", at)
	put(t, dir, ".local-athena-12", "Jane, half", at)
	put(t, dir, ".local-athena-13", "being written", time.Now())
	kept := 2
	if runtime.GOOS != "windows" {
		out := filepath.Join(t.TempDir(), "out")
		if err := os.WriteFile(out, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(out, filepath.Join(dir, "incident-link.html")); err != nil {
			t.Fatal(err)
		}
		kept++
		defer func() {
			if b, err := os.ReadFile(out); string(b) != "x" {
				t.Errorf("through a link: %q %v", b, err)
			}
		}()
	}
	s := New(dir, key(t, "a"))
	// They are listed, and open, before they are taken over.
	if l, locked := names(t, s); !slices.Equal(l, []string{two, one}) || locked != 0 {
		t.Errorf("before: %q, %d", l, locked)
	}
	n, left, err := s.TakePlain()
	if n != 2 || left != nil || err != nil {
		t.Fatalf("%d, %q, %v", n, left, err)
	}
	if got := told(t, dir, "Jane"); got != nil {
		t.Errorf("in plain text: %q", got)
	}
	if es, _ := os.ReadDir(dir); len(es) != 2+kept {
		t.Errorf("there: %v", es)
	}
	l, _, err := s.List(context.Background())
	if err != nil || len(l) != 2 || l[0].Name != two || l[1].Name != one || !l[1].At.Equal(at) || l[1].Size != 8 {
		t.Errorf("after: %+v, %v", l, err)
	}
	if got, _ := read(t, s, one); got != "Jane Doe" {
		t.Errorf("%q", got)
	}
	if n, left, err := s.TakePlain(); n != 0 || left != nil || err != nil {
		t.Errorf("again: %d, %q, %v", n, left, err)
	}

	// Of one that is there both ways, the newer is kept.
	put(t, dir, one, "older", at.Add(-time.Hour))
	put(t, dir, two, "newer", at.Add(2*time.Hour))
	if l, _ := names(t, s); len(l) != 2 {
		t.Errorf("both ways: %q", l)
	}
	if n, _, err := s.TakePlain(); n != 2 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	for name, want := range map[string]string{one: "Jane Doe", two: "newer"} {
		if got, err := read(t, s, name); got != want {
			t.Errorf("%s: %q, want %q (%v)", name, got, want, err)
		}
	}
	// A plain one isn't dropped for one that is damaged.
	if err := os.Truncate(filepath.Join(dir, s.sealedFile(one)), int64(headSize(s.key))+20); err != nil {
		t.Fatal(err)
	}
	put(t, dir, one, "whole", at.Add(-time.Hour))
	if n, left, err := s.TakePlain(); n != 1 || left != nil || err != nil {
		t.Errorf("%d, %q, %v", n, left, err)
	}
	if got, err := read(t, s, one); got != "whole" {
		t.Errorf("%q, %v", got, err)
	}
	// Written by a run with the key, one takes the plain one's place.
	put(t, dir, one, "plain", time.Now())
	if _, err := s.Save(one, "sealed"); err != nil {
		t.Fatal(err)
	}
	if got := told(t, dir, "plain"); got != nil {
		t.Errorf("left in plain text: %q", got)
	}
	if n, _, err := New(filepath.Join(dir, "none"), s.key).TakePlain(); n != 0 || err != nil {
		t.Errorf("no folder: %d, %v", n, err)
	}
}

// Encrypted ones go once they are old, whatever their key is.
func TestClearSealed(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i, k := range []string{"a", "b"} {
		s := New(dir, key(t, k))
		for name, age := range map[string]time.Duration{one: 48 * time.Hour, two: time.Hour} {
			path, err := s.Save(name, "x")
			if err != nil {
				t.Fatal(i, err)
			}
			if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// What other parts of local-athena encrypt has other names.
	put(t, dir, strings.Repeat("a", 32)+".sealed", "a saved query", now.Add(-time.Hour*1000))
	if n, err := New(dir, nil).Clear(24*time.Hour, now); n != 2 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	if l, _ := names(t, New(dir, key(t, "a"))); !slices.Equal(l, []string{two}) {
		t.Errorf("left: %q", l)
	}
	if es, _ := os.ReadDir(dir); len(es) != 3 {
		t.Errorf("left: %v", es)
	}
}

func TestRekey(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	old, now := strings.Repeat("a", 32), strings.Repeat("b", 32)
	c, err := sealed.NewChange([]string{old}, now, "kept reports")
	if err != nil {
		t.Fatal(err)
	}
	if HasSealed(dir) {
		t.Error("none, yet it has")
	}
	was := New(dir, key(t, "a"))
	for name, text := range map[string]string{one: "1", two: "2"} {
		path, err := was.Save(name, text)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := New(dir, key(t, "b")).Save("incident-new.html", "3"); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir, key(t, "c")).Save("incident-lost.html", "4"); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "incident-plain.html", "5", at)
	if !HasSealed(dir) {
		t.Error("HasSealed: no")
	}
	before, _ := os.ReadDir(dir)
	want := map[sealed.State]int{sealed.Old: 2, sealed.New: 1, sealed.Unknown: 1}
	for _, look := range []bool{true, false} {
		n, err := Rekey(context.Background(), dir, c, look)
		if err != nil || n[sealed.Old] != want[sealed.Old] || n[sealed.New] != want[sealed.New] || n[sealed.Unknown] != want[sealed.Unknown] {
			t.Errorf("look %v: %v, %v", look, n, err)
		}
		if es, _ := os.ReadDir(dir); look && !slices.EqualFunc(es, before, func(a, b fs.DirEntry) bool { return a.Name() == b.Name() }) {
			t.Errorf("looking changed it: %v", es)
		}
	}
	s := New(dir, key(t, "b"))
	l, locked := names(t, s)
	if len(l) != 4 || locked != 1 {
		t.Errorf("%q, %d locked", l, locked)
	}
	for name, text := range map[string]string{one: "1", two: "2", "incident-new.html": "3", "incident-plain.html": "5"} {
		if got, err := read(t, s, name); got != text {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if r, err := s.Get(one); err != nil || !r.At.Equal(at) {
		t.Errorf("made at %v, %v", r.At, err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 5 {
		t.Errorf("there: %v", es)
	}
	if n, err := Rekey(context.Background(), dir, c, false); err != nil || n[sealed.New] != 3 || n[sealed.Unknown] != 1 {
		t.Errorf("again: %v, %v", n, err)
	}
}

func TestUnseal(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	keys := sealed.Keys{key(t, "b"), key(t, "a")}
	if u, err := Unseal(context.Background(), filepath.Join(dir, "none"), keys, false); err != nil || u.Done != 0 {
		t.Errorf("no folder: %+v %v", u, err)
	}
	was := New(dir, key(t, "a"))
	for name, text := range map[string]string{one: "1", two: "2", "incident-older.html": "encrypted later", "incident-newer.html": "encrypted earlier"} {
		path, err := was.Save(name, text)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := New(dir, key(t, "c")).Save("incident-lost.html", "4"); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "incident-older.html", "plain", at.Add(-time.Hour))
	put(t, dir, "incident-newer.html", "plain", at.Add(time.Hour))
	put(t, dir, "notes.txt", "mine", at)
	before, _ := os.ReadDir(dir)
	for _, look := range []bool{true, false} {
		if u, err := Unseal(context.Background(), dir, keys, look); err != nil || u.Done != 4 || u.Locked != 1 || len(u.Left) != 0 {
			t.Errorf("look %v: %+v, %v", look, u, err)
		}
		if es, _ := os.ReadDir(dir); look && !slices.EqualFunc(es, before, func(a, b fs.DirEntry) bool { return a.Name() == b.Name() }) {
			t.Errorf("looking changed it: %v", es)
		}
	}
	s := New(dir, nil)
	if l, locked := names(t, s); len(l) != 4 || locked != 1 {
		t.Errorf("%q, %d locked", l, locked)
	}
	for name, text := range map[string]string{one: "1", two: "2", "incident-older.html": "encrypted later", "incident-newer.html": "plain"} {
		if got, err := read(t, s, name); got != text {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if r, err := s.Get(one); err != nil || !r.At.Equal(at) {
		t.Errorf("made at %v, %v", r.At, err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 6 {
		t.Errorf("there: %v", es)
	}

	// Where a report can't be written, it stays encrypted, and is named by
	// its file: what it is called may say too much.
	if _, err := was.Save(one, "changed"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, one)); err == nil {
		t.Error("the plain one is there still, next to a newer one")
	}
	if err := os.MkdirAll(filepath.Join(dir, one, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, one), at, at); err != nil {
		t.Fatal(err)
	}
	if u, err := Unseal(context.Background(), dir, keys, false); err != nil || u.Done != 0 || len(u.Left) != 1 || !HasSealed(dir) {
		t.Errorf("a folder in the way: %+v %v", u, err)
	}
	if text, err := read(t, was, one); text != "changed" {
		t.Errorf("a folder in the way: %q %v", text, err)
	}
}
