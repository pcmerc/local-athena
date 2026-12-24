package queries

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func testKey(t *testing.T, s string) *sealed.Key {
	t.Helper()
	k, err := sealed.NewKey(s, "queries")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func names(t *testing.T, s *Store) (out []string, locked int) {
	t.Helper()
	qs, locked, err := s.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range qs {
		if q.SQL != "" {
			t.Errorf("the list has %s's SQL", q.Name)
		}
		out = append(out, q.Name)
	}
	return out, locked
}

// noText fails if a file under dir has text in it, or in its name.
func noText(t *testing.T, dir string, text ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range text {
			if strings.Contains(strings.ToLower(e.Name()), strings.ToLower(s)) || bytes.Contains(bytes.ToLower(b), []byte(strings.ToLower(s))) {
				t.Errorf("%s has %q in plain text", e.Name(), s)
			}
		}
	}
}

func TestSealedStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queries")
	s := NewSealed(dir, testKey(t, "one"))
	if got, _ := names(t, s); len(got) != 0 {
		t.Fatalf("before any save: %v", got)
	}
	sql := "-- Visits of Jane Doe\n-- panel: bar\nSELECT count(*) FROM alb_logs WHERE request_url LIKE '%MRN-4471%'"
	q, err := s.Save("Jane Doe", sql, false)
	if err != nil {
		t.Fatal(err)
	}
	if q.Name != "Jane Doe" || q.SQL != sql+"\n" || q.Description != "Visits of Jane Doe" || q.Panel != "bar" || q.Size != int64(len(sql)+1) || q.Modified.IsZero() {
		t.Errorf("saved: %+v", q)
	}
	if _, err := s.Save("abc", "select 1", false); err != nil {
		t.Fatal(err)
	}
	noText(t, dir, "jane", "MRN-4471", "abc", "alb_logs")
	if _, err := s.Save("Jane Doe", "select 2", false); !errors.Is(err, ErrExists) {
		t.Errorf("saved over: %v", err)
	}
	if q, err := s.Save("Jane Doe", "select 2", true); err != nil || q.SQL != "select 2\n" {
		t.Errorf("replaced: %+v %v", q, err)
	}
	if got, locked := names(t, s); !slices.Equal(got, []string{"abc", "Jane Doe"}) || locked != 0 {
		t.Errorf("list: %v, %d locked", got, locked)
	}
	big := strings.Repeat("x", MaxSize-1)
	if q, err := s.Save(strings.Repeat("n", MaxName), big, false); err != nil || q.SQL != big+"\n" {
		t.Errorf("the longest: %v", err)
	}
	if err := s.Delete(strings.Repeat("n", MaxName)); err != nil {
		t.Error(err)
	}

	// Without the key, or with another, they are only counted.
	plain, other := New(dir), NewSealed(dir, testKey(t, "two"))
	for _, x := range []*Store{plain, other} {
		if got, locked := names(t, x); len(got) != 0 || locked != 2 {
			t.Errorf("without the key: %v, %d locked", got, locked)
		}
		if _, err := x.Get("abc"); !errors.Is(err, ErrNotFound) {
			t.Errorf("without the key: %v", err)
		}
	}
	// And each key has its own by a name.
	if _, err := other.Save("abc", "select 'two'", false); err != nil {
		t.Fatal(err)
	}
	if q, _ := s.Get("abc"); q.SQL != "select 1\n" {
		t.Errorf("another key's save changed this one's: %q", q.SQL)
	}
	if got, locked := names(t, other); !slices.Equal(got, []string{"abc"}) || locked != 2 {
		t.Errorf("with two keys: %v, %d locked", got, locked)
	}

	// One file can't be passed off as another, and a damaged one is not read.
	a, b := filepath.Join(dir, s.file("abc")), filepath.Join(dir, s.file("Jane Doe"))
	was, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, was, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("Jane Doe"); !errors.Is(err, sealed.ErrKey) {
		t.Errorf("a file moved over another: %v", err)
	}
	if got, locked := names(t, s); !slices.Equal(got, []string{"abc"}) || locked != 2 {
		t.Errorf("list: %v, %d locked", got, locked)
	}
	if err := s.Delete("Jane Doe"); err != nil {
		t.Error(err)
	}

	if s.Ref("abc") == "abc" || !IsRef(s.Ref("abc")) || s.Ref(s.Ref("abc")) != s.Ref("abc") || plain.Ref("abc") != "abc" || ValidName(s.Ref("abc")) == nil {
		t.Errorf("refs: %q %q", s.Ref("abc"), plain.Ref("abc"))
	}
}

func TestTakePlain(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	plain := New(dir)
	for n, sql := range map[string]string{"errors": "select 'plain'", "same": "select 1", "Jane Doe": "-- MRN-4471\nselect 1"} {
		if _, err := plain.Save(n, sql, false); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "Jane Doe.sql"), at, at); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string, age time.Duration) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Now().Add(-age), time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	write("a (1).sql", "select 3", 0)
	write("big.sql", strings.Repeat("x", MaxSize+1), 0)
	write("notes.txt", "mine", 0)
	write(".save-00.tmp", "select 'cut off MRN-1'", 2*time.Hour)
	write(".save-01.tmp", "select 'going on'", 0)

	s := NewSealed(dir, testKey(t, "one"))
	for n, sql := range map[string]string{"errors": "select 'sealed'", "same": "select 1"} {
		if _, err := s.Save(n, sql, false); err != nil {
			t.Fatal(err)
		}
	}
	taken, left, err := s.TakePlain()
	slices.SortFunc(taken, func(a, b Taken) int { return strings.Compare(a.Was, b.Was) })
	if want := []Taken{{"Jane Doe", "Jane Doe", false}, {"errors", "errors 2", false}, {"same", "same", true}}; err != nil || !slices.Equal(taken, want) {
		t.Fatalf("took %v, %v", taken, err)
	}
	if !s.HasPlain("big") || s.HasPlain("same") || s.HasPlain("../notes") {
		t.Error("HasPlain")
	}
	slices.Sort(left)
	if len(left) != 2 || !strings.HasPrefix(left[0], "a (1).sql: ") || !strings.HasPrefix(left[1], "big.sql: ") {
		t.Errorf("left: %q", left)
	}
	if got, _ := names(t, s); !slices.Equal(got, []string{"errors", "errors 2", "Jane Doe", "same"}) {
		t.Errorf("list: %q", got)
	}
	for name, want := range map[string]string{"errors": "select 'sealed'\n", "errors 2": "select 'plain'\n", "same": "select 1\n", "Jane Doe": "-- MRN-4471\nselect 1\n"} {
		if q, err := s.Get(name); err != nil || q.SQL != want {
			t.Errorf("%s: %q %v", name, q.SQL, err)
		}
	}
	if q, _ := s.Get("Jane Doe"); !q.Modified.Equal(at) {
		t.Errorf("saved at %v, want %v", q.Modified, at)
	}
	noText(t, dir, "MRN-", "jane", "select 1", "'plain'")
	for _, f := range []string{"notes.txt", ".save-01.tmp", "a (1).sql", "big.sql"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
	// Again: nothing new, and nothing twice.
	if n, _, err := s.TakePlain(); n != nil || err != nil {
		t.Errorf("again: %v %v", n, err)
	}
	if n, left, err := NewSealed(filepath.Join(dir, "nope"), testKey(t, "one")).TakePlain(); n != nil || left != nil || err != nil {
		t.Errorf("no folder: %v %v %v", n, left, err)
	}
	if _, _, err := New(dir).TakePlain(); err == nil {
		t.Error("took over without a key")
	}
}

func TestTakePlainLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights there")
	}
	dir, else_ := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(else_, "x.sql")
	if err := os.WriteFile(target, []byte("select 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "x.sql")); err != nil {
		t.Fatal(err)
	}
	n, left, err := NewSealed(dir, testKey(t, "one")).TakePlain()
	if n != nil || len(left) != 1 || err != nil {
		t.Errorf("a link: %v %v %v", n, left, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Error(err)
	}
}

func TestFreeNameLong(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "q")
	long := strings.Repeat("n", MaxName)
	s := NewSealed(dir, testKey(t, "one"))
	if _, err := s.Save(long, "select 1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir).Save(long, "select 2", false); err != nil {
		t.Fatal(err)
	}
	if n, left, err := s.TakePlain(); len(n) != 1 || left != nil || err != nil {
		t.Fatalf("%v %v %v", n, left, err)
	}
	if q, err := s.Get(long[:MaxName-2] + " 2"); err != nil || q.SQL != "select 2\n" {
		t.Errorf("%+v %v", q, err)
	}
}
