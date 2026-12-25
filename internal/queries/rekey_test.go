package queries

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestRekey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queries")
	c, err := sealed.NewChange([]string{"old"}, "new", "queries")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Rekey(dir, c, false, nil); err != nil || len(n) != 0 || HasSealed(dir) {
		t.Fatalf("no folder: %v %v", n, err)
	}
	was, now, other := NewSealed(dir, testKey(t, "old")), NewSealed(dir, testKey(t, "new")), NewSealed(dir, testKey(t, "other"))
	save := func(s *Store, name, sql string) {
		t.Helper()
		if _, err := s.Save(name, sql, false); err != nil {
			t.Fatal(err)
		}
	}
	save(was, "Jane Doe", "-- panel: bar\nselect 'MRN-1'")
	save(was, "errors", "select 'old'")
	save(was, "same", "select 1")
	save(now, "errors", "select 'new'") // as another folder's change left it
	save(now, "same", "select 1")
	save(other, "whose", "select 2")
	save(New(dir), "plain", "select 3")
	old := time.Now().Add(-72 * time.Hour).Truncate(time.Second)
	jane := filepath.Join(dir, was.file("Jane Doe"))
	if err := os.Chtimes(jane, old, old); err != nil {
		t.Fatal(err)
	}
	if !HasSealed(dir) {
		t.Error("none are sealed")
	}

	count := func(what string, n map[sealed.State]int, err error, old, now int) {
		t.Helper()
		if err != nil || n[sealed.Old] != old || n[sealed.New] != now || n[sealed.Unknown] != 1 {
			t.Errorf("%s: %v %v", what, n, err)
		}
	}
	n, err := Rekey(dir, c, true, func([]Moved) error { t.Error("told of moves"); return nil })
	count("a look", n, err, 3, 2)
	if l, _ := names(t, was); len(l) != 3 {
		t.Errorf("after a look: %v", l)
	}

	// Cut short before the old ones go: they are all there still.
	cut := errors.New("cut")
	var first []Moved
	if _, err := Rekey(dir, c, false, func(m []Moved) error { first = m; return cut }); !errors.Is(err, cut) || len(first) != 3 {
		t.Fatalf("cut short: %v %v", first, err)
	}
	if q, err := was.Get("Jane Doe"); err != nil || q.SQL != "-- panel: bar\nselect 'MRN-1'\n" {
		t.Errorf("cut short: %+v %v", q, err)
	}

	var moved []Moved
	n, err = Rekey(dir, c, false, func(m []Moved) error { moved = m; return nil })
	if err != nil || n[sealed.Old] != 3 {
		t.Fatalf("%v %v", n, err)
	}
	want := []Moved{{was.Ref("Jane Doe"), now.Ref("Jane Doe")}, {was.Ref("errors"), now.Ref("errors 2")}, {was.Ref("same"), now.Ref("same")}}
	for _, w := range want {
		if !slices.Contains(moved, w) {
			t.Errorf("%v isn't among the moves %v", w, moved)
		}
	}
	for name, sql := range map[string]string{"Jane Doe": "-- panel: bar\nselect 'MRN-1'\n", "errors": "select 'new'\n", "errors 2": "select 'old'\n", "same": "select 1\n"} {
		if q, err := now.Get(name); err != nil || q.SQL != sql {
			t.Errorf("%s: %+v %v", name, q, err)
		}
	}
	if q, err := now.Get("Jane Doe"); err != nil || !q.Modified.Equal(old) || q.Panel != "bar" {
		t.Errorf("%+v %v", q, err)
	}
	for _, name := range []string{"Jane Doe", "errors", "same"} {
		if _, err := was.Get(name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s with the old key: %v", name, err)
		}
	}
	if q, err := other.Get("whose"); err != nil || q.SQL != "select 2\n" {
		t.Errorf("another key's: %+v %v", q, err)
	}
	if q, err := New(dir).Get("plain"); err != nil || q.SQL != "select 3\n" {
		t.Errorf("a plain one: %+v %v", q, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 6 {
		t.Errorf("the folder has %v", ents)
	}
	noText(t, dir, "Jane", "MRN-1")
	n, err = Rekey(dir, c, false, func([]Moved) error { t.Error("told of moves"); return nil })
	count("again", n, err, 0, 4)
}

func TestUnseal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queries")
	keys := sealed.Keys{testKey(t, "new"), testKey(t, "old")}
	if u, err := Unseal(dir, keys, false, nil); err != nil || u.Done+u.Locked != 0 {
		t.Fatalf("no folder: %+v %v", u, err)
	}
	was, plain := NewSealed(dir, keys[1]), New(dir)
	save := func(s *Store, name, sql string) {
		t.Helper()
		if _, err := s.Save(name, sql, false); err != nil {
			t.Fatal(err)
		}
	}
	save(was, "Jane Doe", "-- panel: bar\nselect 'MRN-1'")
	save(was, "errors", "select 'encrypted'")
	save(was, "same", "select 1")
	save(was, "folder", "select 2")
	save(plain, "errors", "select 'plain'")
	save(plain, "same", "select 1")
	save(NewSealed(dir, testKey(t, "other")), "whose", "select 3")
	// Something that isn't a query is in the way of one.
	if err := os.Mkdir(filepath.Join(dir, "folder.sql"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-72 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(filepath.Join(dir, was.file("Jane Doe")), old, old); err != nil {
		t.Fatal(err)
	}
	if u, err := Unseal(dir, keys, true, func([]Moved) error { t.Error("told of moves"); return nil }); err != nil || u.Done != 4 || u.Locked != 1 {
		t.Errorf("a look: %+v %v", u, err)
	}
	// Cut short before the encrypted ones go: they are all there still, and
	// nothing comes twice.
	cut := errors.New("cut")
	if _, err := Unseal(dir, keys, false, func([]Moved) error { return cut }); !errors.Is(err, cut) {
		t.Fatalf("cut short: %v", err)
	}
	if l, _ := names(t, was); len(l) != 4 {
		t.Errorf("cut short: %v", l)
	}
	var moved []Moved
	u, err := Unseal(dir, keys, false, func(m []Moved) error { moved = m; return nil })
	if err != nil || u.Done != 4 || u.Locked != 1 || len(u.Left) != 0 {
		t.Fatalf("%+v %v", u, err)
	}
	for _, w := range []Moved{{was.Ref("Jane Doe"), "Jane Doe"}, {was.Ref("errors"), "errors 2"}, {was.Ref("same"), "same"}, {was.Ref("folder"), "folder 2"}} {
		if !slices.Contains(moved, w) {
			t.Errorf("%v isn't among the moves %v", w, moved)
		}
	}
	for name, sql := range map[string]string{"Jane Doe": "-- panel: bar\nselect 'MRN-1'\n", "errors": "select 'plain'\n", "errors 2": "select 'encrypted'\n", "same": "select 1\n", "folder 2": "select 2\n"} {
		if q, err := plain.Get(name); err != nil || q.SQL != sql {
			t.Errorf("%s: %+v %v", name, q, err)
		}
	}
	if q, err := plain.Get("Jane Doe"); err != nil || !q.Modified.Equal(old) || q.Panel != "bar" {
		t.Errorf("%+v %v", q, err)
	}
	if l, locked := names(t, plain); len(l) != 5 || locked != 1 {
		t.Errorf("there are %v, and %d locked", l, locked)
	}
	if u, err := Unseal(dir, keys, false, nil); err != nil || u.Done != 0 || u.Locked != 1 {
		t.Errorf("again: %+v %v", u, err)
	}
}
