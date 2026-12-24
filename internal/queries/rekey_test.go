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
