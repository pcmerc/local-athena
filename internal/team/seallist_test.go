package team

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

func TestSealedList(t *testing.T) {
	listKey := func(k string) *sealed.Key {
		t.Helper()
		key, err := sealed.NewKey(strings.Repeat(k, 32), "team list")
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	dir := filepath.Join(t.TempDir(), "team")
	plain, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := plain.Add("Jane", []string{SQL}, "")
	if err != nil {
		t.Fatal(err)
	}
	told := func() bool {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, peopleFile))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(b, []byte("Jane"))
	}
	s, err := OpenSealed(dir, listKey("a"))
	if err != nil {
		t.Fatal(err)
	}
	// Until it is taken over, a list in plain text stays so: a run without
	// the key may be using it.
	if _, err := s.SetRights("Jane", []string{Notes}); err != nil || !told() || HasSealedList(dir) {
		t.Errorf("%v", err)
	}
	if done, err := plain.Encrypt(); done || err != nil || !told() {
		t.Errorf("with no key: %v %v", done, err)
	}
	if done, err := s.Encrypt(); !done || err != nil || told() || !HasSealedList(dir) {
		t.Fatalf("%v %v", done, err)
	}
	if done, err := s.Encrypt(); done || err != nil {
		t.Errorf("again: %v %v", done, err)
	}
	if p, ok := s.Lookup(token); !ok || p.Name != "Jane" || !p.Has(Notes) || p.Has(SQL) {
		t.Errorf("Jane's link: %+v %v", p, ok)
	}
	// Changed by the command line, a store that runs sees it.
	cmd, err := OpenSealed(dir, listKey("a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cmd.Add("Janet", nil, "janet@example.com"); err != nil || told() {
		t.Error(err)
	}
	if _, err := cmd.Revoke("Jane"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(token); ok {
		t.Error("the link still works")
	}
	if p, ok := s.ByEmail("janet@example.com"); !ok || p.Name != "Janet" {
		t.Errorf("%+v %v", p, ok)
	}
	// Without the key nobody gets in, and nothing is changed.
	if _, err := Open(dir); !errors.Is(err, settings.ErrLocked) {
		t.Errorf("no key: %v", err)
	}
	if _, err := OpenSealed(dir, listKey("b")); !errors.Is(err, sealed.ErrKey) {
		t.Errorf("another key: %v", err)
	}
	if _, ok := plain.ByEmail("janet@example.com"); ok {
		t.Error("a store without the key lets someone in")
	}
	if _, _, err := plain.Add("Bob", nil, ""); !errors.Is(err, settings.ErrLocked) || told() {
		t.Errorf("adding with no key: %v", err)
	}

	c, err := sealed.NewChange([]string{strings.Repeat("a", 32)}, strings.Repeat("b", 32), "team list")
	if err != nil {
		t.Fatal(err)
	}
	for _, look := range []bool{true, false} {
		if st, err := RekeyList(dir, c, look); st != sealed.Old || err != nil {
			t.Errorf("look %v: %v %v", look, st, err)
		}
	}
	if st, err := RekeyList(dir, c, false); st != sealed.New || err != nil {
		t.Errorf("again: %v %v", st, err)
	}
	s, err = OpenSealed(dir, listKey("b"))
	if err != nil {
		t.Fatal(err)
	}
	if l, err := s.People(); err != nil || len(l) != 2 {
		t.Errorf("%+v %v", l, err)
	}

	// A new one is encrypted from the start.
	s, err = OpenSealed(filepath.Join(t.TempDir(), "new"), listKey("a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Add("Jane", nil, ""); err != nil || !HasSealedList(s.Dir()) {
		t.Error(err)
	}
}
