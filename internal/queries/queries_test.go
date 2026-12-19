package queries

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, n := range []string{"a", "slow targets", "5xx-by-path", "v1.2_report", "A.b-c d_e", strings.Repeat("x", MaxName), "console", "com10"} {
		if err := ValidName(n); err != nil {
			t.Errorf("ValidName(%q) = %v, want ok", n, err)
		}
	}
	for _, n := range []string{"", " ", "../x", "a/b", `a\b`, ".hidden", "-x", "_x", " a", "a ", "a.", "a..",
		"CON", "con.txt", "lpt1", "Nul ", "aux.sql", "café", "a\x00b", "a\nb", "a:b", "a*b", "a?b", `a"b`, "a<b",
		strings.Repeat("x", MaxName+1)} {
		if err := ValidName(n); err == nil {
			t.Errorf("ValidName(%q) = nil, want an error", n)
		}
	}
}

func TestStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cfg", "queries")
	s := New(dir)
	if qs, err := s.List(); err != nil || len(qs) != 0 {
		t.Fatalf("List before any save = %v, %v", qs, err)
	}
	if _, err := s.Get("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get before any save = %v", err)
	}
	if err := s.Delete("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete before any save = %v", err)
	}

	q, err := s.Save("Slow targets", "-- Targets slower than 1s\nSELECT 1", false)
	if err != nil {
		t.Fatal(err)
	}
	if q.SQL != "-- Targets slower than 1s\nSELECT 1\n" || q.Description != "Targets slower than 1s" || q.Size != int64(len(q.SQL)) {
		t.Fatalf("saved %+v", q)
	}
	if _, err := s.Save("abc", "select 2;\n", false); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "abc.sql"): 0o600} {
			fi, err := os.Stat(path)
			if err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s mode = %v, %v; want %v", path, fi.Mode().Perm(), err, want)
			}
		}
	}

	if _, err := s.Save("abc", "select 3", false); !errors.Is(err, ErrExists) {
		t.Fatalf("save over without replace = %v", err)
	}
	if q, err := s.Save("abc", "select 3", true); err != nil || q.SQL != "select 3\n" {
		t.Fatalf("replace = %+v, %v", q, err)
	}
	qs, err := s.List()
	if err != nil || len(qs) != 2 || qs[0].Name != "abc" || qs[1].Name != "Slow targets" || qs[0].SQL != "" ||
		qs[1].Description != "Targets slower than 1s" {
		t.Fatalf("List = %+v, %v", qs, err)
	}
	if q, err := s.Get("Slow targets"); err != nil || q.SQL != "-- Targets slower than 1s\nSELECT 1\n" {
		t.Fatalf("Get = %+v, %v", q, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Errorf("files left in the folder: %v", ents)
	}

	if err := s.Delete("abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("abc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v", err)
	}

	for name, sql := range map[string]string{"../evil": "select 1", "ok": "", "ok2": "  \n", "ok3": "select '\x00'",
		"ok4": "select '\xff'", "ok5": strings.Repeat("x", MaxSize)} {
		if _, err := s.Save(name, sql, true); err == nil {
			t.Errorf("Save(%q, %.20q) = nil, want an error", name, sql)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.sql")); err == nil {
		t.Error("a name escaped the folder")
	}
}

func TestDescribe(t *testing.T) {
	for in, want := range map[string]string{
		"-- Hello\nselect 1":             "Hello",
		"\ufeff--- Hi there --\n":        "Hi there --",
		"select 1 -- not this":           "",
		"\n-- second line":               "",
		"--\x1b[31mred\x07":              "[31mred",
		"-- " + strings.Repeat("é", 300): strings.Repeat("é", maxDesc-1) + "…",
	} {
		if got := describe([]byte(in)); got != want {
			t.Errorf("describe(%.30q) = %q, want %q", in, got, want)
		}
	}
}

func TestLinksAndOddFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need extra rights on Windows")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "q")
	outside := filepath.Join(base, "secret.sql")
	if err := os.WriteFile(outside, []byte("-- secret\nselect 'secret'"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(dir)
	if _, err := s.Save("real", "select 1", false); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.sql")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.sql", filepath.Join(dir, "inside.sql")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.sql"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad name!.sql"), []byte("select 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	qs, err := s.List()
	if err != nil || len(qs) != 1 || qs[0].Name != "real" {
		t.Fatalf("List = %+v, %v; want only real", qs, err)
	}
	for _, n := range []string{"link", "inside", "sub"} {
		if q, err := s.Get(n); err == nil || strings.Contains(q.SQL, "secret") {
			t.Errorf("Get(%q) = %+v, nil; want an error", n, q)
		}
		if _, err := s.Save(n, "select 2", true); err == nil {
			t.Errorf("Save(%q) over a link or folder = nil, want an error", n)
		}
		if err := s.Delete(n); err == nil {
			t.Errorf("Delete(%q) = nil, want an error", n)
		}
	}
	if b, _ := os.ReadFile(outside); !strings.Contains(string(b), "secret") {
		t.Error("the file outside was changed")
	}

	big := filepath.Join(dir, "big.sql")
	if err := os.WriteFile(big, make([]byte, MaxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("big"); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("Get(big) = %v", err)
	}

	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil || !strings.Contains(err.Error(), "chmod o-w") {
		t.Errorf("List in a folder anyone can write to = %v", err)
	}
	if _, err := s.Save("x", "select 1", false); err == nil {
		t.Error("Save in a folder anyone can write to = nil")
	}
	os.Chmod(dir, 0o700)
}

// A query someone else could have written is not run, as ssh does with
// keys: a folder or a file anyone can change is refused.
func TestSharedQueriesRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits to check on Windows")
	}
	dir := filepath.Join(t.TempDir(), "q")
	s := New(dir)
	if _, err := s.Save("count", "SELECT 1", false); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "count.sql")
	os.Chmod(f, 0o666)
	if _, err := s.Get("count"); err == nil || !strings.Contains(err.Error(), "not run") {
		t.Fatalf("a query anyone can change: %v", err)
	}
	if qs, _ := s.List(); len(qs) != 0 {
		t.Fatalf("listed: %+v", qs)
	}
	os.Chmod(f, 0o600)
	if _, err := s.Get("count"); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o777)
	if _, err := s.Get("count"); err == nil {
		t.Fatal("a folder anyone can change")
	}
}

func TestPanelOf(t *testing.T) {
	for sql, want := range map[string]string{
		"-- Errors\n-- panel: bar\nSELECT 1":    "bar",
		"-- panel: LINE\nSELECT 1":              "line",
		"\ufeff\n-- x\n\n--panel:\nSELECT 1":    "table",
		"-- panel: pie\nSELECT 1":               "pie",
		"SELECT 1\n-- panel: bar":               "",
		"-- panel: bar chart\nSELECT 1":         "",
		"-- a panel: bar, said someone\nSELECT": "",
		"":                                      "",
	} {
		if got := PanelOf(sql); got != want {
			t.Errorf("%q: %q, want %q", sql, got, want)
		}
	}
	if d := describe([]byte("-- panel: bar\nSELECT 1")); d != "" {
		t.Errorf("the panel line became the description: %q", d)
	}
	s := New(t.TempDir())
	if _, err := s.Save("pinned", "-- Slow paths\n-- panel: bar\nSELECT 1", false); err != nil {
		t.Fatal(err)
	}
	l, err := s.List()
	if err != nil || len(l) != 1 || l[0].Panel != "bar" || l[0].Description != "Slow paths" {
		t.Fatalf("%v %+v", err, l)
	}
}
