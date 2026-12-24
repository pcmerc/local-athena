package team

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func logKey(t *testing.T, s string) *sealed.Key {
	t.Helper()
	k, err := sealed.NewKey(s, "access log")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writeLog(t *testing.T, dir string, key *sealed.Key, at time.Time, who string, sql ...string) {
	t.Helper()
	l, err := OpenLog(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range sql {
		l.Write(Entry{Time: at.Add(time.Duration(i) * time.Second), Who: who, Method: "POST", Path: "/api/query", Status: 200, SQL: s})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func sqls(list []Entry) string {
	var out []string
	for _, e := range list {
		out = append(out, e.SQL)
	}
	return strings.Join(out, " ")
}

func plainIn(t *testing.T, dir, text string) bool {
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
		if bytes.Contains(b, []byte(text)) {
			return true
		}
	}
	return false
}

func TestSealedLog(t *testing.T) {
	dir, key := t.TempDir(), logKey(t, "one")
	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	// Two plain files, then a run with the key.
	writeLog(t, dir, nil, t0, "alice", "MRN-1", "MRN-2")
	if err := os.Rename(filepath.Join(dir, logFile), filepath.Join(dir, logFile+oldLog)); err != nil {
		t.Fatal(err)
	}
	writeLog(t, dir, nil, t0.Add(time.Minute), "alice", "MRN-3")
	if n, err := SealLog(dir, key); n != 3 || err != nil {
		t.Fatalf("sealed %d, %v", n, err)
	}
	writeLog(t, dir, key, t0.Add(2*time.Minute), "bob", "MRN-4", "MRN-5")
	if plainIn(t, dir, "MRN-") || plainIn(t, dir, "alice") || plainIn(t, dir, "/api/query") {
		t.Error("there is plain text left")
	}
	list, locked, err := ReadLog(dir, key, 0, "")
	if err != nil || locked != 0 || sqls(list) != "MRN-1 MRN-2 MRN-3 MRN-4 MRN-5" {
		t.Fatalf("%s, %d locked, %v", sqls(list), locked, err)
	}
	if list, _, _ := ReadLog(dir, key, 2, "ALICE"); sqls(list) != "MRN-2 MRN-3" {
		t.Errorf("alice's last two: %s", sqls(list))
	}
	seen, locked := LastSeen(dir, key)
	if !seen["alice"].Equal(t0.Add(time.Minute)) || !seen["bob"].Equal(t0.Add(2*time.Minute+time.Second)) || locked != 0 {
		t.Errorf("last seen: %v", seen)
	}

	// Without the key, or with another, its lines are only counted; a run
	// with another adds its own to the same file.
	if list, locked, err := ReadLog(dir, nil, 0, ""); len(list) != 0 || locked != 5 || err != nil {
		t.Errorf("without the key: %s, %d, %v", sqls(list), locked, err)
	}
	two := logKey(t, "two")
	writeLog(t, dir, two, t0.Add(3*time.Minute), "carol", "MRN-6")
	if list, locked, err := ReadLog(dir, two, 0, ""); sqls(list) != "MRN-6" || locked != 5 || err != nil {
		t.Errorf("another key: %s, %d, %v", sqls(list), locked, err)
	}

	// A run without a key in between: what it left joins the rest, in order.
	writeLog(t, dir, nil, t0.Add(4*time.Minute), "alice", "MRN-7")
	writeLog(t, dir, key, t0.Add(5*time.Minute), "bob", "MRN-8")
	want := "MRN-1 MRN-2 MRN-3 MRN-4 MRN-5 MRN-7 MRN-8"
	if list, locked, _ := ReadLog(dir, key, 0, ""); sqls(list) != want || locked != 1 {
		t.Errorf("before: %s, %d locked", sqls(list), locked)
	}
	if n, err := SealLog(dir, key); n != 1 || err != nil {
		t.Fatalf("sealed %d, %v", n, err)
	}
	if list, locked, _ := ReadLog(dir, key, 0, ""); sqls(list) != want || locked != 1 {
		t.Errorf("after: %s, %d locked", sqls(list), locked)
	}
	if plainIn(t, dir, "MRN-") {
		t.Error("there is plain text left")
	}
	if n, err := SealLog(dir, key); n != 0 || err != nil {
		t.Errorf("nothing to seal: %d, %v", n, err)
	}

	// A line cut short by a crash is left out, and doesn't count as locked.
	f, err := os.OpenFile(filepath.Join(dir, sealedLogFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(f, "bG9jYWwt")
	f.Close()
	if list, locked, err := ReadLog(dir, key, 0, ""); sqls(list) != want || locked != 1 || err != nil {
		t.Errorf("a line cut short: %s, %d, %v", sqls(list), locked, err)
	}
}

func TestSealedLogMoves(t *testing.T) {
	dir, key := t.TempDir(), logKey(t, "one")
	l, err := OpenLog(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Entry{Who: "a", SQL: "first"})
	l.size = 2*MaxLogSize - 10
	l.Write(Entry{Who: "a", SQL: "second"})
	l.Close()
	if _, err := os.Stat(filepath.Join(dir, sealedLogFile+oldLog)); err != nil {
		t.Fatal(err)
	}
	if list, _, _ := ReadLog(dir, key, 0, ""); sqls(list) != "first second" {
		t.Errorf("after moving: %s", sqls(list))
	}
}

// A request with a very long path must not hide what comes after it.
func TestLogLongLine(t *testing.T) {
	for _, key := range []*sealed.Key{nil, logKey(t, "one")} {
		dir := t.TempDir()
		l, err := OpenLog(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		l.Write(Entry{Path: "/api/" + strings.Repeat("<", 3<<20), Status: 401})
		l.Write(Entry{Who: "bob", SQL: "after"})
		l.Close()
		list, _, err := ReadLog(dir, key, 0, "")
		if err != nil || len(list) != 2 || list[1].SQL != "after" || len(list[0].Path) > maxLogText+4 {
			t.Errorf("%d entries, %v", len(list), err)
		}
		if fi, err := os.Stat(l.Path()); err != nil || fi.Size() > 100<<10 {
			t.Errorf("%v %v", fi.Size(), err)
		}
	}
	// One that an earlier version wrote whole.
	dir := t.TempDir()
	long := `{"path":"/` + strings.Repeat("x", 3<<20) + `"}` + "\n" + `{"who":"bob","sql":"after"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, logFile), []byte(long), 0o600); err != nil {
		t.Fatal(err)
	}
	if list, _, err := ReadLog(dir, nil, 0, ""); err != nil || len(list) != 2 {
		t.Errorf("%d entries, %v", len(list), err)
	}
	key := logKey(t, "one")
	if n, err := SealLog(dir, key); n != 2 || err != nil {
		t.Errorf("sealed %d, %v", n, err)
	}
	if list, _, err := ReadLog(dir, key, 0, ""); err != nil || len(list) != 2 || list[1].Who != "bob" {
		t.Errorf("%d entries, %v", len(list), err)
	}
}

func TestRenameQueries(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, other := t.TempDir(), t.TempDir()
	for _, q := range [][3]string{{dir, "Jane Doe", "alice"}, {dir, "ref:abc", "bob"}, {dir, "abc", "alice"}, {other, "Jane Doe", "bob"}} {
		if err := s.SetQueryAuthor(q[0], q[1], q[2]); err != nil {
			t.Fatal(err)
		}
	}
	ref := func(n string) string {
		if strings.HasPrefix(n, "ref:") {
			return n
		}
		return "ref:" + n
	}
	for range 2 {
		if err := s.RenameQueries(dir, ref); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(s.QueryAuthors(dir)); got != "map[ref:Jane Doe:alice ref:abc:bob]" {
			t.Errorf("%s", got)
		}
	}
	if err := s.RenameQueries(dir, func(n string) string { return strings.TrimPrefix(n, "ref:abc") }); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(s.QueryAuthors(dir)); got != "map[ref:Jane Doe:alice]" {
		t.Errorf("one forgotten: %s", got)
	}
	if Exists(dir) || !Exists(s.Dir()) {
		t.Error("Exists")
	}
	if got := fmt.Sprint(s.QueryAuthors(other)); got != "map[Jane Doe:bob]" {
		t.Errorf("another folder's: %s", got)
	}
}
