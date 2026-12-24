package team

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestRekeyLog(t *testing.T) {
	dir := t.TempDir()
	c, err := sealed.NewChange([]string{"before", "one"}, "two", "access log")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RekeyLog(dir, c, false); err != nil || len(n) != 0 || HasSealedLog(dir) {
		t.Fatalf("no log: %v %v", n, err)
	}
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	writeLog(t, dir, logKey(t, "one"), at.Add(-time.Hour), "ann", "Q1", "Q2")
	path := filepath.Join(dir, sealedLogFile)
	if err := os.Rename(path, path+oldLog); err != nil {
		t.Fatal(err)
	}
	writeLog(t, dir, logKey(t, "one"), at, "ann", "Q3", strings.Repeat("Q4", 500))
	writeLog(t, dir, logKey(t, "other"), at, "bob", "Q5")
	writeLog(t, dir, logKey(t, "before"), at, "ann", "Q6")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("cut short")
	f.Close()
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	if !HasSealedLog(dir) {
		t.Error("there is none")
	}
	for i, want := range []map[sealed.State]int{
		{sealed.Old: 5, sealed.Unknown: 1}, {sealed.Old: 5, sealed.Unknown: 1}, {sealed.New: 5, sealed.Unknown: 1}} {
		n, err := RekeyLog(dir, c, i == 0)
		if err != nil || n[sealed.Old] != want[sealed.Old] || n[sealed.New] != want[sealed.New] || n[sealed.Unknown] != 1 {
			t.Fatalf("%d: %v %v", i, n, err)
		}
	}
	list, locked, err := ReadLog(dir, logKey(t, "two"), 0, "")
	if got := strings.ReplaceAll(sqls(list), strings.Repeat("Q4", 500), "Q4"); err != nil || locked != 1 || got != "Q1 Q2 Q3 Q6 Q4" {
		t.Errorf("%.200s, %d locked, %v", got, locked, err)
	}
	if list, _, _ := ReadLog(dir, logKey(t, "one"), 0, ""); len(list) != 0 {
		t.Errorf("with the old key: %d", len(list))
	}
	if list, _, _ := ReadLog(dir, logKey(t, "other"), 0, ""); sqls(list) != "Q5" {
		t.Errorf("another key's: %s", sqls(list))
	}
	if fi, err := os.Stat(path); err != nil || !fi.ModTime().Equal(at) || os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Errorf("left behind: %v", ents)
	}
	// The log goes on.
	writeLog(t, dir, logKey(t, "two"), time.Now(), "ann", "Q7")
	if list, _, err := ReadLog(dir, logKey(t, "two"), 1, ""); err != nil || sqls(list) != "Q7" {
		t.Errorf("%s %v", sqls(list), err)
	}
}
