//go:build unix

package engine

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A link out of the source folder, or a named pipe in it, is skipped with a
// reason; a link to a file inside the folder is read.
func TestFindLogFilesLinksAndPipes(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "logs")
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	line := albLine(at, 200, "10.0.0.1:80", "/", 0.01)
	writePlain(t, filepath.Join(src, "a.log"), line)
	writePlain(t, filepath.Join(base, "secret.log"), line, line, line)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(filepath.Join(src, "a.log"), filepath.Join(src, "inside.log")))
	must(os.Symlink(filepath.Join(base, "secret.log"), filepath.Join(src, "outside.log")))
	must(os.Symlink(filepath.Join(base, "gone.log"), filepath.Join(src, "dangling.log")))
	if err := syscall.Mkfifo(filepath.Join(src, "pipe.log"), 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan struct{})
	var st LoadStats
	var rows any
	go func() {
		defer close(done)
		e := open(t, Options{Source: src, Table: "alb_logs", DBPath: filepath.Join(t.TempDir(), "c.duckdb")})
		var err error
		if st, err = e.Load(context.Background()); err != nil {
			t.Error(err)
			return
		}
		rows = one(t, e, "SELECT count(*) FROM alb_logs")[0]
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the load blocked (on the named pipe?)")
	}
	if got := skippedNames(st); len(got) != 3 || got[0] != "dangling.log" || got[1] != "outside.log" || got[2] != "pipe.log" {
		t.Errorf("skipped %v", got)
	}
	if rows != int64(2) { // a.log and inside.log
		t.Errorf("%v rows, want 2", rows)
	}
}
