package uitoken

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenAndReset(t *testing.T) {
	dir := t.TempDir()
	a, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !valid.MatchString(a) || len(a) != 32 {
		t.Fatalf("token %q", a)
	}
	p := filepath.Join(dir, File)
	if fi, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file: %v %v", fi.Mode(), err)
	}
	if b, err := Open(dir); err != nil || b != a {
		t.Fatalf("again: %q %v, want %q", b, err, a)
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	c, err := Open(dir)
	if err != nil || c == a || !valid.MatchString(c) {
		t.Fatalf("after reset: %q %v", c, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".ui-token-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// Reset makes one where there was none.
	other := t.TempDir()
	if err := Reset(other); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(other); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefuses(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	if err := os.WriteFile(p, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "not a token local-athena made") {
		t.Errorf("garbage: %v", err)
	}
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 2000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("a big file taken")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "others can read") {
		t.Errorf("readable by others: %v", err)
	}
	// A link where the file was is refused, not followed.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte(New()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Skip(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Errorf("link: %v", err)
	}
	// Reset replaces the link itself, leaving what it pointed at alone.
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("after reset: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); len(b) != 33 {
		t.Errorf("the link's target was written: %q", b)
	}
}

// TestResetWhileRead: a token is replaced while it is being read, and read
// while it is being replaced. Windows does neither with the file open.
func TestResetWhileRead(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, File))
	if err != nil {
		t.Fatal(err)
	}
	closed := time.AfterFunc(100*time.Millisecond, func() { f.Close() })
	defer closed.Stop()
	if err := Reset(dir); err != nil {
		t.Fatalf("with the file open: %v", err)
	}

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := Open(dir); err != nil {
				t.Errorf("reading: %v", err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	for i := range 100 {
		if err := Reset(dir); err != nil {
			t.Errorf("reset %d: %v", i, err)
			break
		}
	}
	close(stop)
	<-done
}

func TestWatch(t *testing.T) {
	defer func(d time.Duration) { WatchEvery = d }(WatchEvery)
	WatchEvery = 10 * time.Millisecond
	dir := t.TempDir()
	first, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	type change struct {
		tok string
		err error
	}
	var mu sync.Mutex
	var got []change
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Watch(ctx, dir, first, func(tok string, err error) {
			mu.Lock()
			got = append(got, change{tok, err})
			mu.Unlock()
		})
	}()
	defer func() { cancel(); <-done }()
	wait := func(n int) []change {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			c := append([]change(nil), got...)
			mu.Unlock()
			if len(c) >= n {
				return c
			}
		}
		t.Fatalf("waited for %d changes; got %v", n, got)
		return nil
	}
	quiet := func(n int) {
		t.Helper()
		time.Sleep(10 * WatchEvery)
		mu.Lock()
		defer mu.Unlock()
		if len(got) != n {
			t.Fatalf("%d changes, want %d: %v", len(got), n, got)
		}
	}

	quiet(0) // nothing changed, nothing said
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	c := wait(1)
	second, _ := Open(dir)
	if c[0].tok != second || c[0].err != nil || second == first {
		t.Fatalf("after reset: %v (file %q)", c, second)
	}
	// Removed: a new one is made, and taken. Windows doesn't remove a file
	// while Watch has it open.
	if err := whenFree(func() error { return os.Remove(filepath.Join(dir, File)) }); err != nil {
		t.Fatal(err)
	}
	c = wait(2)
	third, _ := Open(dir)
	if c[1].tok != third || c[1].err != nil || third == second {
		t.Fatalf("after removal: %v (file %q)", c, third)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// Readable by others: off the file, onto a token of the run's own.
	p := filepath.Join(dir, File)
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	c = wait(3)
	if c[2].err == nil || c[2].tok == third || !valid.MatchString(c[2].tok) {
		t.Fatalf("readable: %v", c)
	}
	quiet(3) // said once
	// Put right with the same token: it may have got out, so it stays off.
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	quiet(3)
	// A new one is taken.
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	c = wait(4)
	fourth, _ := Open(dir)
	if c[3].tok != fourth || c[3].err != nil {
		t.Fatalf("after the second reset: %v (file %q)", c, fourth)
	}
}
