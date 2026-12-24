package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/cache"
)

// copyRows is how many lines each of these tests' log files holds.
const copyRows = 40

func writeCopyLog(t *testing.T, dir string, i int) {
	lines := make([]string, copyRows)
	for k := range lines {
		lines[k] = strings.Replace(lineOld, "22:08:42", fmt.Sprintf("22:%02d:%02d", i%60, k), 1)
	}
	// Written elsewhere first: the other process may list dir at any time.
	name := fmt.Sprintf("%04d.log.gz", i)
	part := filepath.Join(filepath.Dir(dir), name)
	writeGz(t, part, lines...)
	if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// TestHoldCache is not a test: it is the other process of the tests below.
// It keeps the cache open until its stdin closes, importing new log files
// meanwhile, with a pause after each, if asked to.
func TestHoldCache(t *testing.T) {
	db := os.Getenv("LOCAL_ATHENA_TEST_HOLD")
	if db == "" {
		t.Skip("run by the tests of the cache's copies")
	}
	dir := os.Getenv("LOCAL_ATHENA_TEST_HOLD_LOGS")
	o := Options{Source: dir, DBPath: db}
	if os.Getenv("LOCAL_ATHENA_TEST_HOLD_KEY") != "" {
		o.EncryptionKey = testKey
		o = withHTTPFS(t, o)
	}
	e := open(t, o)
	if _, err := e.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	fmt.Println("holding")
	done := make(chan bool)
	go func() {
		io.Copy(io.Discard, os.Stdin)
		close(done)
	}()
	pause, err := time.ParseDuration(os.Getenv("LOCAL_ATHENA_TEST_HOLD_BUSY"))
	if err != nil {
		pause = time.Hour
	}
	for i := 1000; ; i++ {
		select {
		case <-done:
			return
		case <-time.After(pause):
		}
		writeCopyLog(t, dir, i)
		if _, err := e.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// holdCache has another process open the cache at db, until the test ends.
func holdCache(t *testing.T, dir, db string, env ...string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHoldCache$", "-test.v")
	cmd.Env = append(append(os.Environ(), "LOCAL_ATHENA_TEST_HOLD="+db, "LOCAL_ATHENA_TEST_HOLD_LOGS="+dir), env...)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	said, ready := "", make(chan bool, 1)
	read := make(chan bool)
	go func() {
		defer close(read)
		for s := bufio.NewScanner(out); s.Scan(); {
			said += s.Text() + "\n"
			if s.Text() == "holding" {
				ready <- true
			}
		}
	}()
	t.Cleanup(func() {
		in.Close()
		<-read
		if err := cmd.Wait(); err != nil {
			t.Errorf("the other process: %v\n%s", err, said)
		}
	})
	select {
	case <-ready:
	case <-read:
		t.Fatal("the other process ended")
	}
}

func countRows(t *testing.T, e *Engine) int64 {
	t.Helper()
	return one(t, e, "SELECT count(*) FROM alb_logs")[0].(int64)
}

func TestCacheCopy(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%v", encrypted), func(t *testing.T) {
			dir, cache := t.TempDir(), t.TempDir()
			copies := filepath.Join(cache, "db")
			o := Options{Source: dir, DBPath: filepath.Join(copies, "logs-1.duckdb")}
			var env []string
			if encrypted {
				o.EncryptionKey = testKey
				o = withHTTPFS(t, o)
				env = []string{"LOCAL_ATHENA_TEST_HOLD_KEY=1"}
			}
			if err := os.MkdirAll(copies, 0o700); err != nil {
				t.Fatal(err)
			}
			writeCopyLog(t, dir, 1)
			writeCopyLog(t, dir, 2)
			holdCache(t, dir, o.DBPath, env...)

			// Without a folder for a copy, it says what is wrong.
			if _, err := Open(o); err == nil || !strings.Contains(err.Error(), "Another local-athena") || strings.Contains(err.Error(), testKey) {
				t.Fatalf("no copy: %v", err)
			}

			o.CopyDir = copies
			e, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			c := e.CacheCopy()
			if c == nil || filepath.Dir(filepath.Dir(c.Path)) != copies || filepath.Base(c.Path) != "logs-1.duckdb" {
				t.Fatalf("copy: %+v", c)
			}
			st, err := e.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			// Windows shares no file that is being written, so there it reads
			// the logs again.
			news := 0
			if runtime.GOOS == "windows" {
				news = 2
			}
			if (c.Fresh != "") != (news > 0) || (c.Bytes > 0) != (news == 0) || st.FilesLoadedNow != news || st.Rows != 2*copyRows {
				t.Errorf("copy %+v; %d rows, %d files new", c, st.Rows, st.FilesLoadedNow)
			}
			// What comes after goes into the copy.
			writeCopyLog(t, dir, 3)
			if st, err = e.Load(context.Background()); err != nil || st.FilesLoadedNow != 1 || countRows(t, e) != 3*copyRows {
				t.Errorf("a new file: %v, %d new", err, st.FilesLoadedNow)
			}
			gone := func() {
				t.Helper()
				if err := e.Close(); err != nil {
					t.Error(err)
				}
				if left, _ := filepath.Glob(filepath.Join(copies, ".copy-*")); len(left) > 0 {
					t.Errorf("left behind: %v", left)
				}
			}
			if encrypted {
				if runtime.GOOS != "windows" {
					noPlain(t, cache, "my-loadbalancer")
				}
				// Windows lets nobody read an open database, so there the
				// copy is read once it is closed: this keeps it for that.
				kept := e.copyDir
				e.copyDir = ""
				if err := e.Close(); err != nil {
					t.Error(err)
				}
				noPlain(t, kept, "my-loadbalancer")
				if err := os.RemoveAll(kept); err != nil {
					t.Error(err)
				}
			} else {
				gone()
			}

			// A rebuild leaves the other's alone.
			o.Rebuild = true
			if e, err = Open(o); err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if st, err := e.Load(context.Background()); err != nil || e.CacheCopy().Fresh != "--rebuild" || st.FilesLoadedNow != 3 {
				t.Errorf("rebuild: %v, %+v, %d new", err, e.CacheCopy(), st.FilesLoadedNow)
			}
			gone()
		})
	}
}

// TestCacheCopyWhileWriting copies a cache another process keeps importing
// into: each copy holds whole files, or the logs are read again.
func TestCacheCopyWhileWriting(t *testing.T) {
	defer func(d time.Duration) { copyFor = d }(copyFor)
	copyFor = 2 * time.Second
	for _, pause := range []string{"400ms", "0s"} {
		t.Run(pause, func(t *testing.T) {
			dir, copies := t.TempDir(), t.TempDir()
			o := Options{Source: dir, DBPath: filepath.Join(copies, "logs.duckdb"), CopyDir: copies}
			writeCopyLog(t, dir, 1)
			holdCache(t, dir, o.DBPath, "LOCAL_ATHENA_TEST_HOLD_BUSY="+pause)
			for range 3 {
				e, err := Open(o)
				if err != nil {
					t.Fatal(err)
				}
				st, err := e.Load(context.Background())
				t.Logf("%d rows of %d files, copy %+v", st.Rows, st.FilesTotal, e.CacheCopy())
				if err != nil || st.Rows == 0 || st.Rows != int64(st.FilesTotal*copyRows) {
					t.Errorf("%d rows of %d files: %v", st.Rows, st.FilesTotal, err)
				}
				if err := e.Close(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestCopyDatabase(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "a.duckdb"), filepath.Join(dir, "b.duckdb")
	old := time.Now().Add(-time.Minute)
	put := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, old, old)
	}
	ctx := context.Background()
	if _, err := copyDatabase(ctx, from, to, 0); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no database: %v", err)
	}
	put(from, "main")
	put(from+".wal", "log")
	put(to+".wal.checkpoint", "an earlier try's")
	n, err := copyDatabase(ctx, from, to, 0)
	a, _ := os.ReadFile(to)
	b, _ := os.ReadFile(to + ".wal")
	if err != nil || n != 7 || string(a) != "main" || string(b) != "log" {
		t.Errorf("copied %d: %q %q %v", n, a, b, err)
	}
	if _, err := os.Stat(to + ".wal.checkpoint"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an earlier try's file is still there: %v", err)
	}

	// Written to a moment ago: a write now might not show.
	now := time.Now()
	os.Chtimes(from, now, now)
	if _, err := copyDatabase(ctx, from, to, 0); !errors.Is(err, errChanging) {
		t.Errorf("just written: %v", err)
	}
	if _, err := copyDatabase(ctx, from, to, 5*time.Second); err != nil {
		t.Errorf("after a while: %v", err)
	}

	// Each file that comes, goes, grows or is written to shows.
	state := func() []fileState {
		t.Helper()
		s, err := databaseState(from)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	put(from, "main")
	for name, change := range map[string]func(){
		"comes":     func() { put(from+".wal.checkpoint", "x") },
		"goes":      func() { os.Remove(from + ".wal") },
		"grows":     func() { put(from, "main and more") },
		"is edited": func() { os.WriteFile(from, []byte("MAIN and more"), 0o600) },
	} {
		before := state()
		if !sameState(before, state()) {
			t.Errorf("%s: changed on its own", name)
		}
		if change(); sameState(before, state()) {
			t.Errorf("a file %s: not seen", name)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	now = time.Now()
	os.Chtimes(from, now, now)
	if _, err := copyDatabase(stopped, from, to, time.Minute); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// A cache another process has open isn't cleared, nor what is downloaded for
// it.
func TestClearOpenCache(t *testing.T) {
	cacheDir, dir := t.TempDir(), t.TempDir()
	writeCopyLog(t, dir, 0)
	open, shut := filepath.Join(cacheDir, "db", "open.duckdb"), filepath.Join(cacheDir, "db", "shut.duckdb")
	if err := os.MkdirAll(filepath.Dir(open), 0o700); err != nil {
		t.Fatal(err)
	}
	e := load(t, Options{Source: dir, DBPath: shut})
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	down := filepath.Join(cache.DownloadsDir(cacheDir, open), "s3", "b")
	if err := os.MkdirAll(down, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(down, "a.gz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("held", func(t *testing.T) {
		holdCache(t, dir, open)
		for _, dry := range []bool{true, false} {
			list, err := cache.Clear(cacheDir, cache.ClearOptions{All: true, DryRun: dry})
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, c := range list {
				got += fmt.Sprint(c.Name, " ", c.InUse, "; ")
			}
			if got != "open.duckdb true; for open true; shut.duckdb false; " {
				t.Errorf("dry %v: %s", dry, got)
			}
		}
		for p, want := range map[string]bool{open: true, filepath.Join(down, "a.gz"): true, shut: false} {
			if _, err := os.Stat(p); (err == nil) != want {
				t.Errorf("%s: %v", p, err)
			}
		}
	})
	if list, err := cache.Clear(cacheDir, cache.ClearOptions{All: true}); err != nil || len(list) != 2 || list[0].InUse {
		t.Errorf("once closed: %+v, %v", list, err)
	}
	if _, err := os.Stat(open); err == nil {
		t.Error("the database is left")
	}
}
