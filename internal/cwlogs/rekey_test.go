package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestRekey(t *testing.T) {
	const old, to = "the first key, of thirty-two characters", "the second key, of thirty-two characters"
	fake, cache, clk := &fakeLogs{page: 100, groups: map[string]*fakeGroup{}}, t.TempDir(), &clock{t: testNow}
	fill(fake)
	ctx := context.Background()
	since := engine.DateRange{Since: testNow.Add(-24 * time.Hour)}
	c := openTest(t, fake, "cloudwatch:/aws/lambda/checkout", cache, clk, old)
	if _, err := c.Pull(ctx, since, false); err != nil {
		t.Fatal(err)
	}
	ext := os.Getenv("LOCAL_ATHENA_TEST_EXT_DIR")
	if ext == "" {
		ext = filepath.Join(os.TempDir(), fmt.Sprintf("local-athena-test-extensions-%d", os.Getuid()))
	}
	db := filepath.Join(t.TempDir(), "c.enc.duckdb")
	read := func(c *Client, key string) engine.LoadStats {
		t.Helper()
		e, err := engine.Open(engine.Options{Sources: sources(t, c), DBPath: db, EncryptionKey: key, ExtensionDir: ext, FetchExtension: fetchExtension})
		if errors.Is(err, engine.ErrNoHTTPFS) {
			t.Skipf("DuckDB's httpfs extension can't be had here: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		st, err := e.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	want := read(c, old)
	if want.Rows == 0 || want.FilesLoadedNow == 0 {
		t.Fatalf("%+v", want)
	}
	c.Close()
	dirs, err := SealedGroups(cache)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("%v %v", dirs, err)
	}
	dir := dirs[0]
	type file struct {
		at   time.Time
		size int64
	}
	stat := func() map[string]file {
		out := map[string]file{}
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			if fi, _ := d.Info(); strings.HasSuffix(p, ".sealed") {
				out[p] = file{fi.ModTime(), fi.Size()}
			}
			return nil
		})
		return out
	}
	before := stat()
	if len(before) < 2 {
		t.Fatalf("there are only %v", before)
	}
	ch, err := sealed.NewChange([]string{old}, to, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Rekey(ctx, dir, ch, true); err != nil || n[sealed.Old] != 1 || len(n) != 1 {
		t.Fatalf("a look: %v %v", n, err)
	}

	// Cut short between the files: the state has the old key still.
	for p := range before {
		if filepath.Base(p) != sealedState {
			rel, _ := filepath.Rel(dir, p)
			rel = filepath.ToSlash(rel)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			if st, err := ch.File(root, rel, filepath.Base(dir)+"/"+strings.TrimSuffix(rel, ".sealed"), false); st != sealed.Old || err != nil {
				t.Fatalf("%s: %v %v", rel, st, err)
			}
			root.Close()
			break
		}
	}
	if n, err := Rekey(ctx, dir, ch, false); err != nil || n[sealed.Old] != len(before)-1 || n[sealed.New] != 1 || n[sealed.Unknown] != 0 {
		t.Fatalf("%v %v", n, err)
	}
	after := stat()
	if len(after) != len(before) {
		t.Errorf("%d files, and %d before", len(after), len(before))
	}
	for p, was := range before {
		// The engine would take one with another time or size for a new one.
		if now := after[p]; filepath.Base(p) != sealedState && (!now.at.Equal(was.at) || now.size != was.size) {
			t.Errorf("%s: %v, was %v", p, now, was)
		}
	}
	if n, err := Rekey(ctx, dir, ch, false); err != nil || n[sealed.New] != len(before) || len(n) != 1 {
		t.Errorf("again: %v %v", n, err)
	}

	calls := fake.calls
	c = openTest(t, fake, "cloudwatch:/aws/lambda/checkout", cache, clk, to)
	if _, err := c.Pull(ctx, since, false); err != nil {
		t.Fatal(err)
	}
	if n := fake.calls - calls; n > 2 {
		t.Errorf("it pulled again: %d calls", n)
	}
	r := &engine.Rekeyer{Old: []string{old}, New: to, ExtensionDir: ext, FetchExtension: fetchExtension}
	if st, err := r.Database(ctx, db); st != sealed.Old || err != nil {
		t.Fatal(st, err)
	}
	if got := read(c, to); got.Rows != want.Rows || got.FilesLoadedNow != 0 || got.FilesTotal != want.FilesTotal {
		t.Errorf("with the new key: %+v, want %+v", got, want)
	}
	// And read again from the files.
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	if got := read(c, to); got.Rows != want.Rows || got.FilesLoadedNow != want.FilesLoadedNow {
		t.Errorf("read again: %+v, want %+v", got, want)
	}

	third, err := sealed.NewChange([]string{"a"}, "b", KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Rekey(ctx, dir, third, true); err != nil || n[sealed.Unknown] != 1 || len(n) != 1 {
		t.Errorf("neither key: %v %v", n, err)
	}

	// A state that a crash left empty is no reason to stop.
	if err := os.WriteFile(filepath.Join(dir, sealedState), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := Rekey(ctx, dir, ch, true); err != nil || n[sealed.Unknown] != 1 || len(n) != 1 {
		t.Errorf("a look at an empty state: %v %v", n, err)
	}
	if n, err := Rekey(ctx, dir, ch, false); err != nil || n[sealed.Unknown] != 1 || n[sealed.New] != len(before)-1 {
		t.Errorf("an empty state: %v %v", n, err)
	}
}

// A commit that a crash cut short is finished before the key changes: its
// steps are in the state, and name files.
func TestRekeyJournal(t *testing.T) {
	const old, to = "the first key, of thirty-two characters", "the second key, of thirty-two characters"
	fake, cache, clk := &fakeLogs{page: 100, groups: map[string]*fakeGroup{}}, t.TempDir(), &clock{t: testNow}
	fill(fake)
	ctx := context.Background()
	c := openTest(t, fake, "cloudwatch:vpc-flow", cache, clk, old)
	if _, err := c.Pull(ctx, engine.DateRange{Since: testNow.Add(-24 * time.Hour)}, false); err != nil {
		t.Fatal(err)
	}
	g := c.Groups()[0]
	root, err := os.OpenRoot(g.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	st, err := g.readState(root)
	if err != nil {
		t.Fatal(err)
	}
	// Put the first file back where it was before the commit's last step.
	rel := (&run{root: root}).chunkFiles(time.Time{}, time.Time{})[0]
	st.Journal = []step{{From: stagingDir + "/" + filepath.Base(rel), To: rel}}
	if err := root.MkdirAll(stagingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename(rel, st.Journal[0].From); err != nil {
		t.Fatal(err)
	}
	if err := g.saveState(root, st); err != nil {
		t.Fatal(err)
	}
	ch, err := sealed.NewChange([]string{old}, to, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rekey(ctx, g.dir, ch, false); err != nil {
		t.Fatal(err)
	}
	if n, err := Rekey(ctx, g.dir, ch, false); err != nil || n[sealed.Old]+n[sealed.Unknown] != 0 {
		t.Errorf("%v %v", n, err)
	}
	if _, err := root.Lstat(rel); err != nil {
		t.Errorf("the commit isn't finished: %v", err)
	}
	c.Close()
	c = openTest(t, fake, "cloudwatch:vpc-flow", cache, clk, to)
	if st, err := c.Groups()[0].readState(root); err != nil || len(st.Journal) != 0 {
		t.Errorf("%+v %v", st, err)
	}
}
