package cwlogs

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/sealed"
)

func TestUnseal(t *testing.T) {
	const key = "the first key, of thirty-two characters"
	fake, cache, clk := &fakeLogs{page: 100, groups: map[string]*fakeGroup{}}, t.TempDir(), &clock{t: testNow}
	fill(fake)
	ctx := context.Background()
	since := engine.DateRange{Since: testNow.Add(-36 * time.Hour)} // a whole day, as --since gives
	pull := func(key string, dates engine.DateRange) *Client {
		t.Helper()
		c := openTest(t, fake, "cloudwatch:/aws/lambda/checkout", cache, clk, key)
		if _, err := c.Pull(ctx, dates, false); err != nil {
			t.Fatal(err)
		}
		return c
	}
	rows := func(c *Client) int64 {
		t.Helper()
		e, err := engine.Open(engine.Options{Sources: sources(t, c), Refresh: func(ctx context.Context, dates engine.DateRange) error {
			_, err := c.Pull(ctx, since, false)
			return err
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		st, err := e.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.Rows
	}
	keys, err := sealed.NewKeys([]string{"another", key}, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pull(key, since).Close()
	dirs, err := SealedGroups(cache)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("%v %v", dirs, err)
	}
	dir := dirs[0]
	kept := filepath.Join(t.TempDir(), "kept")
	if err := os.CopyFS(kept, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	again := func() {
		t.Helper()
		if err := os.CopyFS(dir, os.DirFS(kept)); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, l := range files(t, dir) {
		n += len(l)
	}
	unseal := func(ks sealed.Keys, look bool) sealed.Unsealed {
		t.Helper()
		u, err := Unseal(ctx, cache, dir, ks, look)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	there := func(p string) bool { _, err := os.Stat(p); return err == nil }
	plain := strings.Replace(dir, "cloudwatch-enc", "cloudwatch", 1)

	if u := unseal(keys[:1], false); u.Done != 0 || u.Locked != n || !there(dir) {
		t.Errorf("another key: %+v, of %d files", u, n)
	}
	if u := unseal(keys, true); u.Done != n || u.Locked != 0 || there(plain) || !there(dir) {
		t.Errorf("a look: %+v, of %d files", u, n)
	}
	// What a run that was cut short left, and an empty folder.
	for _, d := range []string{filepath.Join(filepath.Dir(plain), unsealing+filepath.Base(plain), "2026"), filepath.Join(plain, stagingDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if u := unseal(keys, false); u.Done != n || u.Locked+len(u.Left) != 0 {
		t.Errorf("%+v, of %d files", u, n)
	}
	if left, err := SealedGroups(cache); err != nil || len(left) != 0 {
		t.Errorf("still encrypted: %v %v", left, err)
	}
	if ents, err := os.ReadDir(filepath.Dir(plain)); err != nil || len(ents) != 1 {
		t.Errorf("beside the plain ones: %v %v", ents, err)
	}
	filepath.WalkDir(plain, func(p string, d fs.DirEntry, err error) error {
		if err != nil || strings.HasSuffix(p, ".sealed") {
			t.Errorf("%s: %v", p, err)
		}
		if fi, _ := d.Info(); os.PathSeparator == '/' && fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s can be read by others: %v", p, fi.Mode())
		}
		return nil
	})

	// A run without the key goes on from there, with all of it.
	calls := fake.calls
	c := pull("", since)
	if n := fake.calls - calls; n > 2 {
		t.Errorf("it pulled again: %d calls", n)
	}
	want := rows(c)
	if want == 0 {
		t.Error("there are no rows")
	}
	c.Close()

	// Cut short before the encrypted ones went.
	again()
	if u := unseal(keys, false); u.Done != n || len(u.Left) != 0 || there(dir) {
		t.Errorf("again: %+v", u)
	}

	// Where a run without the key pulled less, neither is touched.
	if err := os.RemoveAll(plain); err != nil {
		t.Fatal(err)
	}
	again()
	pull("", engine.DateRange{Since: testNow.Add(-2 * time.Hour)}).Close()
	if u := unseal(keys, false); u.Done != 0 || len(u.Left) != 1 || !strings.Contains(u.Left[0], "cache clear --plain cloudwatch:/aws/lambda/checkout") || !there(dir) {
		t.Errorf("a shorter one there: %+v", u)
	}
	if err := os.RemoveAll(plain); err != nil {
		t.Fatal(err)
	}

	// One damaged file: the rest is decrypted, its hour is pulled again, and
	// it stays.
	var one string
	for _, l := range files(t, dir) {
		one = filepath.Join(dir, filepath.FromSlash(l[0]))
	}
	if err := os.WriteFile(one, []byte("LA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if u := unseal(keys, false); u.Done != n-1 || u.Locked != 1 || !there(one) {
		t.Errorf("a damaged file: %+v", u)
	}
	c = openTest(t, fake, "cloudwatch:/aws/lambda/checkout", cache, clk, "")
	if got := rows(c); got != want {
		t.Errorf("after a damaged file: %d rows, want %d", got, want)
	}
	c.Close()

	// It stays the next time too, though the plain ones have its hour by now.
	if u := unseal(keys, false); u.Done != n-1 || u.Locked != 1 || !there(one) {
		t.Errorf("a damaged file, again: %+v", u)
	}

	// A state that is missing says nothing of what the events are.
	if err := os.Remove(filepath.Join(dir, sealedState)); err != nil {
		t.Fatal(err)
	}
	if u := unseal(keys, true); u.Done != 0 || len(u.Left) != 1 {
		t.Errorf("no state: %+v", u)
	}
	if _, err := Unseal(ctx, cache, cache, keys, true); err == nil {
		t.Error("a folder that isn't a group's")
	}
}
