package cachekey

import (
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fakeKeyring struct {
	m       map[string]string
	getErr  error
	setErr  error
	setCall int
}

func (k *fakeKeyring) Get(s, a string) (string, error) {
	if k.getErr != nil {
		return "", k.getErr
	}
	v, ok := k.m[s+"/"+a]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (k *fakeKeyring) Set(s, a, v string) error {
	k.setCall++
	if k.setErr != nil {
		return k.setErr
	}
	k.m[s+"/"+a] = v
	return nil
}

func (k *fakeKeyring) Delete(s, a string) error {
	if _, ok := k.m[s+"/"+a]; !ok {
		return ErrNotFound
	}
	delete(k.m, s+"/"+a)
	return nil
}

func useKeyring(t *testing.T, k *fakeKeyring) {
	old := Keyring
	Keyring = k
	t.Cleanup(func() { Keyring = old })
}

func TestFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		on   bool
		from string
		rest int
		err  string
	}{
		{args: nil},
		{args: []string{"--encrypt-cache"}, on: true},
		{args: []string{"--encrypt-cache=env:LA_KEY"}, on: true, from: "env:LA_KEY"},
		{args: []string{"--encrypt-cache=file:/k/key"}, on: true, from: "file:/k/key"},
		{args: []string{"--encrypt-cache", "env:LA_KEY"}, on: true, rest: 1},
		{args: []string{"--encrypt-cache=false"}},
		{args: []string{"--encrypt-cache=env:1x"}, err: "environment variable"},
		{args: []string{"--encrypt-cache=file:"}, err: "path"},
		{args: []string{"--encrypt-cache=hunter2"}, err: "--encrypt-cache=env:NAME"},
	} {
		var f Flag
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(new(strings.Builder))
		fs.Var(&f, "encrypt-cache", "")
		err := fs.Parse(c.args)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%v: %v, want %q", c.args, err, c.err)
			}
			continue
		}
		if err != nil || f.On != c.on || f.From != c.from || fs.NArg() != c.rest {
			t.Errorf("%v: %+v rest %v err %v", c.args, f, fs.Args(), err)
		}
	}
}

func TestOwnKeys(t *testing.T) {
	useKeyring(t, &fakeKeyring{m: map[string]string{}})
	good := "k8Jd0q3VvJ1m4Yt2x9Qe7Lr5Zs6Wn0Pa"
	t.Setenv("LA_TEST_KEY", good)
	t.Setenv("LA_SHORT_KEY", "hunter2")
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	os.WriteFile(keyFile, []byte(good+"\n"), 0o600)
	open := filepath.Join(dir, "open")
	os.WriteFile(open, []byte(good), 0o666)
	os.Chmod(open, 0o666)
	link := filepath.Join(dir, "link")
	os.Symlink(keyFile, link)

	cases := []struct {
		from, want, err string
		is              error
	}{
		{from: "env:LA_TEST_KEY", want: good},
		{from: "env:LA_NOT_SET_" + t.Name(), err: "not set"},
		{from: "env:LA_SHORT_KEY", err: "at least 32"},
		{from: "file:" + keyFile, want: good},
		{from: "file:" + filepath.Join(dir, "missing"), is: fs.ErrNotExist},
		{from: "file:" + link, err: "not a plain file"},
	}
	if runtime.GOOS != "windows" {
		// Windows files have no Unix permissions for private.CheckFile to judge.
		cases = append(cases, struct {
			from, want, err string
			is              error
		}{from: "file:" + open, err: "chmod"})
	}
	for _, c := range cases {
		f := Flag{On: true, From: c.from}
		got, created, err := f.Key()
		if c.is != nil {
			if !errors.Is(err, c.is) {
				t.Errorf("%s: %v, want %v", c.from, err, c.is)
			}
			continue
		}
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v, want %q", c.from, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want || created {
			t.Errorf("%s: %q %v %v", c.from, got, created, err)
		}
	}
}

func TestKeychain(t *testing.T) {
	k := &fakeKeyring{m: map[string]string{}}
	useKeyring(t, k)
	f := Flag{On: true}
	first, created, err := f.Key()
	if err != nil || !created || len(first) < MinLen {
		t.Fatalf("first: %q %v %v", first, created, err)
	}
	again, created, err := f.Key()
	if err != nil || created || again != first {
		t.Fatalf("again: %q %v %v", again, created, err)
	}
	if f.Where() != "this machine's keychain" {
		t.Errorf("where: %s", f.Where())
	}

	if key, err := f.Find(); err != nil || key != first {
		t.Errorf("find: %q %v", key, err)
	}

	// A command that only looks makes no key.
	empty := &fakeKeyring{m: map[string]string{}}
	useKeyring(t, empty)
	if key, err := f.Find(); key != "" || !errors.Is(err, ErrNotFound) || empty.setCall != 0 || len(empty.m) != 0 {
		t.Errorf("find with none: %q %v, %d sets", key, err, empty.setCall)
	}
	t.Setenv("CACHEKEY_TEST_FIND", first)
	own := Flag{On: true, From: "env:CACHEKEY_TEST_FIND"}
	if key, err := own.Find(); err != nil || key != first {
		t.Errorf("find one's own: %q %v", key, err)
	}

	// A keychain that can't be read gets no new key over the old one.
	locked := &fakeKeyring{m: map[string]string{}, getErr: errors.New("the keychain is locked")}
	useKeyring(t, locked)
	if _, _, err := f.Key(); err == nil || !strings.Contains(err.Error(), "locked") || locked.setCall != 0 {
		t.Errorf("locked: %v, %d sets", err, locked.setCall)
	}
	// None to store it in: say how to give one.
	none := &fakeKeyring{m: map[string]string{}, setErr: errors.New("no secret service")}
	useKeyring(t, none)
	if _, _, err := f.Key(); err == nil || !strings.Contains(err.Error(), "env:NAME") {
		t.Errorf("no keychain: %v", err)
	}
}

func TestScrub(t *testing.T) {
	if got := Scrub("ATTACH 'x' (ENCRYPTION_KEY 'sekrit-sekrit')", "sekrit-sekrit"); strings.Contains(got, "sekrit") {
		t.Error(got)
	}
}
