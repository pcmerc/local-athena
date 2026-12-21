package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stderrOf is what f writes to stderr.
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	f()
	w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenIPRangesStale(t *testing.T) {
	cache := t.TempDir()
	dir := filepath.Join(cache, "ipranges")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"tor-exits.txt":         "185.220.101.1\n",
		"spamhaus-drop-v4.json": `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` + "\n",
		"feodo-tracker.txt":     "# DstIP\n50.16.16.211\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open := func() string {
		return stderrOf(t, func() {
			set, err := openIPRanges("", cache)
			if err != nil || set == nil || !set.HasBad() || !set.HasTor() {
				t.Fatalf("openIPRanges: %v %v", set, err)
			}
		})
	}
	if out := open(); strings.Contains(out, "week") {
		t.Errorf("fresh lists said stale:\n%s", out)
	}
	// The Tor list goes stale: only it is named.
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "tor-exits.txt"), old, old); err != nil {
		t.Fatal(err)
	}
	if out := open(); !strings.Contains(out, "the Tor exit lists were fetched over a week ago") || !strings.Contains(out, "ipranges download tor\n") {
		t.Errorf("stale Tor list:\n%s", out)
	}
	// And then the known-bad ones, named once however many there are.
	for _, name := range []string{"spamhaus-drop-v4.json", "feodo-tracker.txt"} {
		if err := os.Chtimes(filepath.Join(dir, name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if out := open(); !strings.Contains(out, "the known-bad and Tor exit lists were fetched over a week ago") || !strings.Contains(out, "ipranges download known-bad tor\n") {
		t.Errorf("stale lists:\n%s", out)
	}
}

func TestIPRangesCommandArgs(t *testing.T) {
	cache := t.TempDir()
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "one action: download"},
		{[]string{"fetch"}, "one action: download"},
		{[]string{"download", "known-bad", "bogus"}, `"bogus" is not a group of lists`},
	} {
		var err error
		stderrOf(t, func() { err = runIPRanges(append([]string{"--cache-dir", cache}, c.args...)) })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	// Nothing was fetched or made for the bad ones.
	if _, err := os.Stat(filepath.Join(cache, "ipranges")); !os.IsNotExist(err) {
		t.Errorf("ipranges folder made: %v", err)
	}
}
