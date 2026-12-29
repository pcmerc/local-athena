package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/ipranges"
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
		{[]string{"download", "abuseipdb"}, "takes an API key: give --abuseipdb-key"},
		{[]string{"download", "abuseipdb", "--abuseipdb-key", "env:LOCAL_ATHENA_TEST_NO_SUCH"}, "$LOCAL_ATHENA_TEST_NO_SUCH is not set"},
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

// The API key comes from the environment or a file, and an error never
// has what was given: it may be the key.
func TestAbuseIPDBKey(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(name string) string {
		return map[string]string{"ABUSE": key, "BAD": "two words, not a key"}[name]
	}
	for spec, want := range map[string]string{"": "", " ": "", "env:ABUSE": key, file: key} {
		if got, err := (cli{abuseKey: spec}).abuseIPDBKey(env); err != nil || got != want {
			t.Errorf("%q: %q %v", spec, got, err)
		}
	}
	for spec, want := range map[string]string{"env:NONE": "$NONE is not set", "env:BAD": "isn't an AbuseIPDB API key", key: "env:NAME", "env:": "name of an environment variable"} {
		_, err := (cli{abuseKey: spec}).abuseIPDBKey(env)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--abuseipdb-key") || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "two words") {
			t.Errorf("%q: %v", spec, err)
		}
	}
}

// answers is an http.Client whose every request f answers.
type answers func(*http.Request) (int, string)

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// With a key, AbuseIPDB's list is fetched when there is none or it is
// nearly a day old; a failure is said, without the key, and leaves the copy there.
func TestRefreshAbuseIPDB(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cache := t.TempDir()
	asked, code, body := 0, 200, `{"data":[{"ipAddress":"5.188.10.179","abuseConfidenceScore":100}]}`
	client := &http.Client{Transport: answers(func(r *http.Request) (int, string) {
		asked++
		if r.URL.String() != "https://api.abuseipdb.com/api/v2/blacklist" || r.Header.Get("Key") != key {
			t.Errorf("asked %s with %q", r.URL, r.Header.Get("Key"))
		}
		return code, body
	})}
	refresh := func() string {
		asked = 0
		return stderrOf(t, func() { refreshAbuseIPDB(context.Background(), client, cache, key) })
	}
	if out := refresh(); asked != 1 || out != "" {
		t.Errorf("none there: asked %d times: %s", asked, out)
	}
	var set *ipranges.Set
	out := stderrOf(t, func() { set, _ = openIPRanges("", cache) })
	if set == nil || set.Bad("5.188.10.179") != "AbuseIPDB score 100" || !strings.Contains(out, "abuseipdb") {
		t.Errorf("not in use: %s", out)
	}
	if out := refresh(); asked != 0 || out != "" {
		t.Errorf("a new one there: asked %d times: %s", asked, out)
	}
	p := filepath.Join(cache, "ipranges", "abuseipdb.json")
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	code, body = 401, key
	if out := refresh(); asked != 1 || !strings.Contains(out, "didn't take the API key") || !strings.Contains(out, "the copy from "+old.Format(time.DateOnly)+" is used") || strings.Contains(out, key) {
		t.Errorf("a bad key: asked %d times: %s", asked, out)
	}
	if out := stderrOf(t, func() { set, _ = openIPRanges("", cache) }); set == nil || !strings.Contains(out, "the AbuseIPDB lists were fetched over a week ago") || !strings.Contains(out, "ipranges download abuseipdb\n") {
		t.Errorf("an old copy: %s", out)
	}
	code, body = 200, `{"data":[{"ipAddress":"5.188.10.180","abuseConfidenceScore":100}]}`
	yesterday := func(at time.Duration) {
		when := time.Now().Add(-at)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	if yesterday(19 * time.Hour); refresh() != "" || asked != 0 {
		t.Errorf("19 hours old: asked %d times", asked)
	}
	// A restart at the same time each day, to the minute.
	yesterday(24*time.Hour - time.Minute)
	if out := refresh(); asked != 1 || out != "" {
		t.Errorf("a day old: asked %d times: %s", asked, out)
	}
	if b, _ := os.ReadFile(p); string(b) != body {
		t.Errorf("not the new one: %s", b)
	}
}
