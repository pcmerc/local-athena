package iplookup

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "::ffff:8.8.8.8": true,
		"10.1.2.3": false, "192.168.1.1": false, "127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false,
		"203.0.113.9": false, "224.0.0.1": false, "255.255.255.255": false, "0.0.0.0": false,
		"::1": false, "::": false, "fe80::1": false, "fd00::1": false, "2001:db8::1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
	} {
		a, err := ParseIP(s)
		if err != nil || Public(a) != want {
			t.Errorf("%s: %v %v, want %v", s, Public(a), err, want)
		}
	}
}

func TestParseIP(t *testing.T) {
	for s, want := range map[string]string{"8.8.8.8": "8.8.8.8", " 8.8.8.8:443 ": "8.8.8.8", "[2606:4700::1111]:80": "2606:4700::1111", "[2606:4700::1111]": "2606:4700::1111"} {
		if a, err := ParseIP(s); err != nil || a.String() != want {
			t.Errorf("%q: %v %v", s, a, err)
		}
	}
	for _, s := range []string{"", "ip-0123456789ab", "8.8.8", "8.8.8.8/24", "fe80::1%eth0", "8.8.8.8&x=1", "example.com", strings.Repeat("1", 100)} {
		if a, err := ParseIP(s); err == nil || (s != "" && strings.Contains(err.Error(), s)) {
			t.Errorf("%q: %v %v", s, a, err)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := Limiter{PerMinute: 3}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	took := make(chan bool, 10)
	for range 10 {
		wg.Go(func() { took <- l.Take(now) })
	}
	wg.Wait()
	close(took)
	n := 0
	for ok := range took {
		if ok {
			n++
		}
	}
	if n != 3 || l.Take(now.Add(59*time.Second)) || !l.Take(now.Add(time.Minute)) {
		t.Errorf("%d let out at once, want 3, and the next a minute on", n)
	}
}

func TestStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "answers")
	s, at := Store{Dir: dir}, time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	name := FileName("2606:4700::1111")
	if strings.ContainsAny(name, `:/\`) {
		t.Errorf("name %q", name)
	}
	if _, _, ok := s.Read(name); ok {
		t.Error("read from no folder")
	}
	s.Write(name, []byte(`{"a":1}`), at)
	if b, when, ok := s.Read(name); !ok || string(b) != `{"a":1}` || !when.Equal(at) {
		t.Errorf("read %s %v %v", b, when, ok)
	}
	// Nothing is read or written outside the folder, or left half written.
	if err := os.WriteFile(filepath.Join(dir, "..", "x.json"), []byte(`{"body":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Read("../x.json"); ok {
		t.Error("read outside the folder")
	}
	s.Write("../y.json", []byte(`1`), at)
	if _, err := os.Stat(filepath.Join(dir, "..", "y.json")); !os.IsNotExist(err) {
		t.Errorf("wrote outside the folder: %v", err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("left %v", files)
	}
	// With no folder nothing is kept.
	Store{}.Write(name, []byte(`1`), at)
	if _, _, ok := (Store{}).Read(name); ok {
		t.Error("kept without a folder")
	}
}

func TestText(t *testing.T) {
	for s, want := range map[string]string{
		"  Example\tHosting\r\n Ltd ": "Example Hosting Ltd",
		"a\x1b[31mred\x00":            "a[31mred",
		"\u202eevil":                  "evil",
		strings.Repeat("é", 150):      strings.Repeat("é", 100) + "…",
	} {
		if got := Text(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}
