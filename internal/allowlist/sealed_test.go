package allowlist

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

// An encrypted list is added to and removed from as a plain one is.
func TestSealedFile(t *testing.T) {
	key, err := sealed.NewKey(strings.Repeat("a", 32), "allowlist")
	if err != nil {
		t.Fatal(err)
	}
	other, err := sealed.NewKey(strings.Repeat("b", 32), "allowlist")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "conf", "allow.txt")
	o := Options{Seal: settings.Seal{Key: key, Own: true}}
	f, err := Open(path, o)
	if err != nil || !f.Sealed() {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for _, a := range []string{"192.0.2.1", "192.0.2.2"} {
		if _, added, err := f.Add(netip.MustParseAddr(a), "our office", 0, now); !added || err != nil {
			t.Fatal(added, err)
		}
	}
	text := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil || bytes.Contains(b, []byte("192.0.2")) || bytes.Contains(b, []byte("office")) {
			t.Fatalf("%v: %q", err, b)
		}
		if b, _, err = o.Seal.Open(b); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := header + "192.0.2.1  # added in the web UI on 2026-12-24: our office\n192.0.2.2  # added in the web UI on 2026-12-24: our office\n"
	if got := text(); got != want {
		t.Errorf("%q", got)
	}
	l, _ := f.Current()
	if err := f.Remove(l.Entries[0].Line, l.Entries[0].Text, now); err != nil {
		t.Fatal(err)
	}
	if got := text(); got != strings.Replace(want, "192.0.2.1 ", "# removed in the web UI on 2026-12-24: 192.0.2.1 ", 1) {
		t.Errorf("%q", got)
	}
	if l, err := f.Current(); err != nil || len(l.Entries) != 1 {
		t.Errorf("%+v %v", l, err)
	}
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Errorf("left behind: %v", es)
	}
	if _, err := Open(path, Options{}); !errors.Is(err, settings.ErrLocked) {
		t.Errorf("no key: %v", err)
	}
	if _, err := Open(path, Options{Seal: settings.Seal{Key: other, Own: true}}); !errors.Is(err, sealed.ErrKey) {
		t.Errorf("another key: %v", err)
	}

	// A plain one is encrypted where it is local-athena's own.
	const plain = "192.0.2.9 # office\r\n"
	for _, s := range []settings.Seal{{}, {Key: key}, {Key: key, Own: true}} {
		if err := os.WriteFile(path, []byte(plain), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := Open(path, Options{Seal: s})
		if err != nil || f.Sealed() {
			t.Fatal(err)
		}
		if done, err := f.Encrypt(); done != s.New() || f.Sealed() != done || err != nil {
			t.Errorf("%+v: %v %v", s, done, err)
		}
		if s.New() {
			if got := text(); got != plain {
				t.Errorf("%q", got)
			}
		} else if b, _ := os.ReadFile(path); string(b) != plain {
			t.Errorf("%q", b)
		}
		if l, err := f.Current(); err != nil || len(l.Entries) != 1 {
			t.Errorf("%+v %v", l, err)
		}
	}
}
