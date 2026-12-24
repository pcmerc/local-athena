package hidepaths

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

func testKey(t *testing.T, k string) *sealed.Key {
	t.Helper()
	key, err := sealed.NewKey(strings.Repeat(k, 32), "what to hide")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// An encrypted file is added to and changed as a plain one is, and never read
// as one that hides nothing.
func TestSealedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conf", "hide.txt")
	own := settings.Seal{Key: testKey(t, "a"), Own: true}
	open := func(s settings.Seal) (*File, error) { return OpenSealed(path, nil, false, s) }
	text := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("jane")) || bytes.Contains(b, []byte("before anything")) {
			t.Fatalf("in plain text: %q", b)
		}
		if b, _, err = own.Open(b); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	f, err := open(own)
	if err != nil || !f.Sealed() {
		t.Fatal(err)
	}
	if n, err := f.Add("/patients/jane/*"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if got := text(); got != header+"/patients/jane/*\n" {
		t.Errorf("made: %q", got)
	}
	if n, err := f.Add("/patients/jane/*", "text jane-\\d+", "/b/*"); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	line := strings.Count(header, "\n") + 2
	if err := f.Change(line, "text jane-\\d+", "text janet-\\d+"); err != nil {
		t.Fatal(err)
	}
	if err := f.Change(line, "text jane-\\d+", ""); !errors.Is(err, ErrChanged) {
		t.Errorf("a line that is another now: %v", err)
	}
	if err := f.Change(line+1, "/b/*", ""); err != nil {
		t.Fatal(err)
	}
	if got := text(); got != header+"/patients/jane/*\ntext janet-\\d+\n" {
		t.Errorf("changed: %q", got)
	}
	if n := f.Rules().Len(); n != 2 {
		t.Errorf("%d rules", n)
	}
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Errorf("left behind: %v", es)
	}
	if f, err = open(own); err != nil || f.Rules().Len() != 2 {
		t.Fatal(err)
	}

	// Without its key it is an error, not no patterns; and one that runs goes
	// on hiding.
	if _, err := open(settings.Seal{}); !errors.Is(err, settings.ErrLocked) {
		t.Errorf("no key: %v", err)
	}
	if _, err := open(settings.Seal{Key: testKey(t, "b"), Own: true}); !errors.Is(err, sealed.ErrKey) {
		t.Errorf("another key: %v", err)
	}
	was, _ := os.ReadFile(path)
	if err := os.WriteFile(path, was[:len(was)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(); !errors.Is(err, sealed.ErrKey) || f.Rules().Len() != 2 {
		t.Errorf("damaged: %v, %d rules", err, f.Rules().Len())
	}
	if _, err := f.Add("/c/*"); !errors.Is(err, sealed.ErrKey) {
		t.Errorf("adding to it: %v", err)
	}

	// Elsewhere than in a folder of local-athena's own, it stays encrypted.
	if err := os.WriteFile(path, was, 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err = open(settings.Seal{Key: own.Key}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Add("/c/*"); err != nil || !strings.HasSuffix(text(), "/c/*\n") {
		t.Errorf("%v: %q", err, text())
	}
}

// Two local-athenas that add to the file at once both have it said, and what
// one changes doesn't undo what the other did.
func TestSealedTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	own := settings.Seal{Key: testKey(t, "a"), Own: true}
	const n = 15
	done := make(chan error)
	for w := range 2 {
		f, err := OpenSealed(path, nil, false, own)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for i := range n {
				p := fmt.Sprintf("/w%d/p%d/*", w, i)
				_, err := f.Add(p)
				// Windows doesn't open a file that is just being replaced.
				for end := time.Now().Add(30 * time.Second); time.Now().Before(end) &&
					(errors.Is(err, ErrChanged) || err != nil && runtime.GOOS == "windows"); {
					_, err = f.Add(p)
				}
				if err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	f, err := OpenSealed(path, nil, false, own)
	if err != nil || f.Rules().Len() != 2*n {
		t.Fatalf("%d patterns of %d: %v", f.Rules().Len(), 2*n, err)
	}
	// The line is where it was, but the file isn't what was read.
	other, err := OpenSealed(path, nil, false, own)
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.read()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Add("/new/*"); err != nil {
		t.Fatal(err)
	}
	if err := own.Write(path, c.raw, []byte("/one/*\n")); !errors.Is(err, settings.ErrChanged) {
		t.Errorf("written over the other's: %v", err)
	}
	if err := f.Reload(); err != nil || f.Rules().Len() != 2*n+1 {
		t.Errorf("%d patterns, %v", f.Rules().Len(), err)
	}
}

func TestEncryptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hide.txt")
	const text = bom + "# jane's\r\n/patients/jane/*  # her\r\n/b/*"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []settings.Seal{{}, {Key: testKey(t, "a")}, {Key: testKey(t, "a"), Own: true}} {
		f, err := OpenSealed(path, nil, false, s)
		if err != nil || f.Sealed() || f.Rules().Len() != 2 {
			t.Fatal(err)
		}
		if done, err := f.Encrypt(); done != s.New() || f.Sealed() != s.New() || err != nil {
			t.Fatalf("%+v: %v %v", s, done, err)
		}
		b, _ := os.ReadFile(path)
		if !s.New() {
			if string(b) != text {
				t.Errorf("changed: %q", b)
			}
			continue
		}
		if got, _, err := s.Open(b); string(got) != text || err != nil {
			t.Errorf("%q %v", got, err)
		}
		// Edits keep to the file's ways.
		if err := f.Change(2, "/patients/jane/*", "/patients/*"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Add("/c/*"); err != nil {
			t.Fatal(err)
		}
		b, _ = os.ReadFile(path)
		if got, _, _ := s.Open(b); string(got) != bom+"# jane's\r\n/patients/*  # her\r\n/b/*\n/c/*\n" {
			t.Errorf("%q", got)
		}

		// A plain one put there by hand is read, and not encrypted before the
		// next start; an edit meanwhile finds out.
		if err := os.WriteFile(path, []byte("/d/*\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Add("/e/*"); err != nil || f.Sealed() {
			t.Errorf("%v, encrypted: %v", err, f.Sealed())
		}
		if b, _ := os.ReadFile(path); string(b) != "/d/*\n/e/*\n" {
			t.Errorf("%q", b)
		}
	}
}
