package sealed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, err := NewKey("a cache key of thirty-two characters", "events")
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"events":[{"label":"203.0.113.9 probed /.env"}]}`)
	a, err := k.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := k.Seal(plain)
	if bytes.Equal(a, b) {
		t.Error("two seals of the same text are the same: the nonce isn't random")
	}
	if bytes.Contains(a, []byte("203.0.113.9")) || !IsSealed(a) {
		t.Errorf("sealed: %q", a)
	}
	got, err := k.Open(a)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %q %v", got, err)
	}

	// Another key, another purpose, a changed byte, a plain file.
	other, _ := NewKey("another cache key, thirty-two chars", "events")
	if _, err := other.Open(a); !errors.Is(err, ErrKey) {
		t.Errorf("other key: %v", err)
	}
	notes, _ := NewKey("a cache key of thirty-two characters", "history")
	if _, err := notes.Open(a); !errors.Is(err, ErrKey) {
		t.Errorf("other purpose: %v", err)
	}
	bad := append([]byte(nil), a...)
	bad[len(bad)-1] ^= 1
	if _, err := k.Open(bad); !errors.Is(err, ErrKey) {
		t.Errorf("changed: %v", err)
	}
	if _, err := k.Open(a[:len(header)+5]); !errors.Is(err, ErrKey) {
		t.Errorf("cut short: %v", err)
	}
	if _, err := k.Open(plain); !errors.Is(err, ErrNotSealed) {
		t.Errorf("plain: %v", err)
	}
	if _, err := NewKey("", "events"); err == nil {
		t.Error("an empty key was taken")
	}
}

func TestSealFor(t *testing.T) {
	k, err := NewKey("a cache key of thirty-two characters", "chunk")
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("an event")
	a, err := k.SealFor(plain, "group/2026/12/21/a.gz")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(plain)+k.Overhead() {
		t.Errorf("sealed %d bytes into %d, overhead %d", len(plain), len(a), k.Overhead())
	}
	if got, err := k.OpenFor(a, "group/2026/12/21/a.gz"); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %q %v", got, err)
	}
	// Under another name, or as a file of the kind not bound to a name.
	if _, err := k.OpenFor(a, "group/2026/12/21/b.gz"); !errors.Is(err, ErrKey) {
		t.Errorf("another name: %v", err)
	}
	if _, err := k.Open(a); !errors.Is(err, ErrKey) {
		t.Errorf("no name: %v", err)
	}
	b, _ := k.Seal(plain)
	if _, err := k.OpenFor(b, ""); !errors.Is(err, ErrKey) {
		t.Errorf("a file sealed without a name opened as one with an empty name: %v", err)
	}
}

func TestTooLarge(t *testing.T) {
	k, err := NewKey("a cache key of thirty-two characters", "events")
	if err != nil {
		t.Fatal(err)
	}
	// The pages of a fresh slice this size are never touched, as seal
	// refuses it before reading it.
	if _, err := k.SealFor(make([]byte, MaxPlain+1), "big"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("one byte over: %v", err)
	}
}

func TestName(t *testing.T) {
	k, err := NewKey("a cache key of thirty-two characters", "queries")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKey("another cache key, thirty-two chars", "queries")
	events, _ := NewKey("a cache key of thirty-two characters", "events")
	a := k.Name("Jane Doe")
	if len(a) != NameLen || a != k.Name("Jane Doe") {
		t.Errorf("name %q", a)
	}
	for _, b := range []string{k.Name("jane doe"), k.Name(""), other.Name("Jane Doe"), events.Name("Jane Doe")} {
		if a == b {
			t.Errorf("the same name for another: %q", b)
		}
	}
}

// A derived key is the purpose's own, and none of those that seal files.
func TestDerive(t *testing.T) {
	key := "a cache key of thirty-two characters"
	a, err := Derive(key, "events")
	if err != nil || len(a) != 32 {
		t.Fatal(a, err)
	}
	if b, _ := Derive(key, "events"); !bytes.Equal(a, b) {
		t.Error("another one the second time")
	}
	if b, _ := Derive(key, "queries"); bytes.Equal(a, b) {
		t.Error("two purposes have one key")
	}
	if b, _ := Derive("another cache key, thirty-two chars", "events"); bytes.Equal(a, b) {
		t.Error("two cache keys make one key")
	}
	if _, err := Derive("", "events"); err == nil {
		t.Error("a key made of none")
	}
	// It opens nothing that the purpose's own key sealed.
	k, _ := NewKey(key, "events")
	s, _ := k.Seal([]byte("x"))
	block, _ := aes.NewCipher(a)
	aead, _ := cipher.NewGCM(block)
	s = s[len(header):]
	if _, err := aead.Open(nil, s[:12], s[12:], []byte("events")); err == nil {
		t.Error("the key for elsewhere opens a sealed file")
	}
}
