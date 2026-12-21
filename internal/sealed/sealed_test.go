package sealed

import (
	"bytes"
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
