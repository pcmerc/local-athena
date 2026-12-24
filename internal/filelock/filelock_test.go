package filelock

import (
	"errors"
	"testing"
	"time"
)

func TestLock(t *testing.T) {
	dir := t.TempDir()
	a, err := Use(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ran := 0
	fn := func() error { ran++; return nil }
	if ok, err := a.Alone(fn); !ok || err != nil || ran != 1 {
		t.Fatalf("alone: %v, %v", ok, err)
	}
	b, err := Use(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ok, err := a.Alone(fn); ok || err != nil || ran != 1 {
			t.Fatalf("with another: %v, %v", ok, err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	// Whoever comes while files are being deleted waits.
	gone := errors.New("gone")
	got := make(chan error, 1)
	ok, err := a.Alone(func() error {
		if _, err := Use(dir, 50*time.Millisecond); err == nil {
			t.Error("in use while files are deleted")
		}
		go func() {
			c, err := Use(dir, 10*time.Second)
			if err == nil {
				err = c.Close()
			}
			got <- err
		}()
		time.Sleep(50 * time.Millisecond)
		return gone
	})
	if !ok || err != gone {
		t.Fatalf("%v, %v", ok, err)
	}
	if err := <-got; err != nil {
		t.Error("after a wait:", err)
	}
	if _, err := Use(dir+"/none", 0); err == nil {
		t.Error("a folder that isn't there is in use")
	}
	var none *Lock
	if err := none.Close(); err != nil {
		t.Error(err)
	}
}
