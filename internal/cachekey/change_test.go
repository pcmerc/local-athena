package cachekey

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	keyA = "the first key, of thirty-two characters"
	keyB = "the second key, of thirty-two characters"
)

func own(t *testing.T, name, key string) *Flag {
	t.Helper()
	t.Setenv(name, key)
	return &Flag{On: true, From: "env:" + name}
}

func TestChangeOwn(t *testing.T) {
	k := &fakeKeyring{m: map[string]string{}}
	useKeyring(t, k)
	a, b := own(t, "TEST_KEY_A", keyA), own(t, "TEST_KEY_B", keyB)
	c, err := PlanChange(a, b, "", false)
	if err != nil || !slices.Equal(c.Old, []string{keyA}) || c.New != keyB {
		t.Fatalf("%+v %v", c, err)
	}
	if err := errors.Join(c.Start(), c.Done()); err != nil || len(k.m) != 0 {
		t.Errorf("a key of one's own in the keychain: %v %v", k.m, err)
	}
	for _, bad := range []struct {
		from, to *Flag
		err      string
	}{
		{a, nil, "say where the new key is"},
		{a, a, "same as the old one"},
		{a, own(t, "TEST_KEY_C", "short"), "--to: the key in the environment variable TEST_KEY_C is 5 characters"},
		{a, &Flag{On: true, From: "env:TEST_KEY_NONE"}, "--to: the environment variable TEST_KEY_NONE is not set"},
		{&Flag{}, b, "no key in this machine's keychain"},
		{&Flag{}, nil, "no key in this machine's keychain"},
	} {
		if _, err := PlanChange(bad.from, bad.to, "", false); err == nil || !strings.Contains(err.Error(), bad.err) || strings.Contains(err.Error(), "--encrypt-cache: ") {
			t.Errorf("%v, want %q", err, bad.err)
		}
	}
	if len(k.m) != 0 {
		t.Errorf("the keychain has %v", k.m)
	}

	// To the keychain: a look makes no key there, the change does.
	if c, err := PlanChange(a, &Flag{On: true}, "", true); err != nil || c.New == "" || len(k.m) != 0 {
		t.Errorf("a look: %+v %v, and the keychain has %v", c, err, k.m)
	}
	if c, err = PlanChange(a, &Flag{On: true}, "", false); err != nil || c.New == "" || k.m[Service+"/"+Account] != c.New {
		t.Errorf("%+v %v, and the keychain has %v", c, err, k.m)
	}
}

// Cut short after each step, the change goes on to the same key, and at no
// time is one that something may be encrypted with in neither place.
func TestChangeKeychain(t *testing.T) {
	k := &fakeKeyring{m: map[string]string{Service + "/" + Account: keyA}}
	useKeyring(t, k)
	entries := func() [3]string {
		return [3]string{k.m[Service+"/"+PreviousAccount], k.m[Service+"/"+Account], k.m[Service+"/"+NextAccount]}
	}
	if c, err := PlanChange(&Flag{}, nil, "", true); err != nil || len(k.m) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	c, err := PlanChange(&Flag{On: true}, nil, "", false)
	if err != nil || !slices.Equal(c.Old, []string{keyA}) || len(c.New) < MinLen || len(k.m) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	first := c.New
	if err := c.Start(); err != nil || entries() != [3]string{"", keyA, first} {
		t.Fatalf("started: %v %v", entries(), err)
	}
	at := Print(first)
	for _, was := range [][3]string{{"", keyA, first}, {keyA, keyA, first}, {keyA, first, first}, {keyA, first, ""}} {
		k.m = map[string]string{}
		for i, name := range []string{PreviousAccount, Account, NextAccount} {
			if was[i] != "" {
				k.m[Service+"/"+name] = was[i]
			}
		}
		c, err := PlanChange(&Flag{}, nil, at, false)
		if err != nil || c.New != first || !slices.Contains(c.Old, keyA) || slices.Contains(c.Old, first) {
			t.Errorf("from %v: %+v %v", was, c, err)
			continue
		}
		if err := errors.Join(c.Start(), c.Done()); err != nil || entries() != [3]string{keyA, first, ""} {
			t.Errorf("from %v: %v %v", was, entries(), err)
		}
	}
	if !HasPrevious() {
		t.Error("the old key isn't kept")
	}

	// Another cache folder with the key before, to the one there is now.
	if c, err := PlanChange(&Flag{}, &Flag{On: true}, "", false); err != nil || c.New != first || !slices.Equal(c.Old, []string{keyA}) {
		t.Errorf("to the keychain's: %+v %v", c, err)
	} else if err := errors.Join(c.Start(), c.Done()); err != nil || entries() != [3]string{keyA, first, ""} {
		t.Errorf("to the keychain's: %v %v", entries(), err)
	}
	// The next change starts anew.
	if c, err := PlanChange(&Flag{}, nil, "", false); err != nil || c.New == first || !slices.Equal(c.Old, []string{first, keyA}) {
		t.Errorf("the next: %+v %v", c, err)
	}
	// One that was going to a key that is gone.
	if _, err := PlanChange(&Flag{}, nil, Print(keyB), false); err == nil {
		t.Error("goes on to another key than before")
	}

	k.m = map[string]string{Service + "/" + Account: keyA}
	if _, err := PlanChange(&Flag{}, &Flag{On: true}, "", false); err == nil || !strings.Contains(err.Error(), "leave out --to") {
		t.Errorf("to the one key there is: %v", err)
	}
	if HasPrevious() {
		t.Error("a previous key out of nowhere")
	}
	c, err = PlanChange(&Flag{}, nil, "", false)
	if err != nil {
		t.Fatal(err)
	}
	k.setErr = errors.New("locked")
	if err := c.Start(); err == nil {
		t.Error("a new key that the keychain doesn't take")
	}
	k.getErr = errors.New("locked")
	if _, err := PlanChange(&Flag{}, nil, "", false); err == nil || !strings.Contains(err.Error(), "Unlock the keychain") {
		t.Errorf("a locked keychain: %v", err)
	}
}

func TestPrint(t *testing.T) {
	if a, b := Print(keyA), Print(keyB); a == "" || a == b || a != Print(keyA) || strings.Contains(keyA, a) {
		t.Errorf("%q %q", a, b)
	}
}
