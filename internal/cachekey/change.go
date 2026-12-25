package cachekey

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// The keychain has two more entries while the key is changed and after: the
// key it is changed to, until all is encrypted with that, and the one before
// it, for another cache folder that still has it.
const (
	NextAccount     = "cache-key-next"
	PreviousAccount = "cache-key-previous"
)

// A Change is a change of the key: what is encrypted with one of Old is to
// be encrypted with New.
type Change struct {
	Old []string
	New string

	current   string // the keychain's key, when it is the one that changes
	unstarted bool   // New is in no keychain yet
}

// Print tells one key from another, and nothing else of it.
func Print(key string) string {
	k, err := sealed.NewKey(key, "key change")
	if err != nil {
		return ""
	}
	return k.Name("print")
}

// PlanChange finds the keys for a change from the one that from names, to the
// one that to does. With to nil, the keychain's key changes to one made for
// it, or to the one an earlier change that was cut short made. target is the
// Print of the key such a change was going to, "" for none. With look nothing
// comes of it, so nothing is put in the keychain either.
func PlanChange(from, to *Flag, target string, look bool) (*Change, error) {
	c := &Change{}
	if from.Own() {
		if to == nil {
			return nil, errors.New("say where the new key is: --to env:NAME or --to file:PATH (make one with: openssl rand -base64 32), or --to keychain for the one this machine's keychain keeps")
		}
		key, _, err := from.Key()
		if err != nil {
			return nil, err
		}
		c.Old = []string{key}
	} else {
		current, err := entry(Account)
		if err != nil {
			return nil, err
		}
		next, err := entry(NextAccount)
		if err != nil {
			return nil, err
		}
		previous, err := entry(PreviousAccount)
		if err != nil {
			return nil, err
		}
		if current == "" {
			return nil, errors.New("there is no key in this machine's keychain to change: say which key the cache has now with --encrypt-cache=env:NAME or --encrypt-cache=file:PATH")
		}
		c.Old = []string{current, next, previous}
		if to == nil {
			c.current = current
			switch {
			case next != "":
				c.New = next
			case target != "" && Print(current) == target:
				c.New = current // all but done
			case target != "" && target != Print(previous):
				return nil, errors.New("the key that the change that was cut short was going to is not in this machine's keychain")
			default:
				if c.New, err = randomKey(); err != nil {
					return nil, err
				}
				c.unstarted = true
			}
		}
	}
	if to != nil {
		var key string
		var err error
		if look {
			if key, err = to.Find(); errors.Is(err, ErrNotFound) {
				key, err = randomKey()
			}
		} else {
			key, _, err = to.Key()
		}
		if err != nil {
			return nil, fmt.Errorf("--to: %s", strings.TrimPrefix(err.Error(), "--encrypt-cache: "))
		}
		c.New = key
	}
	c.Old = slices.DeleteFunc(c.Old, func(k string) bool { return k == "" || k == c.New })
	if len(c.Old) == 0 && c.current == "" {
		if !from.Own() && !to.Own() {
			return nil, errors.New("this machine's keychain has only had the one key: leave out --to to change it to a new one")
		}
		return nil, errors.New("the new key is the same as the old one: make another with: openssl rand -base64 32")
	}
	return c, nil
}

// Keys are the keys that what is encrypted already may have: f's, or, for the
// keychain, any that it has had. None is made.
func (f *Flag) Keys() ([]string, error) {
	if f.Own() {
		key, _, err := f.Key()
		return []string{key}, err
	}
	var out []string
	for _, account := range []string{Account, NextAccount, PreviousAccount} {
		key, err := entry(account)
		if err != nil {
			return nil, err
		}
		if key != "" {
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("there is no key in this machine's keychain: say which key it is with --encrypt-cache=env:NAME or --encrypt-cache=file:PATH")
	}
	return out, nil
}

// entry is a key in the keychain, "" for none.
func entry(account string) (string, error) {
	key, err := Keyring.Get(Service, account)
	switch {
	case errors.Is(err, ErrNotFound):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("reading the key from this machine's keychain: %w\n\nUnlock the keychain, and try again", err)
	}
	return key, check(key, "the keychain entry "+Service+"/"+account)
}

// Start puts a key made for the change in the keychain, before anything is
// encrypted with it.
func (c *Change) Start() error {
	if !c.unstarted {
		return nil
	}
	if err := Keyring.Set(Service, NextAccount, c.New); err != nil {
		return fmt.Errorf("storing the new key in this machine's keychain: %w", err)
	}
	if got, err := entry(NextAccount); err != nil || got != c.New {
		return errors.Join(errors.New("the new key can't be read back from this machine's keychain"), err)
	}
	c.unstarted = false
	return nil
}

// Done makes the new key the keychain's, once all is encrypted with it, and
// keeps the old one as the previous.
func (c *Change) Done() error {
	if c.current == "" {
		return nil
	}
	if c.current != c.New {
		if err := Keyring.Set(Service, PreviousAccount, c.current); err != nil {
			return fmt.Errorf("keeping the old key in this machine's keychain: %w", err)
		}
		if err := Keyring.Set(Service, Account, c.New); err != nil {
			return fmt.Errorf("storing the new key in this machine's keychain: %w", err)
		}
	}
	if err := Keyring.Delete(Service, NextAccount); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("tidying this machine's keychain: %w", err)
	}
	return nil
}

// HasPrevious reports whether the keychain has a key from before a change.
func HasPrevious() bool {
	key, err := entry(PreviousAccount)
	return err == nil && key != ""
}
