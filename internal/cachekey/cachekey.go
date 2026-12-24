// Package cachekey finds the key --encrypt-cache encrypts the cache with:
// one kept in this machine's keychain (made the first time), or the
// person's own, read from an environment variable or a file and never
// stored anywhere by local-athena.
package cachekey

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/pcmerc/local-athena/internal/private"
)

// The keychain entry: the service and account it is filed under.
const (
	Service = "local-athena"
	Account = "cache-key"
)

// MinLen and MaxLen bound a key of the person's own, in bytes.
const (
	MinLen = 32
	MaxLen = 1024
)

// Usage says how the flag is written.
const Usage = "use --encrypt-cache alone (the key is kept in this machine's keychain), --encrypt-cache=env:NAME or --encrypt-cache=file:PATH"

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Flag is the value of --encrypt-cache. Alone it turns encryption on with
// the keychain's key; =env:NAME or =file:PATH names the person's own.
type Flag struct {
	On bool
	// From is "" for the keychain, or "env:NAME" or "file:PATH".
	From string
}

// String is the flag as given.
func (f *Flag) String() string {
	switch {
	case f == nil || !f.On:
		return "false"
	case f.From == "":
		return "true"
	}
	return f.From
}

// IsBoolFlag lets the flag be given alone.
func (f *Flag) IsBoolFlag() bool { return true }

// Set reads the flag.
func (f *Flag) Set(s string) error {
	switch {
	case s == "true" || s == "keychain":
		f.On, f.From = true, ""
	case s == "false":
		f.On, f.From = false, ""
	case strings.HasPrefix(s, "env:"):
		if !envNameRe.MatchString(s[4:]) {
			return fmt.Errorf("%q is not an environment variable's name", s[4:])
		}
		f.On, f.From = true, s
	case strings.HasPrefix(s, "file:"):
		if s[5:] == "" {
			return errors.New("file: needs the key file's path after it")
		}
		f.On, f.From = true, s
	default:
		return errors.New(Usage)
	}
	return nil
}

// Own reports whether the key is the person's own (not the keychain's).
func (f *Flag) Own() bool { return f.From != "" }

// Where says where the key comes from, for messages.
func (f *Flag) Where() string {
	switch {
	case strings.HasPrefix(f.From, "env:"):
		return "the environment variable " + f.From[4:]
	case strings.HasPrefix(f.From, "file:"):
		return "the file " + f.From[5:]
	}
	return "this machine's keychain"
}

// Keyring is the keychain the key is kept in: the operating system's
// (macOS Keychain, Windows Credential Manager, the Secret Service on
// Linux). A variable for the tests.
var Keyring interface {
	Get(service, account string) (string, error)
	Set(service, account, secret string) error
	Delete(service, account string) error
} = osKeyring{}

type osKeyring struct{}

func (osKeyring) Get(s, a string) (string, error) { return keyring.Get(s, a) }
func (osKeyring) Set(s, a, v string) error        { return keyring.Set(s, a, v) }
func (osKeyring) Delete(s, a string) error        { return keyring.Delete(s, a) }

// ErrNotFound is what a Keyring's Get returns for an entry it doesn't have.
var ErrNotFound = keyring.ErrNotFound

// Key returns the key. For the keychain, created reports that there was
// none, so a new one was made and stored.
func (f *Flag) Key() (key string, created bool, err error) {
	switch {
	case strings.HasPrefix(f.From, "env:"):
		name := f.From[4:]
		key = os.Getenv(name)
		if key == "" {
			return "", false, fmt.Errorf("--encrypt-cache: the environment variable %s is not set, or is empty", name)
		}
		return key, false, check(key, f.Where())
	case strings.HasPrefix(f.From, "file:"):
		key, err := readKeyFile(f.From[5:])
		if err != nil {
			return "", false, fmt.Errorf("--encrypt-cache: %w", err)
		}
		return key, false, check(key, f.Where())
	}
	return keychainKey()
}

func readKeyFile(path string) (string, error) {
	if err := private.CheckFile(path); err != nil {
		return "", err
	}
	fh, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, MaxLen+3))
	if err != nil {
		return "", err
	}
	// The newline an editor or echo leaves at the end is not part of it.
	return strings.TrimRight(string(b), "\r\n"), nil
}

// check refuses a key too short to be safe, or one DuckDB can't take.
func check(key, where string) error {
	switch {
	case len(key) < MinLen:
		return fmt.Errorf("--encrypt-cache: the key in %s is %d characters; it needs at least %d. Make one with: openssl rand -base64 32", where, len(key), MinLen)
	case len(key) > MaxLen:
		return fmt.Errorf("--encrypt-cache: the key in %s is longer than %d characters", where, MaxLen)
	case strings.ContainsAny(key, "\x00\r\n"):
		return fmt.Errorf("--encrypt-cache: the key in %s has a line break or NUL in it", where)
	}
	return nil
}

func keychainKey() (string, bool, error) {
	key, err := Keyring.Get(Service, Account)
	switch {
	case err == nil:
		if err := check(key, "the keychain entry "+Service+"/"+Account); err != nil {
			return "", false, err
		}
		return key, false, nil
	case !errors.Is(err, ErrNotFound):
		// Not "there is none": the keychain is locked or not there. A new
		// key now would lock out a cache made with the old one.
		return "", false, fmt.Errorf("--encrypt-cache: reading the key from this machine's keychain: %w\n\n"+
			"Unlock the keychain; or, where there is none (a server, a container), give a key of your own with --encrypt-cache=env:NAME or --encrypt-cache=file:PATH", err)
	}
	if key, err = randomKey(); err != nil {
		return "", false, err
	}
	if err := Keyring.Set(Service, Account, key); err != nil {
		return "", false, fmt.Errorf("--encrypt-cache: storing a new key in this machine's keychain: %w\n\n"+
			"Where there is no keychain (a server, a container), give a key of your own with --encrypt-cache=env:NAME or --encrypt-cache=file:PATH", err)
	}
	return key, true, nil
}

func randomKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// Find is Key for reading what is encrypted already: with none in the
// keychain it makes none, and returns ErrNotFound.
func (f *Flag) Find() (string, error) {
	if !f.Own() {
		if _, err := Keyring.Get(Service, Account); errors.Is(err, ErrNotFound) {
			return "", fmt.Errorf("--encrypt-cache: there is no key in this machine's keychain: %w", err)
		}
	}
	key, _, err := f.Key()
	return key, err
}

// Scrub replaces key in s, for error messages that might quote it.
func Scrub(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "[key]")
}
