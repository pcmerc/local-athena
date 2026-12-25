// Package settings is how the settings files local-athena changes itself (the
// patterns to hide, the allowlist, the team list) are on disk: in plain text,
// or encrypted, with --encrypt-cache, where they are local-athena's own and not
// one the user named and keeps elsewhere. An encrypted one has the name the
// plain one had, so that a run without the key finds a file it can't read, and
// says so, rather than none: one that hides nothing, say.
package settings

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// ErrLocked: the file is encrypted, and there is no key.
var ErrLocked = errors.New("it is encrypted: give the --encrypt-cache that it was encrypted with")

// ErrChanged: the file isn't what it was when it was read, so writing it would
// undo what an editor, or another local-athena, did meanwhile.
var ErrChanged = errors.New("the file was changed by something else just now")

// Overhead is more than an encrypted file is longer than what it holds.
const Overhead = 256

// A Seal says how a settings file is kept. The zero value is in plain text.
type Seal struct {
	// Key opens an encrypted one, wherever it is, which stays encrypted
	// when it is changed; nil for no key.
	Key *sealed.Key
	// Own: the file is local-athena's own, so with a Key a new one is
	// encrypted, and TakeOver encrypts a plain one.
	Own bool
}

// New reports whether a file that isn't there yet is to be made encrypted.
func (s Seal) New() bool { return s.Own && s.Key != nil }

// Open is what a settings file with b in it says: b itself, unless it is
// encrypted, as was says.
func (s Seal) Open(b []byte) (plain []byte, was bool, err error) {
	if !sealed.IsSealed(b) {
		return b, false, nil
	}
	if s.Key == nil {
		return nil, true, ErrLocked
	}
	plain, err = s.Key.Open(b)
	return plain, true, err
}

// Write puts plain, encrypted, in the file at path (after any links), whole or
// not at all: it goes to a new file next to it, private to this user, which is
// read back and then takes its place. was is all that was in the file when it
// was read, as it is on disk; with anything else there now it is ErrChanged.
func (s Seal) Write(path string, was, plain []byte) error {
	if s.Key == nil {
		return ErrLocked
	}
	b, err := s.Key.Seal(plain)
	if err != nil {
		return err
	}
	return replace(path, was, b, func(b []byte) error {
		got, _, err := s.Open(b)
		if err == nil && !bytes.Equal(got, plain) {
			err = errors.New("the encrypted copy doesn't read the same")
		}
		return err
	})
}

// WritePlain is Write for a file that is to be in plain text.
func WritePlain(path string, was, plain []byte) error {
	return replace(path, was, plain, func(b []byte) error {
		if !bytes.Equal(b, plain) {
			return errors.New("the new file doesn't read the same")
		}
		return nil
	})
}

func replace(path string, was, b []byte, check func([]byte) error) error {
	real, err := filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		real, err = path, os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err != nil {
		return err
	}
	dir := filepath.Dir(real)
	if err := private.CheckDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".settings-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing, once it is renamed
	defer tmp.Close()
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	got, err := io.ReadAll(tmp)
	if err == nil {
		err = check(got)
	}
	if err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Between looking and replacing, no other local-athena does the same.
	unlock, err := Lock(filepath.Join(dir, "."+filepath.Base(real)+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if same, err := says(real, was); err != nil {
		return err
	} else if !same {
		return ErrChanged
	}
	err = os.Rename(tmp.Name(), real)
	for i := 0; i < 50 && err != nil && runtime.GOOS == "windows"; i++ {
		// It can't be replaced there while somebody reads it, which is
		// soon over.
		time.Sleep(20 * time.Millisecond)
		err = os.Rename(tmp.Name(), real)
	}
	return err
}

// says is whether b is all there is in the file at path; none has nothing.
func says(path string, b []byte) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return len(b) == 0, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	now, err := io.ReadAll(io.LimitReader(f, int64(len(b))+1))
	return bytes.Equal(now, b), err
}

// ErrBusy: another local-athena is writing, or was when it crashed.
var ErrBusy = errors.New("it is being changed elsewhere; try again")

// Lock makes the file called name, which others that want to write wait for to
// go, as unlock has it: so that the command line and a running local-athena
// don't write at once. One left by a crash is taken over after a while.
func Lock(name string) (unlock func(), err error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(name) }, nil
		}
		// On Windows one that is just being removed can't be opened either.
		if !errors.Is(err, fs.ErrExist) && !(runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission)) {
			return nil, err
		}
		if fi, err := os.Lstat(name); err == nil && time.Since(fi.ModTime()) > 30*time.Second {
			os.Remove(name)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w (%s is there)", ErrBusy, name)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Tries is how often to read a file again and add to what it says then, when
// it was changed while it was being written.
const Tries = 5

// TakeOver encrypts the file at path if it is in plain text and to be
// encrypted: done says that it was. It must have been read, and so found to be
// this user's, before.
func (s Seal) TakeOver(path string) (done bool, err error) {
	if !s.New() {
		return false, nil
	}
	for range Tries {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil || sealed.IsSealed(b) {
			return false, err
		}
		switch err := s.Write(path, b, b); {
		case err == nil:
			return true, nil
		case !errors.Is(err, ErrChanged):
			return false, err
		}
	}
	return false, ErrChanged
}

// Unseal puts the encrypted file at path in plain text for good, if one of keys
// opens it: that is written, read back, and takes its place. With look nothing
// is written.
func Unseal(path string, keys sealed.Keys, look bool) (u sealed.Unsealed, err error) {
	for range Tries {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return u, nil
		}
		if err != nil {
			return u, err
		}
		plain, err := keys.Open(b, "")
		switch {
		case errors.Is(err, sealed.ErrNotSealed):
			return u, nil
		case errors.Is(err, sealed.ErrKey):
			u.Locked = 1
			return u, nil
		case err != nil:
			return u, err
		}
		if !look {
			if err := WritePlain(path, b, plain); errors.Is(err, ErrChanged) {
				continue
			} else if err != nil {
				return u, err
			}
		}
		u.Done = 1
		return u, nil
	}
	return u, ErrChanged
}

// IsSealed reports whether the file at path is encrypted.
func IsSealed(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, Overhead))
	return err == nil && sealed.IsSealed(b)
}
