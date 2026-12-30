// Package filelock has local-athenas say that they are reading a folder's
// files, so that another one doesn't delete those meanwhile.
package filelock

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Name is the file in a folder that is locked. Its dot keeps it out of what
// is read as logs.
const Name = ".using"

// A Lock is one program's hold on a folder.
type Lock struct{ f *os.File }

// Use says that dir's files are in use until Close: any number may say so at
// once. While another deletes some, it waits, for at most patience.
func Use(dir string, patience time.Duration) (*Lock, error) {
	f, err := os.OpenFile(filepath.Join(dir, Name), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Lock{f: f}
	if err := l.share(patience); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// ErrBusy is Use's error when another program has the folder for itself.
var ErrBusy = errors.New("another local-athena is deleting files there")

// Free reports whether no other program has the database at path open. One
// that isn't there is free.
func Free(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil && Shut(err):
		return false, nil
	case err != nil:
		return false, err
	}
	defer f.Close()
	return Take(f)
}

// share locks the file with whoever else uses the folder.
func (l *Lock) share(patience time.Duration) error {
	for stop := time.Now().Add(patience); ; time.Sleep(20 * time.Millisecond) {
		ok, err := lock(l.f, false)
		switch {
		case err != nil:
			return err
		case ok:
			return nil
		case time.Now().After(stop):
			return ErrBusy
		}
	}
}

// Alone runs fn while nobody else uses the folder. When somebody does, it
// doesn't wait, and reports false.
func (l *Lock) Alone(fn func() error) (bool, error) {
	// Not every system turns one kind of lock into the other.
	if err := unlock(l.f); err != nil {
		return false, err
	}
	ok, err := lock(l.f, true)
	if err == nil && ok {
		err = fn()
		if uerr := unlock(l.f); err == nil {
			err = uerr
		}
	}
	if serr := l.share(30 * time.Second); err == nil {
		err = serr
	}
	return ok, err
}

// ErrHeld is Hold's error when another program had the lock all the time.
var ErrHeld = errors.New("another local-athena is changing it: try again in a moment")

// Hold runs fn while no other program is in a Hold of the lock file at path,
// which is made if it isn't there and stays. It waits its turn for at most
// patience. Where files can't be locked (some network drives), it runs fn as
// it is.
func Hold(path string, patience time.Duration, fn func() error) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fn()
	}
	defer f.Close() // which ends the lock
	for stop := time.Now().Add(patience); ; time.Sleep(20 * time.Millisecond) {
		ok, err := lock(f, true)
		switch {
		case ok || err != nil:
			return fn()
		case time.Now().After(stop):
			return ErrHeld
		}
	}
}

// Close ends the use. The file stays: another may be about to lock it.
func (l *Lock) Close() error {
	if l == nil {
		return nil
	}
	return l.f.Close()
}
