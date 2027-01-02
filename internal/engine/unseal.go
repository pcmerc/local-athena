package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/plainfile"
	"github.com/pcmerc/local-athena/internal/sealed"
)

// UnsealNotes puts the sealed file of events and notes, of silences, of closed
// findings or of the block list that is watched, at path in plain text for
// good, if one of keys (EventsKey's) opens it: it is written where a run
// without a key looks for it, read back, and the sealed one is deleted. What
// such a run has there already is kept, next to it; of two block lists or
// country rules, the one that was kept last. Watched records, which are in the
// block list's file, are put together. With look nothing is written.
func UnsealNotes(path string, keys sealed.Keys, look bool, now time.Time) (u sealed.Unsealed, err error) {
	name, most := notesName(path), int64(maxEventsFile)
	switch name {
	case silencesName:
		most = maxSilencesFile
	case closingsName:
		most = maxClosingsFile
	case blockedName:
		most = maxBlockedFile
	}
	b, err := plainfile.ReadFile(path, most)
	if errors.Is(err, fs.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return u, err
	}
	plain, err := keys.Open(b, name)
	if errors.Is(err, sealed.ErrKey) || errors.Is(err, sealed.ErrNotSealed) {
		u.Locked = 1
		return u, nil
	}
	if err != nil {
		return u, err
	}
	if !look {
		err := writeNotes(strings.TrimSuffix(path, ".sealed")+".json", plain, name, most, now)
		if err == nil {
			err = os.Remove(path)
		}
		if err != nil {
			u.Left = []string{path + ": " + err.Error()}
			return u, nil
		}
	}
	u.Done = 1
	return u, nil
}

// writeNotes writes plain, what UnsealNotes opened, to the file to, or adds it
// to what is there.
func writeNotes(to string, plain []byte, name string, most int64, now time.Time) error {
	if _, err := os.Lstat(to); errors.Is(err, fs.ErrNotExist) {
		return putNotes(to, plain, most)
	}
	switch name {
	case silencesName:
		return joinNotes(to, plain, now, readSilences, parseSilences, addSilences, saveSilences, sameSilence)
	case closingsName:
		return joinNotes(to, plain, now,
			func(p string, k *sealed.Key, _ time.Time) ([]Closing, int, error) { return readClosings(p, k) },
			func(b []byte, _ time.Time) ([]Closing, int, error) { return parseClosings(b) },
			addClosings, saveClosings, sameClosing)
	case blockedName:
		there, err := readBlocked(to, nil)
		if err != nil {
			return fmt.Errorf("%s is there already, and can't be read: %s", filepath.Base(to), withoutPath(err))
		}
		was, err := parseKept(plain)
		if err != nil {
			return err
		}
		list, n, watched := joinKept(there, was)
		if n+watched == 0 {
			return nil
		}
		if err := saveBlocked(to, list, nil); err != nil {
			return err
		}
		if got, err := readBlocked(to, nil); err != nil {
			return err
		} else if !list.same(got) {
			return errPlainCopy
		}
		return nil
	}
	return joinNotes(to, plain, now,
		func(p string, k *sealed.Key, _ time.Time) ([]Event, int, error) { return readEvents(p, k) },
		func(b []byte, _ time.Time) ([]Event, int, error) { return parseEvents(b) },
		addEvents, saveEvents, sameEvent)
}

var errPlainCopy = errors.New("the plain copy doesn't read the same")

func putNotes(to string, plain []byte, most int64) error {
	if err := writePrivate(to, plain, ".notes-*.json"); err != nil {
		return err
	}
	if got, err := plainfile.ReadFile(to, most); err != nil {
		return err
	} else if !bytes.Equal(got, plain) {
		return errPlainCopy
	}
	return nil
}

// joinNotes adds what is in plain to the plain file to.
func joinNotes[T any](to string, plain []byte, now time.Time,
	read func(string, *sealed.Key, time.Time) ([]T, int, error), parse func([]byte, time.Time) ([]T, int, error),
	add func(there, was []T) ([]T, error), save func(string, []T, *sealed.Key) error, same func(a, b T) bool) error {
	there, bad, err := read(to, nil, now)
	if err != nil {
		return err
	}
	was, bad2, err := parse(plain, now)
	if err != nil {
		return err
	}
	if bad > 0 {
		return fmt.Errorf("%s has some already, and %w", filepath.Base(to), errBad(bad))
	}
	if bad2 > 0 {
		return fmt.Errorf("it has entries that can't be read, so it can't be put together with %s: move that one elsewhere, and start again", filepath.Base(to))
	}
	all, err := add(there, was)
	if err != nil {
		return err
	}
	if slices.EqualFunc(all, there, same) {
		return nil
	}
	if err := save(to, all, nil); err != nil {
		return err
	}
	got, _, err := read(to, nil, now)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(got, all, same) {
		return errPlainCopy
	}
	return nil
}
