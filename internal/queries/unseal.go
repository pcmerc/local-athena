package queries

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// Unseal puts the encrypted queries in the folder dir in plain text for good,
// those that one of keys opens: each is written as a .sql file with its name,
// and read back; then moved, if there is one, is told what they are called
// (Store.Ref), and only then the encrypted files are deleted. Where there is a
// plain one of the name already, with other SQL, the encrypted one gets a
// number after it. With look nothing is written.
func Unseal(dir string, keys sealed.Keys, look bool, moved func([]Moved) error) (u sealed.Unsealed, err error) {
	s := New(dir)
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return u, err
	}
	defer root.Close()
	entries, err := readDir(root)
	if err != nil {
		return u, err
	}
	var gone []string
	var list []Moved
	for _, e := range entries {
		file := e.Name()
		if !isSealedName(file) || !e.Type().IsRegular() {
			continue
		}
		q, err := openSealed(dir, root, file, keys)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case errors.Is(err, sealed.ErrKey), errors.Is(err, sealed.ErrNotSealed):
			u.Locked++
			continue
		case err != nil:
			return u, err
		}
		if look {
			u.Done++
			continue
		}
		to, err := s.putPlain(root, q)
		if err != nil {
			u.Left = append(u.Left, fmt.Sprintf("the saved query %s: %v", q.Name, err))
			continue
		}
		gone = append(gone, file)
		list = append(list, Moved{refPrefix + strings.TrimSuffix(file, sealedExt), to})
	}
	if len(list) > 0 && moved != nil {
		if err := moved(list); err != nil {
			return u, err
		}
	}
	for _, file := range gone {
		if err := root.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return u, err
		}
		u.Done++
	}
	return u, nil
}

// openSealed reads an encrypted query's file with whichever of keys opens it.
func openSealed(dir string, root *os.Root, file string, keys sealed.Keys) (q Query, err error) {
	err = sealed.ErrKey
	for _, k := range keys {
		if q, err = NewSealed(dir, k).readSealed(root, file); !errors.Is(err, sealed.ErrKey) {
			break
		}
	}
	return q, err
}

// putPlain writes q to a file of its own, unless there is one with the same
// SQL, and returns the name it has there.
func (s *Store) putPlain(root *os.Root, q Query) (string, error) {
	to, there, err := s.freeName(root, q.Name, q.SQL)
	if err != nil || there {
		return to, err
	}
	if err := s.write(root, to, q.SQL, false); err != nil {
		return "", err
	}
	if err := root.Chtimes(s.file(to), q.Modified, q.Modified); err != nil {
		return "", err
	}
	if got, err := read(root, to, true); err != nil {
		return "", err
	} else if got.SQL != q.SQL {
		return "", errors.New("the plain copy doesn't read the same")
	}
	return to, nil
}
