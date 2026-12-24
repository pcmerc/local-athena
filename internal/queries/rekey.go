package queries

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// Moved is an encrypted query whose key was changed: what it is called
// elsewhere on disk (Store.Ref) before and now.
type Moved struct{ Was, Now string }

// Rekey gives the encrypted queries in the folder dir the new key, and
// counts them by which key they had. Each is written anew, as its file's
// name goes by the key too, and read back; then moved, if there is one, is
// told, and only then the old files are deleted. A query of the same name
// that has the new key already keeps its name, and the other gets a number
// after it, unless they are the same. With look nothing is written.
func Rekey(dir string, c *sealed.Change, look bool, moved func([]Moved) error) (n map[sealed.State]int, err error) {
	n = map[sealed.State]int{}
	s := NewSealed(dir, c.To())
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	defer root.Close()
	entries, err := readDir(root)
	if err != nil {
		return n, err
	}
	var gone []string
	var list []Moved
	for _, e := range entries {
		file := e.Name()
		if !isSealedName(file) || !e.Type().IsRegular() {
			continue
		}
		if _, err := s.readSealed(root, file); err == nil {
			n[sealed.New]++
			continue
		} else if !errors.Is(err, sealed.ErrKey) && !errors.Is(err, sealed.ErrNotSealed) {
			return n, err
		}
		var q Query
		found := false
		for _, k := range c.Old() {
			if q, err = NewSealed(dir, k).readSealed(root, file); err == nil {
				found = true
				break
			}
		}
		if !found {
			n[sealed.Unknown]++
			continue
		}
		n[sealed.Old]++
		if look {
			continue
		}
		to, there, err := s.freeName(root, q.Name, q.SQL)
		if err != nil {
			return n, err
		}
		if !there {
			if err := s.write(root, to, q.SQL, true); err != nil {
				return n, err
			}
			if err := root.Chtimes(s.file(to), q.Modified, q.Modified); err != nil {
				return n, err
			}
			if got, err := s.readSealed(root, s.file(to)); err != nil {
				return n, err
			} else if got.Name != to || got.SQL != q.SQL {
				return n, errors.New(file + ": the copy with the new key doesn't read the same")
			}
		}
		gone = append(gone, file)
		list = append(list, Moved{refPrefix + strings.TrimSuffix(file, sealedExt), s.Ref(to)})
	}
	if len(list) > 0 && moved != nil {
		if err := moved(list); err != nil {
			return n, err
		}
	}
	for _, file := range gone {
		if err := root.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return n, err
		}
	}
	return n, nil
}

// HasSealed reports whether there are encrypted queries in the folder dir.
func HasSealed(dir string) bool {
	root, err := New(filepath.Clean(dir)).open()
	if err != nil {
		return false
	}
	defer root.Close()
	entries, err := readDir(root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if isSealedName(e.Name()) {
			return true
		}
	}
	return false
}
