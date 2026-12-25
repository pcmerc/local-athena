package queries

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// sealedExt ends the name of an encrypted query's file; before it is what
// the key makes of the query's name.
const sealedExt = ".sealed"

// NewSealed returns the store for dir, with its queries encrypted with key.
func NewSealed(dir string, key *sealed.Key) *Store {
	return &Store{dir: filepath.Clean(dir), key: key}
}

// Sealed reports whether the queries are encrypted.
func (s *Store) Sealed() bool { return s.key != nil }

// Ref is what to call the query name elsewhere on disk, such as in the list
// of who on the team saved it: its name, or, where names are encrypted, what
// the key makes of it.
func (s *Store) Ref(name string) string {
	if s.key == nil || IsRef(name) {
		return name
	}
	return refPrefix + s.key.Name(name)
}

// refPrefix starts a Ref that isn't a name, which has no colon in it.
const refPrefix = "sealed:"

// IsRef reports whether name is a Ref of an encrypted query.
func IsRef(name string) bool { return strings.HasPrefix(name, refPrefix) }

func isSealedName(file string) bool {
	base, ok := strings.CutSuffix(file, sealedExt)
	return ok && len(base) == sealed.NameLen && strings.Trim(base, "0123456789abcdef") == ""
}

// seal is the contents of name's file: the name on a line of its own, then
// the SQL, encrypted for that file alone.
func (s *Store) seal(name, sql string) ([]byte, error) {
	return s.key.SealFor([]byte(name+"\n"+sql), s.key.Name(name))
}

// readSealed reads an encrypted query's file.
func (s *Store) readSealed(root *os.Root, file string) (Query, error) {
	most := int64(MaxSize + MaxName + 1 + s.key.Overhead())
	b, fi, err := readFile(root, file, most, most+1)
	if err != nil {
		return Query{}, err
	}
	base := strings.TrimSuffix(file, sealedExt)
	plain, err := s.key.OpenFor(b, base)
	if err != nil {
		return Query{}, fmt.Errorf("the saved query in %s: %w", file, err)
	}
	name, sql, ok := strings.Cut(string(plain), "\n")
	if !ok || ValidName(name) != nil || s.key.Name(name) != base || !utf8.ValidString(sql) {
		return Query{}, fmt.Errorf("the saved query in %s: %w", file, sealed.ErrKey)
	}
	return Query{Name: name, Modified: fi.ModTime().UTC(), Size: int64(len(sql)), Description: describe([]byte(sql)), Panel: PanelOf(sql), SQL: sql}, nil
}

// Taken is a query TakePlain encrypted.
type Taken struct {
	Was, Now string // its name before, and now
	// There: it was there already, encrypted, under that name.
	There bool
}

// TakePlain encrypts the plain .sql files in the folder, for a store with a
// key: each is written encrypted, that is read back, and the plain one is
// deleted. left are the ones that stay as they are, and why. A query of the
// same name that is encrypted already keeps its name, and the plain one gets
// a number after it, unless they are the same.
func (s *Store) TakePlain() (taken []Taken, left []string, err error) {
	if s.key == nil {
		return nil, nil, errors.New("there is no key to encrypt saved queries with")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	entries, err := readDir(root)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		file := e.Name()
		if strings.HasPrefix(file, tmpPrefix) && strings.HasSuffix(file, tmpSuffix) {
			// What a save left that was cut off; not one going on now.
			if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > time.Hour {
				root.Remove(file)
			}
			continue
		}
		name, ok := strings.CutSuffix(file, ext)
		if !ok || strings.HasPrefix(file, ".") {
			continue
		}
		t, err := s.takeFile(root, name)
		if errors.Is(err, ErrNotFound) {
			continue // another run took it over meanwhile
		}
		if err != nil {
			left = append(left, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		taken = append(taken, t)
	}
	return taken, left, nil
}

func (s *Store) takeFile(root *os.Root, name string) (Taken, error) {
	if err := ValidName(name); err != nil {
		return Taken{}, err
	}
	q, err := read(root, name, true)
	if err != nil {
		return Taken{}, err
	}
	to, there, err := s.freeName(root, name, q.SQL)
	if err != nil {
		return Taken{}, err
	}
	if !there {
		if err := s.write(root, to, q.SQL, true); err != nil {
			return Taken{}, err
		}
		if err := root.Chtimes(s.file(to), q.Modified, q.Modified); err != nil {
			return Taken{}, err
		}
	}
	if got, err := s.readSealed(root, s.file(to)); err != nil {
		return Taken{}, err
	} else if got.Name != to || got.SQL != q.SQL {
		return Taken{}, errors.New("the encrypted copy doesn't read the same")
	}
	return Taken{Was: name, Now: to, There: there}, root.Remove(name + ext)
}

// freeName is name, or name 2 and so on if there is a query of that name with
// other SQL in it, encrypted or plain as the store's are; there says one has the
// same SQL.
func (s *Store) freeName(root *os.Root, name, sql string) (free string, there bool, err error) {
	try := name
	for i := 2; i <= MaxList; i++ {
		q, err := s.read(root, try)
		if errors.Is(err, ErrNotFound) {
			return try, false, nil
		}
		if err != nil && s.key != nil {
			return "", false, err
		}
		// A plain one that can't be read is a file somebody has there.
		if err == nil && q.SQL == sql {
			return try, true, nil
		}
		end := fmt.Sprintf(" %d", i)
		try = strings.TrimRight(name[:min(len(name), MaxName-len(end))], " .") + end
	}
	return "", false, ErrExists
}

// HasPlain reports whether there is a plain .sql file for name.
func (s *Store) HasPlain(name string) bool {
	if ValidName(name) != nil {
		return false
	}
	fi, err := os.Lstat(filepath.Join(s.dir, name+ext))
	return err == nil && fi.Mode().IsRegular()
}
