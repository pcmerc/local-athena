// Package queries keeps saved SQL queries, one plain .sql file each, in a
// folder: by default a per-user one, or a project folder given with
// --queries so that a team can keep its queries in git.
//
// Names are checked strictly (letters, digits, spaces, _ - and ., starting
// with a letter or digit), so a name is always one plain file in the folder
// and never a path. Every file operation goes through an os.Root, which
// cannot leave the folder; symbolic links and anything else that is not a
// plain file are refused; and saves write a new 0600 file and rename it over
// the old one, so a query is never left half written.
//
// With a key (NewSealed) the queries are encrypted, their names too: a file
// is then called after its query's name as the key makes it (sealed.Key's
// Name), and holds the name and the SQL. See sealed.go.
package queries

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/sealed"
)

const (
	// MaxName is the longest name, in bytes (names are ASCII).
	MaxName = 64
	// MaxSize is the largest query, in bytes.
	MaxSize = 256 << 10
	// MaxList is the most queries listed.
	MaxList = 1000

	ext     = ".sql"
	maxDesc = 200
	headLen = 4 << 10
)

var (
	// ErrNotFound is returned for a name with no saved query.
	ErrNotFound = errors.New("there is no saved query by that name")
	// ErrExists is returned when saving over a query without replace.
	ErrExists = errors.New("a saved query by that name already exists")
)

// Query is one saved query. SQL is left out of lists.
type Query struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Panel, if set, pins the query to the dashboard: how it shows there
	// (table, bar or line), from a "-- panel: bar" line in its first
	// comments.
	Panel    string    `json:"panel,omitempty"`
	SQL      string    `json:"sql,omitempty"`
	Modified time.Time `json:"modified"`
	Size     int64     `json:"size"`
	// Author is who on the team saved it, in team mode; "" for the
	// person running local-athena. The store leaves it to its caller.
	Author string `json:"author,omitempty"`
}

// Store is a folder of saved queries. The folder is made on the first save.
type Store struct {
	dir string
	key *sealed.Key // nil: plain .sql files
	mu  sync.Mutex
}

// New returns the store for dir.
func New(dir string) *Store { return &Store{dir: filepath.Clean(dir)} }

// Dir is the folder the queries are kept in.
func (s *Store) Dir() string { return s.dir }

// DefaultDir is the per-user folder: local-athena/queries under the user's
// config folder (~/.config on Linux, ~/Library/Application Support on macOS,
// %AppData% on Windows), or "" if there is none.
func DefaultDir() string {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "local-athena", "queries")
}

var reserved = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}

func init() {
	for i := '0'; i <= '9'; i++ {
		reserved["COM"+string(i)] = true
		reserved["LPT"+string(i)] = true
	}
}

// ValidName reports why name cannot name a saved query, or nil.
func ValidName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("give the query a name")
	}
	if len(name) > MaxName {
		return fmt.Errorf("a name is at most %d characters", MaxName)
	}
	for i, r := range name {
		ok := r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
		if !ok && i > 0 {
			ok = r == ' ' || r == '_' || r == '-' || r == '.'
		}
		if !ok {
			return errors.New("a name starts with a letter or digit, and has only letters, digits, spaces and _ - . in it")
		}
	}
	if strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		return errors.New("a name cannot end with a space or a dot")
	}
	base, _, _ := strings.Cut(strings.ToUpper(name), ".")
	if reserved[strings.TrimRight(base, " ")] {
		return fmt.Errorf("%q is a reserved file name on Windows; pick another", name)
	}
	return nil
}

// open opens the folder. A folder that does not exist yet is ErrNotExist.
func (s *Store) open() (*os.Root, error) {
	fi, err := os.Stat(s.dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("the saved queries folder %s is not a folder", s.dir)
	}
	// As ssh does with its keys: a folder someone else owns or can write to
	// could be given queries you then run as yourself.
	if err := private.CheckDir(s.dir); err != nil {
		return nil, fmt.Errorf("the saved queries folder is not used: %w", err)
	}
	return os.OpenRoot(s.dir)
}

// List returns the saved queries by name, without their SQL.
func (s *Store) List() ([]Query, error) {
	out, _, err := s.ListAll()
	return out, err
}

// ListAll is List, and how many more there are that can't be read here:
// encrypted ones without the key, or with another.
func (s *Store) ListAll() (list []Query, locked int, err error) {
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return []Query{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	entries, err := readDir(root)
	if err != nil {
		return nil, 0, err
	}
	out := []Query{}
	var names []string
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if isSealedName(e.Name()) {
			if s.key == nil {
				locked++
				continue
			}
			q, err := s.readSealed(root, e.Name())
			switch {
			case errors.Is(err, sealed.ErrKey), errors.Is(err, sealed.ErrNotSealed):
				locked++
			case err == nil:
				q.SQL = ""
				out = append(out, q)
			}
			continue
		}
		if name, ok := strings.CutSuffix(e.Name(), ext); ok && s.key == nil && ValidName(name) == nil {
			names = append(names, name)
		}
	}
	sortNames(names, func(n string) string { return n })
	for _, n := range names {
		if len(out) == MaxList {
			break
		}
		// One gone or changed since the listing is left out.
		if q, err := read(root, n, false); err == nil {
			out = append(out, q)
		}
	}
	sortNames(out, func(q Query) string { return q.Name })
	return out[:min(len(out), MaxList)], locked, nil
}

func readDir(root *os.Root) ([]fs.DirEntry, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// sortNames sorts by name, in any case.
func sortNames[T any](list []T, name func(T) string) {
	sort.Slice(list, func(i, j int) bool {
		x, y := name(list[i]), name(list[j])
		a, b := strings.ToLower(x), strings.ToLower(y)
		if a != b {
			return a < b
		}
		return x < y
	})
}

// Get returns one saved query with its SQL.
func (s *Store) Get(name string) (Query, error) {
	if err := ValidName(name); err != nil {
		return Query{}, err
	}
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return Query{}, ErrNotFound
	}
	if err != nil {
		return Query{}, err
	}
	defer root.Close()
	return s.read(root, name)
}

// read reads the whole of the query name.
func (s *Store) read(root *os.Root, name string) (Query, error) {
	if s.key != nil {
		return s.readSealed(root, s.file(name))
	}
	return read(root, name, true)
}

// file is the name of the query name's file.
func (s *Store) file(name string) string {
	if s.key != nil {
		return s.key.Name(name) + sealedExt
	}
	return name + ext
}

// readFile reads at most most bytes of file, which is to be a plain one, and
// this user's alone; one of more than size bytes is refused.
func readFile(root *os.Root, file string, size, most int64) ([]byte, fs.FileInfo, error) {
	fi, err := root.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a plain file (a link, say), so it is not read", file)
	}
	// Nor one someone else owns or can change, in a folder that is yours.
	if err := private.CheckFileInfo(file, fi); err != nil {
		return nil, nil, fmt.Errorf("%w, so it is not run", err)
	}
	if fi.Size() > size {
		return nil, nil, tooLarge(file)
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	// The same file as the one checked above, not one put in its place.
	if fi2, err := f.Stat(); err != nil || !os.SameFile(fi, fi2) {
		return nil, nil, fmt.Errorf("%s changed while it was read; try again", file)
	}
	b, err := io.ReadAll(io.LimitReader(f, most))
	return b, fi, err
}

func tooLarge(file string) error {
	return fmt.Errorf("%s is larger than %d KB, the most a saved query can be", file, MaxSize>>10)
}

// read reads name's .sql file: all of it with full, else just enough for the
// description.
func read(root *os.Root, name string, full bool) (Query, error) {
	file := name + ext
	size, most := int64(math.MaxInt64), int64(headLen)
	if full {
		size, most = MaxSize, MaxSize+1
	}
	b, fi, err := readFile(root, file, size, most)
	if err != nil {
		return Query{}, err
	}
	q := Query{Name: name, Modified: fi.ModTime().UTC(), Size: fi.Size(), Description: describe(b), Panel: PanelOf(string(b))}
	if full {
		if len(b) > MaxSize {
			return Query{}, tooLarge(file)
		}
		if !utf8.Valid(b) {
			return Query{}, fmt.Errorf("%s is not UTF-8 text", file)
		}
		q.SQL = string(b)
	}
	return q, nil
}

// panelLine is a "-- panel: bar" line.
var panelLine = regexp.MustCompile(`(?i)^--\s*panel\s*:\s*([a-z]*)\s*$`)

// PanelOf is how a query asks to show on the dashboard, in lower case, from
// a "-- panel: <how>" line among the comments it starts with; "" if none.
func PanelOf(sql string) string {
	for _, line := range strings.Split(strings.TrimPrefix(sql, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "--") {
			break
		}
		if m := panelLine.FindStringSubmatch(line); m != nil {
			if m[1] == "" {
				return "table"
			}
			return strings.ToLower(m[1])
		}
	}
	return ""
}

// describe is the text of a "--" comment on the query's first line.
func describe(b []byte) string {
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	text, ok := strings.CutPrefix(line, "--")
	if !ok || panelLine.MatchString(line) {
		return ""
	}
	text = strings.ToValidUTF8(strings.TrimSpace(strings.TrimLeft(text, "-")), "")
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
	if utf8.RuneCountInString(text) > maxDesc {
		text = string([]rune(text)[:maxDesc-1]) + "…"
	}
	return text
}

// CheckSQL reports why sql cannot be saved, or nil.
func CheckSQL(sql string) error {
	switch {
	case strings.TrimSpace(sql) == "":
		return errors.New("there is nothing to save: the query is empty")
	case len(sql) >= MaxSize:
		return fmt.Errorf("a saved query is at most %d KB", MaxSize>>10)
	case !utf8.ValidString(sql):
		return errors.New("the query is not UTF-8 text")
	case strings.ContainsRune(sql, 0):
		return errors.New("the query has a NUL character in it")
	}
	return nil
}

// Save writes sql as name. An existing query is replaced only with replace.
func (s *Store) Save(name, sql string, replace bool) (Query, error) {
	if err := ValidName(name); err != nil {
		return Query{}, err
	}
	if err := CheckSQL(sql); err != nil {
		return Query{}, err
	}
	if !strings.HasSuffix(sql, "\n") {
		sql += "\n"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Query{}, fmt.Errorf("cannot make the saved queries folder: %w", err)
	}
	root, err := s.open()
	if err != nil {
		return Query{}, err
	}
	defer root.Close()
	if err := s.write(root, name, sql, replace); err != nil {
		return Query{}, err
	}
	return s.read(root, name)
}

// write writes name's file.
func (s *Store) write(root *os.Root, name, sql string, replace bool) error {
	file := s.file(name)
	fi, err := root.Lstat(file)
	switch {
	case err == nil && !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a plain file (a link, say), so it is not replaced", file)
	case err == nil && !replace:
		return ErrExists
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	}
	b := []byte(sql)
	if s.key != nil {
		if b, err = s.seal(name, sql); err != nil {
			return err
		}
	}
	rb := make([]byte, 8)
	_, _ = rand.Read(rb)
	// A dot name, which List skips, so a failed save never shows up.
	tmp := tmpPrefix + hex.EncodeToString(rb) + tmpSuffix
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, file)
	}
	if err != nil {
		root.Remove(tmp)
		return fmt.Errorf("cannot save %s: %w", name, err)
	}
	return nil
}

const tmpPrefix, tmpSuffix = ".save-", ".tmp"

// Delete removes a saved query.
func (s *Store) Delete(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	defer root.Close()
	file := s.file(name)
	fi, err := root.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file (a link, say), so it is not deleted", file)
	}
	return root.Remove(file)
}
