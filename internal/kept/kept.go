// Package kept is the folder of incident reports that alerts and the daily
// digest leave (--alert-report-dir): a file each, called what the report is,
// or, with --encrypt-cache, encrypted, under a name that says nothing without
// the key. The folder may be shared, and have other things in it: only a file
// with a report's name, straight in it, is read, listed or removed; no link
// and no folder.
package kept

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/local-athena/internal/sealed"
)

// plainName is what a report is called: incident-, then what the page and
// --alert-report make of the table, the range and the rule.
var plainName = regexp.MustCompile(`^incident-[A-Za-z0-9][A-Za-z0-9._-]{0,220}\.(html|md)$`)

// IsName is whether a report can be called name.
func IsName(name string) bool { return plainName.MatchString(name) }

// sealedName is an encrypted report's file; what is in the middle, the key
// makes of the report's name.
var sealedName = regexp.MustCompile(`^incident-[0-9a-f]{32}\.sealed$`)

// halfName is a report still being written: one that is old was never
// finished.
var halfName = regexp.MustCompile(`^\.local-athena-[0-9]+$`)

const (
	// maxText is the most of a report that is encrypted, or opened: it is in
	// memory whole. local-athena's own are a few MiB at most.
	maxText = 64 << 20
	// nameRoom is how long a name is made before it is encrypted, so that
	// its length doesn't show and the text after it starts at one place.
	nameRoom = 256
	// halfOld is when a report still being written was never finished.
	halfOld = time.Hour
)

// Store is the folder.
type Store struct {
	dir string
	key *sealed.Key
}

// New is the store of the reports in dir, kept in plain text, or encrypted if
// there is a key.
func New(dir string, key *sealed.Key) *Store { return &Store{dir: filepath.Clean(dir), key: key} }

// Dir is the folder.
func (s *Store) Dir() string { return s.dir }

// Sealed reports whether the reports are encrypted.
func (s *Store) Sealed() bool { return s.key != nil }

// A Report is one that is kept.
type Report struct {
	Name string
	Size int64     // its text's
	At   time.Time // when it was made
}

func (s *Store) sealedFile(name string) string {
	return "incident-" + s.key.Name(name) + ".sealed"
}

// An encrypted report is two sealed parts, one after the other: its name, so
// that a list needn't read all of each, and its text. Each is for that part
// of that file alone.

func partName(file string) string { return file + " name" }
func partText(file string) string { return file + " text" }

func seal(k *sealed.Key, file, name, text string) ([]byte, error) {
	if len(text) > maxText {
		return nil, sealed.ErrTooLarge
	}
	padded := make([]byte, nameRoom)
	if copy(padded, name) < len(name) {
		return nil, sealed.ErrTooLarge
	}
	head, err := k.SealFor(padded, partName(file))
	if err != nil {
		return nil, err
	}
	body, err := k.SealFor([]byte(text), partText(file))
	if err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// headSize is how long the part with the name is.
func headSize(k *sealed.Key) int { return nameRoom + k.Overhead() }

// openName is the name in f, an encrypted report called file, which is read up
// to where the text starts.
func openName(k *sealed.Key, f io.Reader, file string) (string, error) {
	head := make([]byte, headSize(k))
	if n, err := io.ReadFull(f, head); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		head = head[:n] // not one, or damaged
	} else if err != nil {
		return "", err
	}
	b, err := k.OpenFor(head, partName(file))
	if errors.Is(err, sealed.ErrNotSealed) {
		err = sealed.ErrKey
	}
	if err != nil {
		return "", err
	}
	name := string(bytes.TrimRight(b, "\x00"))
	if !IsName(name) || "incident-"+k.Name(name)+".sealed" != file {
		return "", sealed.ErrKey
	}
	return name, nil
}

// openText is the text that follows.
func openText(k *sealed.Key, f io.Reader, file string) (string, error) {
	b, err := io.ReadAll(io.LimitReader(f, maxText+sealedRoom))
	if err != nil {
		return "", err
	}
	if len(b) == maxText+sealedRoom {
		return "", sealed.ErrTooLarge
	}
	if b, err = k.OpenFor(b, partText(file)); errors.Is(err, sealed.ErrNotSealed) {
		err = sealed.ErrKey
	}
	return string(b), err
}

// sealedRoom is more than sealing adds.
const sealedRoom = 1 << 10

// open opens the file called file, a plain one: not a link or a folder.
func open(root *os.Root, file string) (*os.File, fs.FileInfo, error) {
	fi, err := root.Lstat(file)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s: %w", file, fs.ErrNotExist)
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, nil, err
	}
	if fi, err = f.Stat(); err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s: %w", file, fs.ErrNotExist)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// files calls each with the name of everything in the folder.
func files(ctx context.Context, root *os.Root, each func(string)) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		names, err := d.Readdirnames(1000)
		for _, name := range names {
			each(name)
		}
		if err == io.EOF {
			return nil
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return err
		}
	}
}

// List lists the reports, the newest first. locked is how many more there are
// that can't be read: encrypted, and not with this store's key.
func (s *Store) List(ctx context.Context) (list []Report, locked int, err error) {
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	have := map[string]bool{} // by the encrypted ones: a plain one of the name is older
	var plain []Report
	err = files(ctx, root, func(file string) {
		switch {
		case IsName(file):
			// Not through a link, and one that has just gone is not there.
			if fi, err := root.Lstat(file); err == nil && fi.Mode().IsRegular() {
				plain = append(plain, Report{Name: file, Size: fi.Size(), At: fi.ModTime().UTC()})
			}
		case sealedName.MatchString(file):
			r, err := s.look(root, file)
			switch {
			case err == nil:
				have[r.Name] = true
				list = append(list, r)
			case !errors.Is(err, fs.ErrNotExist):
				locked++
			}
		}
	})
	if err != nil {
		return nil, 0, err
	}
	for _, r := range plain {
		if !have[r.Name] {
			list = append(list, r)
		}
	}
	slices.SortFunc(list, func(a, b Report) int {
		return cmp.Or(b.At.Compare(a.At), strings.Compare(a.Name, b.Name))
	})
	return list, locked, nil
}

// look is what there is to say of an encrypted report without reading its
// text.
func (s *Store) look(root *os.Root, file string) (Report, error) {
	f, fi, err := open(root, file)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	if s.key == nil {
		return Report{}, sealed.ErrKey
	}
	name, err := openName(s.key, f, file)
	if err != nil {
		return Report{}, err
	}
	return s.report(name, fi), nil
}

func (s *Store) report(name string, fi fs.FileInfo) Report {
	return Report{Name: name, Size: max(fi.Size()-int64(headSize(s.key)+s.key.Overhead()), 0), At: fi.ModTime().UTC()}
}

// Get says how large the report called name is, and from when; the error is
// fs.ErrNotExist when there is none.
func (s *Store) Get(name string) (Report, error) {
	r, f, err := s.open(name)
	if err != nil {
		return r, err
	}
	return r, f.Close()
}

// Open opens the report called name, to read its text.
func (s *Store) Open(name string) (Report, io.ReadCloser, error) {
	r, f, err := s.open(name)
	if err != nil {
		return r, nil, err
	}
	file := filepath.Base(f.Name())
	if !sealedName.MatchString(file) {
		return r, f, nil
	}
	defer f.Close()
	text, err := openText(s.key, f, file)
	if err != nil {
		return r, nil, fmt.Errorf("%s: %w", file, err)
	}
	return r, io.NopCloser(strings.NewReader(text)), nil
}

// open opens the file that has the report called name, where its text starts:
// the encrypted one if there is one.
func (s *Store) open(name string) (Report, *os.File, error) {
	if !IsName(name) {
		return Report{}, nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	// A root, so that nothing outside the folder is reached whatever is in it.
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return Report{}, nil, err
	}
	defer root.Close()
	if s.key != nil {
		file := s.sealedFile(name)
		f, fi, err := open(root, file)
		if err == nil {
			if _, err = openName(s.key, f, file); err != nil {
				f.Close()
				return Report{}, nil, fmt.Errorf("%s: %w", file, err)
			}
			return s.report(name, fi), f, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return Report{}, nil, err
		}
	}
	f, fi, err := open(root, name)
	if err != nil {
		return Report{}, nil, err
	}
	return Report{Name: name, Size: fi.Size(), At: fi.ModTime().UTC()}, f, nil
}

// Save keeps a report called name, in place of one of that name, and says
// which file it is in.
func (s *Store) Save(name, text string) (path string, err error) {
	if s.key == nil {
		return WriteFile(s.dir, name, []byte(text))
	}
	if !IsName(name) {
		return "", errors.New("it can't be called what it is") // the page couldn't open it
	}
	file := s.sealedFile(name)
	b, err := seal(s.key, file, name, text)
	if err != nil {
		return "", err
	}
	if path, err = WriteFile(s.dir, file, b); err != nil {
		return "", err
	}
	// One of a run without the key, which this one is in place of. If it
	// can't go, TakePlain says so at the next start.
	if root, err := os.OpenRoot(s.dir); err == nil {
		defer root.Close()
		if fi, err := root.Lstat(name); err == nil && fi.Mode().IsRegular() {
			root.Remove(name)
		}
	}
	return path, nil
}

// WriteFile writes b to name in dir, whole or not at all: a name that is there
// already is replaced, a link not followed.
func WriteFile(dir, name string, b []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".local-athena-*") // 0600: it holds what the logs do
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, filepath.Base(name))
	_, err = f.Write(b)
	// A folder made for a group to share (chmod 2770: it writes there, and
	// what is made there is the group's) has reports it can read: how
	// someone reads what a container, another user, keeps for them.
	if fi, serr := os.Stat(dir); serr == nil && fi.Mode()&fs.ModeSetgid != 0 && fi.Mode().Perm()&0o020 != 0 {
		err = errors.Join(err, f.Chmod(0o640))
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return path, nil
}

// Delete removes the report called name for good; the error is fs.ErrNotExist
// when there is none.
func (s *Store) Delete(name string) error {
	gone := fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	if !IsName(name) {
		return gone
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	list := []string{name}
	if s.key != nil {
		list = append(list, s.sealedFile(name))
	}
	n := 0
	for _, file := range list {
		// As for opening one: a link or a folder is no report, whatever its name.
		fi, err := root.Lstat(file)
		if err == nil && !fi.Mode().IsRegular() {
			continue
		}
		if err == nil {
			err = root.Remove(file)
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return gone
	}
	return nil
}

// Clear removes the reports made over age ago, with whatever key, and says how
// many. The error is the first one's.
func (s *Store) Clear(age time.Duration, now time.Time) (int, error) {
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer root.Close()
	n := 0
	var first error
	err = files(context.Background(), root, func(file string) {
		half := halfName.MatchString(file)
		if !half && !IsName(file) && !sealedName.MatchString(file) {
			return
		}
		fi, err := root.Lstat(file)
		if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) <= age {
			return
		}
		switch err := root.Remove(file); {
		case err == nil && !half:
			n++
		case err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil:
			first = err
		}
	})
	return n, cmp.Or(first, err)
}

// TakePlain encrypts the reports in the folder that are in plain text: each is
// written encrypted, that is read back, and the plain one is deleted. It says
// how many, and in left which stay as they are, and why. Where there is an
// encrypted one of the name already, the newer of the two is kept, as when one
// is written again.
func (s *Store) TakePlain() (n int, left []string, err error) {
	if s.key == nil {
		return 0, nil, errors.New("there is no key to encrypt reports with")
	}
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	defer root.Close()
	var names []string
	err = files(context.Background(), root, func(file string) {
		fi, err := root.Lstat(file)
		switch {
		case err != nil || !fi.Mode().IsRegular():
		case IsName(file):
			names = append(names, file)
		case halfName.MatchString(file) && time.Since(fi.ModTime()) > halfOld:
			root.Remove(file) // what a run that was cut off left
		}
	})
	if err != nil {
		return 0, nil, err
	}
	for _, name := range names {
		switch err := s.takeFile(root, name); {
		case errors.Is(err, fs.ErrNotExist): // another run took it over meanwhile
		case err != nil:
			left = append(left, fmt.Sprintf("%s: %v", name, err))
		default:
			n++
		}
	}
	return n, left, nil
}

func (s *Store) takeFile(root *os.Root, name string) error {
	f, fi, err := open(root, name)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxText+1))
	f.Close()
	if err != nil {
		return err
	}
	file := s.sealedFile(name)
	if there, _, err := readSealed(root, s.key, file); err != nil || there.At.Before(fi.ModTime()) {
		if err := writeSealed(root, s.dir, s.key, file, name, string(b), fi.ModTime()); err != nil {
			return err
		}
	}
	return root.Remove(name)
}

// readSealed reads all of an encrypted report.
func readSealed(root *os.Root, k *sealed.Key, file string) (Report, string, error) {
	f, fi, err := open(root, file)
	if err != nil {
		return Report{}, "", err
	}
	defer f.Close()
	name, err := openName(k, f, file)
	if err != nil {
		return Report{}, "", err
	}
	text, err := openText(k, f, file)
	return Report{Name: name, Size: int64(len(text)), At: fi.ModTime()}, text, err
}

// writeSealed writes a report encrypted with k to file, made at the time at,
// and sees that it reads the same.
func writeSealed(root *os.Root, dir string, k *sealed.Key, file, name, text string, at time.Time) error {
	b, err := seal(k, file, name, text)
	if err != nil {
		return err
	}
	if _, err := WriteFile(dir, file, b); err != nil {
		return err
	}
	r, got, err := readSealed(root, k, file)
	if err != nil {
		return err
	}
	if r.Name != name || got != text {
		return errors.New("the encrypted copy doesn't read the same")
	}
	return root.Chtimes(file, at, at)
}

// HasSealed reports whether there are encrypted reports in dir.
func HasSealed(dir string) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	has := false
	files(context.Background(), root, func(file string) { has = has || sealedName.MatchString(file) })
	return has
}

// Rekey gives the encrypted reports in dir the new key, and counts them by
// which key they had. Each is written anew, as its file's name goes by the key
// too, and read back; then the old file is deleted. With look nothing is
// written.
func Rekey(ctx context.Context, dir string, c *sealed.Change, look bool) (n map[sealed.State]int, err error) {
	n = map[sealed.State]int{}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return n, err
	}
	defer root.Close()
	var all []string
	if err := files(ctx, root, func(file string) {
		if sealedName.MatchString(file) {
			all = append(all, file)
		}
	}); err != nil {
		return n, err
	}
	for _, file := range all {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		st, err := rekeyFile(root, dir, file, c, look)
		if errors.Is(err, fs.ErrNotExist) {
			continue // deleted meanwhile, or no file
		}
		n[st]++
		if err != nil {
			return n, fmt.Errorf("%s: %w", file, err)
		}
	}
	return n, nil
}

// Unseal puts the encrypted reports in dir in plain text for good, those that
// one of keys opens: each is written under its name, with its time, that is
// read back, and the encrypted one is deleted. Where there is a plain one of
// the name already, the newer of the two is kept, as when one is written
// again. With look nothing is written.
func Unseal(ctx context.Context, dir string, keys sealed.Keys, look bool) (u sealed.Unsealed, err error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return u, err
	}
	defer root.Close()
	var all []string
	if err := files(ctx, root, func(file string) {
		if sealedName.MatchString(file) {
			all = append(all, file)
		}
	}); err != nil {
		return u, err
	}
	for _, file := range all {
		if err := ctx.Err(); err != nil {
			return u, err
		}
		switch err := unsealFile(root, dir, file, keys, look); {
		case errors.Is(err, fs.ErrNotExist): // deleted meanwhile, or no file
		case errors.Is(err, sealed.ErrKey):
			u.Locked++
		case err != nil:
			u.Left = append(u.Left, fmt.Sprintf("the report in %s: %v", file, err))
		default:
			u.Done++
		}
	}
	return u, nil
}

func unsealFile(root *os.Root, dir, file string, keys sealed.Keys, look bool) error {
	var r Report
	var text string
	err := sealed.ErrKey
	for _, k := range keys {
		if r, text, err = readSealed(root, k, file); !errors.Is(err, sealed.ErrKey) {
			break
		}
	}
	if err != nil || look {
		return err
	}
	if fi, err := root.Lstat(r.Name); err != nil || fi.ModTime().Before(r.At) {
		if _, err := WriteFile(dir, r.Name, []byte(text)); err != nil {
			return err
		}
		got, err := root.ReadFile(r.Name)
		if err != nil {
			return err
		}
		if string(got) != text {
			root.Remove(r.Name) // as the newer of the two it would be kept
			return errors.New("the plain copy doesn't read the same")
		}
		if err := root.Chtimes(r.Name, r.At, r.At); err != nil {
			return err
		}
	}
	return root.Remove(file)
}

func rekeyFile(root *os.Root, dir, file string, c *sealed.Change, look bool) (sealed.State, error) {
	if _, _, err := readSealed(root, c.To(), file); err == nil {
		return sealed.New, nil
	} else if !errors.Is(err, sealed.ErrKey) {
		return sealed.Unknown, err
	}
	for _, k := range c.Old() {
		r, text, err := readSealed(root, k, file)
		if errors.Is(err, sealed.ErrKey) {
			continue
		}
		if err != nil || look {
			return sealed.Old, err
		}
		to := "incident-" + c.To().Name(r.Name) + ".sealed"
		if err := writeSealed(root, dir, c.To(), to, r.Name, text, r.At); err != nil {
			return sealed.Old, err
		}
		return sealed.Old, root.Remove(file)
	}
	return sealed.Unknown, nil
}
