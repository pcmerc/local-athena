package hidepaths

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/routes"
	"github.com/pcmerc/local-athena/internal/settings"
)

// A File is a file of rules, read again when asked. Someone who could
// change it could show what it hides, so it must be this user's own.
type File struct {
	path   string
	routes *routes.Set
	mount  bool
	seal   settings.Seal

	mu  sync.Mutex
	cur *Rules
	// sealed: it is encrypted, or would be if it were there.
	sealed bool
}

// Open reads the rules in the file at path, for an app with these routes
// (nil: none are known). A file that isn't there has no rules; Add makes it.
// It must be the user's own or root's, unless this is a container (mount),
// where whoever started it put the file there, as a user it doesn't know.
func Open(path string, rs *routes.Set, mount bool) (*File, error) {
	return OpenSealed(path, rs, mount, settings.Seal{})
}

// OpenSealed is Open for a file that may be, or is to be, encrypted.
func OpenSealed(path string, rs *routes.Set, mount bool, seal settings.Seal) (*File, error) {
	f := &File{path: path, routes: rs, mount: mount, seal: seal}
	if err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// Encrypt encrypts the file if it is in plain text and to be encrypted: done
// says that it was. When it can't be, it goes on in plain text.
func (f *File) Encrypt() (done bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if done, err = f.seal.TakeOver(f.path); done {
		f.sealed = true
	}
	return done, err
}

// Sealed reports whether the file is encrypted, or would be if it were there.
func (f *File) Sealed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sealed
}

// Path is where the file is.
func (f *File) Path() string { return f.path }

// Rules is what the file said when it was last read without a problem.
func (f *File) Rules() *Rules {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur
}

// ErrFewer is why Reload keeps the rules it has: a file that is gone or
// has nothing in it any more would show what was hidden. It takes saying
// so to stop hiding: Change, or a restart.
var ErrFewer = errors.New("it has no patterns any more; still hiding what it named before. To stop hiding paths, start local-athena again with --hide-paths off")

// ErrChanged is why Change did nothing: the line isn't what it was.
var ErrChanged = errors.New("the file has changed since this list was read: look at it again")

// Reload reads the file again. With a problem in it, the rules stay as
// they were.
func (f *File) Reload() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reload()
}

func (f *File) reload() error {
	c, err := f.read()
	var r *Rules
	if err == nil {
		r, err = Parse(c.text, f.routes)
	}
	if err == nil && f.cur.Active() && !r.Active() {
		err = ErrFewer
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	f.cur, f.sealed = r, c.sealed
	return nil
}

// content is what was in the file: raw as it is on disk, and text as it reads.
type content struct {
	raw, text []byte
	sealed    bool // it is encrypted, or would be if it were there
	fi        fs.FileInfo
}

func (f *File) read() (content, error) {
	fh, err := os.Open(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return content{sealed: f.seal.New()}, nil
	}
	if err != nil {
		return content{}, err
	}
	defer fh.Close()
	return f.readFrom(fh)
}

func (f *File) readFrom(fh *os.File) (c content, err error) {
	if c.fi, err = fh.Stat(); err != nil {
		return c, err
	}
	if err := f.trusted(c.fi); err != nil {
		return c, err
	}
	if c.raw, err = io.ReadAll(io.LimitReader(fh, MaxBytes+settings.Overhead)); err != nil {
		return c, err
	}
	c.text, c.sealed, err = f.seal.Open(c.raw)
	if err == nil && len(c.text) > MaxBytes {
		err = fmt.Errorf("larger than %d KiB", MaxBytes>>10)
	}
	return c, err
}

// trusted checks the open file and the folder it is in, which whoever can
// write could swap it out of.
func (f *File) trusted(fi fs.FileInfo) error {
	if f.mount {
		if !fi.Mode().IsRegular() {
			return errors.New("not a plain file")
		}
		return nil
	}
	return private.CheckSettings(f.path, fi)
}

const header = `# local-athena: what to hide of the logs, before anything of it is stored.
# One pattern a line. The logs are read again when this changes.
#   /patients/*        a path, and all beneath it ({name} is any one part,
#                      /**/ in front is any depth)
#   /search?name       only this parameter's value (?* the whole query string)
#   text MRN-\d+       text a regular expression matches, wherever it is
#   field patient_name the value under this name, wherever it is
#   files              the names of documents, scans, recordings and the like,
#                      which people upload with names in them
#   names              people's names, also joined as in Jane_Roe or jane-roe
#   addresses          public IP addresses, as labels
#   strict             every path but the ones --routes names
#   strict messages    all but the wording of what programs log
#   words orbitdb      words of your own that strict messages is to show, and
#                      names isn't to hide
`

// Add puts patterns at the end of the file, all or none of them, and reads
// it again; added is how many no rule there hid the same as already.
func (f *File) Add(patterns ...string) (added int, err error) {
	var entries []*entry
	for _, p := range patterns {
		en, err := parseLine(strings.TrimSpace(p))
		if err != nil {
			return 0, err
		}
		entries = append(entries, en)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.reload(); err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, en := range f.cur.lines {
		have[en.key()] = true
	}
	var lines []string
	for i, en := range entries {
		if !have[en.key()] {
			have[en.key()] = true
			lines = append(lines, strings.TrimSpace(patterns[i]))
		}
	}
	if len(lines) == 0 {
		return 0, nil
	}
	if n := len(f.cur.lines); n+len(lines) > MaxRules {
		return 0, fmt.Errorf("%s has %d patterns already, and there can be %d", f.path, n, MaxRules)
	}
	write := f.appendLines
	if f.sealed {
		write = f.addSealed
	}
	if err := write(lines); err != nil {
		return 0, err
	}
	return len(lines), f.reload()
}

// Change writes to in place of the pattern on a line, or, with to empty,
// takes the line out, so what only it hid is shown again; even with no
// pattern left, as someone said so. was is the pattern the line has: with
// another there now, nothing is changed. Lines further down that hide the
// same go as well, or it would stay hidden. Nothing is kept of what a line
// said, not even as a comment, as it may have a name in it.
func (f *File) Change(line int, was, to string) error {
	to = strings.TrimSpace(to)
	var now *entry
	if to != "" {
		var err error
		if now, err = parseLine(to); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.reload(); err != nil {
		return err
	}
	i := slices.IndexFunc(f.cur.lines, func(en *entry) bool { return en.line == line && en.text == was })
	if i < 0 {
		return ErrChanged
	}
	key := f.cur.lines[i].key()
	if now != nil && now.key() != key && slices.ContainsFunc(f.cur.lines, func(en *entry) bool { return en.key() == now.key() }) {
		now = nil // it is there on a line of its own
	}

	// In place, as Add does: the file stays what and where it is, with its
	// owner and mode, also where it alone is mounted in a container. An
	// encrypted one, local-athena's own, is written whole instead.
	mode := os.O_RDWR
	if f.sealed {
		mode = os.O_RDONLY
	}
	fh, err := os.OpenFile(f.path, mode, 0)
	if err != nil {
		return fmt.Errorf("nothing was changed, as the file can't be written: %w. Change line %d of it yourself", err, line)
	}
	defer fh.Close()
	old, err := f.readFrom(fh)
	if err != nil {
		return err
	}
	if old.sealed != f.sealed {
		return ErrChanged
	}
	lines := strings.Split(string(old.text), "\n")
	at := func(i int) (string, *entry) {
		text := lines[i]
		if i == 0 {
			text = strings.TrimPrefix(text, bom)
		}
		text = strings.TrimSpace(text)
		if text == "" || text[0] == '#' {
			return text, nil
		}
		en, _ := parseLine(text)
		return text, en
	}
	if line > len(lines) {
		return ErrChanged
	}
	text, en := at(line - 1)
	if en == nil || en.text != was {
		return ErrChanged
	}
	var out []string
	for i, l := range lines {
		_, other := at(i)
		switch {
		case other == nil || other.key() != key:
			out = append(out, l)
			continue
		case i == line-1 && now != nil:
			if en.path != nil && now.path != nil {
				to += strings.TrimPrefix(text, en.text) // the comment after it
			}
			if strings.HasSuffix(l, "\r") {
				to += "\r"
			}
			out = append(out, to)
		}
		if i == 0 && strings.HasPrefix(l, bom) {
			if len(out) == 0 {
				out = append(out, bom)
			} else {
				out[0] = bom + out[0]
			}
		}
	}
	b := []byte(strings.Join(out, "\n"))
	if len(b) > MaxBytes {
		return fmt.Errorf("%s would be larger than %d KiB", f.path, MaxBytes>>10)
	}
	r, err := Parse(b, f.routes)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	if old.sealed {
		fh.Close() // Windows replaces no open file
		if err := f.seal.Write(f.path, old.raw, b); errors.Is(err, settings.ErrChanged) {
			return ErrChanged
		} else if err != nil {
			return fmt.Errorf("nothing was changed: writing %s: %w", f.path, err)
		}
		f.cur = r
		return nil
	}
	if n, err := fh.Stat(); err != nil {
		return err
	} else if n.Size() != old.fi.Size() || !n.ModTime().Equal(old.fi.ModTime()) {
		return ErrChanged // by an editor, or another local-athena, just now
	}
	if err := overwrite(fh, b); err != nil {
		if e := overwrite(fh, old.raw); e != nil {
			return fmt.Errorf("writing %s, which may have lines missing now: look at it: %w", f.path, err)
		}
		return fmt.Errorf("nothing was changed: writing %s: %w", f.path, err)
	}
	f.cur = r
	return nil
}

const bom = "\uFEFF"

// overwrite makes b what fh has. The end is cut off last: cut short in
// between, the file has lines of before, which hide too much, not too
// little.
func overwrite(fh *os.File, b []byte) error {
	if _, err := fh.WriteAt(b, 0); err != nil {
		return err
	}
	if err := fh.Truncate(int64(len(b))); err != nil {
		return err
	}
	return fh.Sync()
}

// Try is the rules a file with only this line in it has: what it would
// hide.
func (f *File) Try(line string) (*Rules, error) {
	line = strings.TrimSpace(line)
	if err := CheckPattern(line); err != nil {
		return nil, err
	}
	return Parse([]byte(line), f.routes)
}

// addSealed is appendLines for an encrypted file, which is written whole: it
// makes the file where there is none. What another local-athena adds at the
// same time stays.
func (f *File) addSealed(lines []string) error {
	for range settings.Tries {
		c, err := f.read()
		if err != nil {
			return err
		}
		if !c.sealed {
			return ErrChanged // somebody put a plain one there just now
		}
		text := string(c.text)
		switch {
		case text == "":
			text = header
		case !strings.HasSuffix(text, "\n"):
			text += "\n"
		}
		text += strings.Join(lines, "\n") + "\n"
		if len(text) > MaxBytes {
			return fmt.Errorf("%s would be larger than %d KiB", f.path, MaxBytes>>10)
		}
		switch err := f.seal.Write(f.path, c.raw, []byte(text)); {
		case err == nil:
			return nil
		case !errors.Is(err, settings.ErrChanged):
			return fmt.Errorf("nothing was hidden, as the file can't be written: %w", err)
		}
	}
	return ErrChanged
}

// appendLines writes lines at the file's end, in one write, so a file kept
// in git, or reached by a link, stays where and what it is.
func (f *File) appendLines(lines []string) error {
	path, text := f.path, strings.Join(lines, "\n")
	fh, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if errors.Is(err, fs.ErrNotExist) {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := private.CheckDir(dir); err != nil {
			return err
		}
		fh, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		text = header + text
	}
	if err != nil {
		which := "the line " + lines[0]
		if len(lines) > 1 {
			which = "these lines"
		}
		return fmt.Errorf("nothing was hidden, as the file can't be written: %w. Add %s to it yourself", err, which)
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return err
	}
	if err := f.trusted(fi); err != nil {
		return err
	}
	if fi.Size()+int64(len(text))+2 > MaxBytes {
		return fmt.Errorf("%s would be larger than %d KiB", path, MaxBytes>>10)
	}
	if n := fi.Size(); n > 0 {
		last := make([]byte, 1)
		if _, err := fh.ReadAt(last, n-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			text = "\n" + text
		}
	}
	if _, err := fh.WriteString(text + "\n"); err != nil {
		return err
	}
	if err := fh.Sync(); err != nil {
		return err
	}
	return fh.Close()
}

// DefaultPath is where the rules live unless --hide-paths says: next to
// the allowlist, in the user's config folder.
func DefaultPath() string {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "local-athena", "hide-paths.txt")
}
