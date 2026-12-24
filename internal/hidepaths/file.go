package hidepaths

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/routes"
)

// A File is a file of rules, read again when asked. Someone who could
// change it could show what it hides, so it must be this user's own.
type File struct {
	path   string
	routes *routes.Set
	mount  bool

	mu  sync.Mutex
	cur *Rules
}

// Open reads the rules in the file at path, for an app with these routes
// (nil: none are known). A file that isn't there has no rules; Add makes it.
// It must be the user's own or root's, unless this is a container (mount),
// where whoever started it put the file there, as a user it doesn't know.
func Open(path string, rs *routes.Set, mount bool) (*File, error) {
	f := &File{path: path, routes: rs, mount: mount}
	if err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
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
// has nothing in it any more would show what was hidden. It takes a
// restart, and saying so, to stop hiding.
var ErrFewer = errors.New("it has no patterns any more; still hiding what it named before. To stop hiding paths, start local-athena again with --hide-paths off")

// Reload reads the file again. With a problem in it, the rules stay as
// they were.
func (f *File) Reload() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reload()
}

func (f *File) reload() error {
	b, err := f.read()
	var r *Rules
	if err == nil {
		r, err = Parse(b, f.routes)
	}
	if err == nil && f.cur.Active() && !r.Active() {
		err = ErrFewer
	}
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	f.cur = r
	return nil
}

func (f *File) read() ([]byte, error) {
	fh, err := os.Open(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if err := f.trusted(fi); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(fh, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("larger than %d KiB", MaxBytes>>10)
	}
	return b, nil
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
#   addresses          public IP addresses, as labels
#   strict             every path but the ones --routes names
#   strict messages    all but the wording of what programs log
#   words orbitdb      words of your own that strict messages is to show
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
	if err := f.appendLines(lines); err != nil {
		return 0, err
	}
	return len(lines), f.reload()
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
