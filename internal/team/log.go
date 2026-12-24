package team

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/private"
	"github.com/pcmerc/local-athena/internal/sealed"
)

const (
	logFile = "access.log"
	// sealedLogFile is its name when it is encrypted.
	sealedLogFile = "access.sealed.log"
	// oldLog is added to the name of the one before.
	oldLog = ".1"
	// MaxLogSize is how large the access log grows before it is moved to
	// access.log.1 (replacing the one before) and started again; an
	// encrypted one, whose lines are longer, twice that.
	MaxLogSize = 10 << 20
	// maxLogText is the most of a query's SQL kept in the log, and of a
	// path and a note, which the client may have sent too, in bytes.
	maxLogText = 4 << 10
)

// Entry is one line of the access log: a request on the team address.
type Entry struct {
	Time   time.Time `json:"time"`
	Who    string    `json:"who,omitempty"` // "" for a request with no working link
	IP     string    `json:"ip"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	MS     int64     `json:"ms"`
	// SQL: a query's SQL, for the SQL view and downloads.
	SQL string `json:"sql,omitempty"`
	// Note says more: why a request was refused, say.
	Note string `json:"note,omitempty"`
}

// Log is the team's access log in the team folder, 0600: access.log, one
// JSON object a line, or, with a key, access.sealed.log, whose lines are
// each such an object encrypted, in base64. (Each has a random nonce: a key
// is good for four thousand million lines.)
type Log struct {
	dir  string
	key  *sealed.Key
	mu   sync.Mutex
	f    *os.File
	size int64
}

// OpenLog opens the access log in dir for adding to, encrypted with key
// unless that is nil.
func OpenLog(dir string, key *sealed.Key) (*Log, error) {
	l := &Log{dir: dir, key: key}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

// Path is the file it is in.
func (l *Log) Path() string { return filepath.Join(l.dir, l.file()) }

func (l *Log) file() string {
	if l.key != nil {
		return sealedLogFile
	}
	return logFile
}

func (l *Log) max() int64 {
	if l.key != nil {
		return 2 * MaxLogSize
	}
	return MaxLogSize
}

func (l *Log) open() error {
	name := l.Path()
	if fi, err := os.Lstat(name); err == nil {
		if err := private.CheckFileInfo(name, fi); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// logPurpose binds a line of the log to it.
const logPurpose = "access log line"

// sealLine is line as the encrypted log has it.
func sealLine(key *sealed.Key, line []byte) ([]byte, error) {
	b, err := key.SealFor(line, logPurpose)
	if err != nil {
		return nil, err
	}
	return base64.RawStdEncoding.AppendEncode(nil, b), nil
}

// Write adds e to the log. A log that can't be written to is not a reason
// to refuse a request, so errors are dropped.
func (l *Log) Write(e Entry) {
	if l == nil {
		return
	}
	e.Method, e.Path, e.SQL, e.Note = shorten(e.Method), shorten(e.Path), shorten(e.SQL), shorten(e.Note)
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	if l.key != nil {
		if b, err = sealLine(l.key, b); err != nil {
			return
		}
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	if l.size+int64(len(b)) > l.max() {
		l.f.Close()
		l.f = nil
		os.Rename(l.Path(), l.Path()+oldLog)
		if err := l.open(); err != nil {
			return
		}
	}
	n, _ := l.f.Write(b)
	l.size += int64(n)
}

func shorten(s string) string {
	if len(s) <= maxLogText {
		return s
	}
	cut := maxLogText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// Close closes the log.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Read is ReadLog on this log's folder, with its key.
func (l *Log) Read(n int, who string) ([]Entry, error) {
	if l == nil {
		return nil, nil
	}
	list, _, err := ReadLog(l.dir, l.key, n, who)
	return list, err
}

// LastSeen is LastSeen on this log's folder, with its key.
func (l *Log) LastSeen() map[string]time.Time {
	if l == nil {
		return nil
	}
	seen, _ := LastSeen(l.dir, l.key)
	return seen
}

// eachLine calls fn with each line of the log file at path; there may be no
// such file.
func eachLine(path string, fn func(line []byte) error) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := private.CheckFileInfo(path, fi); err != nil {
		return err
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		line, err := nextLine(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := fn(line); err != nil {
			return err
		}
	}
}

// nextLine reads a line of whatever length, which only a whole file has: a
// long one must not hide those after it.
func nextLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadBytes('\n')
	if len(line) > 0 {
		return bytes.TrimRight(line, "\r\n"), nil
	}
	return nil, err
}

// ReadLog returns the newest n entries of the access log in dir, oldest
// first: all of them with n <= 0. With who, only that person's (in any
// case). What is encrypted is read with key; locked is how many lines can't
// be, as there is none, or they are encrypted with another.
func ReadLog(dir string, key *sealed.Key, n int, who string) (out []Entry, locked int, err error) {
	add := func(line []byte) {
		var e Entry
		if json.Unmarshal(line, &e) != nil {
			return // a line cut short by a crash
		}
		if who != "" && !strings.EqualFold(e.Who, who) {
			return
		}
		out = append(out, e)
	}
	// trim lets go of the older ones of a file, whose lines are in order.
	trim := func(from int) {
		if n > 0 && len(out)-from > 2*n {
			out = append(out[:from:from], out[len(out)-n:]...)
		}
	}
	for _, name := range []string{logFile + oldLog, logFile, sealedLogFile + oldLog, sealedLogFile} {
		from := len(out)
		err := eachLine(filepath.Join(dir, name), func(line []byte) error {
			if strings.HasPrefix(name, sealedLogFile) {
				b, err := base64.RawStdEncoding.AppendDecode(nil, line)
				if err != nil || !sealed.IsSealed(b) {
					return nil // cut short, as above
				}
				if key == nil {
					locked++
					return nil
				}
				if line, err = key.OpenFor(b, logPurpose); err != nil {
					locked++
					return nil
				}
			}
			add(line)
			trim(from)
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	// In turn plain and encrypted, if runs with and without a key took turns.
	slices.SortStableFunc(out, func(a, b Entry) int { return a.Time.Compare(b.Time) })
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return out, locked, nil
}

// LastSeen is when each person on the access log last used their link, by
// their name in lower case; locked is how many of its lines can't be read.
func LastSeen(dir string, key *sealed.Key) (seen map[string]time.Time, locked int) {
	seen = map[string]time.Time{}
	list, locked, err := ReadLog(dir, key, 0, "")
	if err != nil {
		return seen, 0
	}
	for _, e := range list {
		if e.Who == "" { // only a working link names who used it
			continue
		}
		k := strings.ToLower(e.Who)
		if e.Time.After(seen[k]) {
			seen[k] = e.Time
		}
	}
	return seen, locked
}

// SealLog encrypts, with key, what runs without one left in the plain access
// log of dir: its lines go to the end of the encrypted log's older file,
// that is read back, and the plain one is deleted. n is how many lines.
func SealLog(dir string, key *sealed.Key) (n int, err error) {
	was := []string{filepath.Join(dir, logFile+oldLog), filepath.Join(dir, logFile)}
	there := false
	for _, p := range was {
		if _, err := os.Lstat(p); err == nil {
			there = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
	}
	if !there {
		return 0, nil
	}
	old := filepath.Join(dir, sealedLogFile+oldLog)
	tmp, err := os.CreateTemp(dir, ".access-*") // 0600
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	w := bufio.NewWriter(tmp)
	kept := 0
	put := func(b []byte) error {
		_, err := w.Write(append(b, '\n'))
		return err
	}
	if err := eachLine(old, func(line []byte) error { kept++; return put(line) }); err != nil {
		return 0, err
	}
	for _, p := range was {
		err := eachLine(p, func(line []byte) error {
			b, err := sealLine(key, line)
			if err != nil {
				return err
			}
			n++
			return put(b)
		})
		if err != nil {
			return 0, err
		}
	}
	if err := w.Flush(); err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	// The same lines, in the same order, before any is deleted.
	r := bufio.NewReader(tmp)
	for range kept {
		if _, err := nextLine(r); err != nil {
			return 0, err
		}
	}
	for _, p := range was {
		err := eachLine(p, func(line []byte) error {
			b, err := nextLine(r)
			if err == nil {
				b, err = base64.RawStdEncoding.AppendDecode(nil, b)
			}
			if err == nil {
				b, err = key.OpenFor(b, logPurpose)
			}
			if err != nil || !bytes.Equal(b, line) {
				return fmt.Errorf("the encrypted copy of %s doesn't read the same", filepath.Base(p))
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), old); err != nil {
		return 0, err
	}
	for _, p := range was {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return n, err
		}
	}
	return n, nil
}
