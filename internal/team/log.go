package team

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/local-athena/internal/private"
)

const (
	logFile    = "access.log"
	oldLogFile = "access.log.1"
	// MaxLogSize is how large the access log grows before it is moved to
	// access.log.1 (replacing the one before) and started again.
	MaxLogSize = 10 << 20
	// maxLogSQL is the most of a query's SQL kept in the log, in bytes.
	maxLogSQL = 4 << 10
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

// Log is the team's access log, access.log in the team folder: one JSON
// object a line, 0600.
type Log struct {
	dir  string
	mu   sync.Mutex
	f    *os.File
	size int64
}

// OpenLog opens the access log in dir for adding to.
func OpenLog(dir string) (*Log, error) {
	l := &Log{dir: dir}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	name := filepath.Join(l.dir, logFile)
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

// Write adds e to the log. A log that can't be written to is not a reason
// to refuse a request, so errors are dropped.
func (l *Log) Write(e Entry) {
	if l == nil {
		return
	}
	if len(e.SQL) > maxLogSQL {
		cut := maxLogSQL
		for cut > 0 && !utf8.RuneStart(e.SQL[cut]) {
			cut--
		}
		e.SQL = e.SQL[:cut] + "…"
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	if l.size+int64(len(b)) > MaxLogSize {
		l.f.Close()
		l.f = nil
		os.Rename(filepath.Join(l.dir, logFile), filepath.Join(l.dir, oldLogFile))
		if err := l.open(); err != nil {
			return
		}
	}
	n, _ := l.f.Write(b)
	l.size += int64(n)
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

// ReadLog returns the newest n entries of the access log in dir, oldest
// first: all of them with n <= 0. With who, only that person's (in any
// case).
func ReadLog(dir string, n int, who string) ([]Entry, error) {
	var out []Entry
	for _, name := range []string{oldLogFile, logFile} {
		path := filepath.Join(dir, name)
		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := private.CheckFileInfo(path, fi); err != nil {
			return nil, err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue // a line cut short by a crash
			}
			if who != "" && !strings.EqualFold(e.Who, who) {
				continue
			}
			out = append(out, e)
			if n > 0 && len(out) > 2*n {
				out = append(out[:0:0], out[len(out)-n:]...)
			}
		}
	}
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

// LastSeen is when each person on the access log last used their link.
func LastSeen(dir string) map[string]time.Time {
	seen := map[string]time.Time{}
	list, err := ReadLog(dir, 0, "")
	if err != nil {
		return seen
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
	return seen
}
