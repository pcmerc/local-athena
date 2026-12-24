package team

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

// RekeyLog gives the lines of the encrypted access log in dir the new key,
// and counts them by which key they had. Those that none of the keys reads
// stay as they are. Each file is written anew, read back, and takes the old
// one's place. With look nothing is written.
func RekeyLog(dir string, c *sealed.Change, look bool) (n map[sealed.State]int, err error) {
	n = map[sealed.State]int{}
	for _, name := range []string{sealedLogFile + oldLog, sealedLogFile} {
		if err := rekeyLogFile(filepath.Join(dir, name), c, look, n); err != nil {
			return n, err
		}
	}
	return n, nil
}

func rekeyLogFile(path string, c *sealed.Change, look bool, n map[sealed.State]int) error {
	// open reads a line: nil for one that was cut short.
	open := func(line []byte) (b, plain []byte, st sealed.State) {
		b, err := base64.RawStdEncoding.AppendDecode(nil, line)
		if err != nil || !sealed.IsSealed(b) {
			return nil, nil, sealed.Unknown
		}
		plain, _, st, err = c.Open(b, logPurpose)
		if err != nil {
			return nil, nil, sealed.Unknown
		}
		return b, plain, st
	}
	old := 0
	err := eachLine(path, func(line []byte) error {
		if b, _, st := open(line); b != nil {
			n[st]++
			if st == sealed.Old {
				old++
			}
		}
		return nil
	})
	if err != nil || old == 0 || look {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".access-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	w := bufio.NewWriter(tmp)
	err = eachLine(path, func(line []byte) error {
		b, plain, st := open(line)
		if b == nil {
			return nil // nobody could read it
		}
		if st == sealed.Old {
			var err error
			if line, err = sealLine(c.To(), plain); err != nil {
				return err
			}
		}
		_, err := w.Write(append(line[:len(line):len(line)], '\n'))
		return err
	})
	if err != nil {
		return err
	}
	if err := errors.Join(w.Flush(), tmp.Sync()); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// The same lines, in the same order, before the old ones go.
	differs := errors.New("the copy of the access log with the new key doesn't read the same")
	r := bufio.NewReader(tmp)
	err = eachLine(path, func(line []byte) error {
		b, plain, st := open(line)
		if b == nil {
			return nil
		}
		got, err := nextLine(r)
		if err != nil {
			return differs
		}
		if st == sealed.Unknown {
			if !bytes.Equal(got, line) {
				return differs
			}
			return nil
		}
		if _, now, st := open(got); st != sealed.New || !bytes.Equal(now, plain) {
			return differs
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := nextLine(r); !errors.Is(err, io.EOF) {
		return differs
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chtimes(tmp.Name(), fi.ModTime(), fi.ModTime()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// RekeyList gives the encrypted team list in dir the new key, and says which
// it had. With look nothing is written.
func RekeyList(dir string, c *sealed.Change, look bool) (sealed.State, error) {
	if !look {
		unlock, err := (&Store{dir: dir}).lock()
		if err != nil {
			return sealed.Unknown, err
		}
		defer unlock()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return sealed.Unknown, err
	}
	defer root.Close()
	return c.File(root, peopleFile, "", look)
}

// HasSealedList reports whether the team list in dir is encrypted.
func HasSealedList(dir string) bool { return settings.IsSealed(filepath.Join(dir, peopleFile)) }

// HasSealedLog reports whether there is an encrypted access log in dir.
func HasSealedLog(dir string) bool {
	for _, name := range []string{sealedLogFile + oldLog, sealedLogFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			return err == nil
		}
	}
	return false
}
