package team

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pcmerc/local-athena/internal/sealed"
	"github.com/pcmerc/local-athena/internal/settings"
)

// UnsealList puts the encrypted team list in dir in plain text for good, if
// one of keys opens it: everybody's link goes on working. With look nothing is
// written.
func UnsealList(dir string, keys sealed.Keys, look bool) (sealed.Unsealed, error) {
	if !look {
		unlock, err := (&Store{dir: dir}).lock()
		if err != nil {
			return sealed.Unsealed{}, err
		}
		defer unlock()
	}
	return settings.Unseal(filepath.Join(dir, peopleFile), keys, look)
}

// UnsealLog puts the lines of the encrypted access log in dir in plain text
// for good, and counts them. They go to the start of the plain log's older
// file, as any that a run without the key wrote are newer, that is read back,
// and the encrypted files are deleted. Lines that none of the keys opens stay
// where they are. With look nothing is written.
func UnsealLog(dir string, keys sealed.Keys, look bool) (u sealed.Unsealed, err error) {
	var plain []byte
	type file struct {
		path   string
		locked []byte // its lines that stay
	}
	var files []file
	for _, name := range []string{sealedLogFile + oldLog, sealedLogFile} {
		f := file{path: filepath.Join(dir, name)}
		if _, err := os.Lstat(f.path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := eachLine(f.path, func(line []byte) error {
			b, err := base64.RawStdEncoding.AppendDecode(nil, line)
			if err != nil || !sealed.IsSealed(b) {
				return nil // cut short by a crash: nobody could read it
			}
			text, err := keys.Open(b, logPurpose)
			if errors.Is(err, sealed.ErrKey) {
				u.Locked++
				f.locked = append(append(f.locked, line...), '\n')
				return nil
			}
			if err != nil {
				return err
			}
			u.Done++
			plain = append(append(plain, text...), '\n')
			return nil
		})
		if err != nil {
			return u, err
		}
		files = append(files, f)
	}
	if look {
		return u, nil
	}
	if len(plain) > 0 {
		to := filepath.Join(dir, logFile+oldLog)
		var there []byte
		err := eachLine(to, func(line []byte) error {
			there = append(append(there, line...), '\n')
			return nil
		})
		if err != nil {
			return u, err
		}
		// Unless they are there already, put there by a run that was then cut
		// short.
		if !bytes.HasPrefix(there, plain) {
			if err := replaceLog(to, append(plain, there...)); err != nil {
				return u, err
			}
		}
	}
	for _, f := range files {
		if len(f.locked) > 0 {
			err = replaceLog(f.path, f.locked)
		} else {
			err = os.Remove(f.path)
		}
		if err != nil {
			return u, err
		}
	}
	return u, nil
}

// replaceLog writes b to the log file at path, whole or not at all, and reads
// it back before it takes the place of what is there.
func replaceLog(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".access-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	got, err := os.ReadFile(tmp.Name())
	if err != nil {
		return err
	}
	if !bytes.Equal(got, b) {
		return fmt.Errorf("the copy of %s doesn't read the same", filepath.Base(path))
	}
	return os.Rename(tmp.Name(), path)
}
