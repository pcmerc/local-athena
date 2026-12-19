// Package plainfile opens files that must be plain files. A named pipe
// (FIFO) or a device where a file was expected blocks os.Open until
// something writes to it, or reads forever: an events file, a log file in
// a folder others can write to, a history file. Open never blocks on one
// and refuses anything but a plain file.
package plainfile

import (
	"fmt"
	"io"
	"os"
)

// Open opens name for reading if it is a plain file (or a link to one).
func Open(name string) (*os.File, error) {
	f, err := open(name)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a plain file (%s)", name, kind(fi.Mode()))
	}
	return f, nil
}

// ReadFile is os.ReadFile through Open, reading at most limit bytes; more
// is an error.
func ReadFile(name string, limit int64) ([]byte, error) {
	f, err := Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d KB", name, limit>>10)
	}
	return b, nil
}

func kind(m os.FileMode) string {
	switch {
	case m.IsDir():
		return "a folder"
	case m&os.ModeNamedPipe != 0:
		return "a named pipe"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeDevice != 0:
		return "a device"
	}
	return "not a regular file"
}
