//go:build unix

package filelock

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// Take takes the lock DuckDB has on a database while it is open (not the one
// Use takes), until f is closed: false if another program has it. f must be
// open for writing. In one program, it says nothing: these locks are between
// programs, and closing f gives up any this one has on the file.
func Take(f *os.File) (bool, error) {
	l := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
	for {
		err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &l)
		switch {
		case errors.Is(err, syscall.EINTR):
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EACCES):
			return false, nil
		default:
			return err == nil, err
		}
	}
}

// Shut is whether err says that a file can't be opened or removed as another
// program has it open, which only Windows does.
func Shut(error) bool { return false }

// CloseFirst says that a file must be closed before it can be removed.
const CloseFirst = false
