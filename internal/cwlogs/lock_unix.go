//go:build unix

package cwlogs

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes f's lock for this process, without waiting: false if
// another holds it. Closing f lets it go.
func tryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
