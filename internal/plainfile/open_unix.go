//go:build unix

package plainfile

import (
	"os"
	"syscall"
)

// open opens without blocking: on a FIFO with no writer, a plain open waits
// for one. O_NONBLOCK has no effect on reading a plain file.
func open(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
