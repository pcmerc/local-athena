//go:build windows

package filelock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Take is for other systems: here a database that is open can't be opened
// again, so there is an f only when no other program has it (see Shut).
func Take(*os.File) (bool, error) { return true, nil }

// Shut is whether err says that a file can't be opened or removed as another
// program has it open.
func Shut(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// CloseFirst says that a file must be closed before it can be removed.
const CloseFirst = true
