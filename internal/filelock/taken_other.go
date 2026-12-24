//go:build !unix && !windows

package filelock

import (
	"errors"
	"os"
)

func Take(*os.File) (bool, error) {
	return false, errors.New("files can't be locked on this system")
}

func Shut(error) bool { return false }

// CloseFirst says that a file must be closed before it can be removed.
const CloseFirst = false
