//go:build !unix && !windows

package filelock

import (
	"errors"
	"os"
)

func lock(*os.File, bool) (bool, error) {
	return false, errors.New("files can't be locked on this system")
}

func unlock(*os.File) error { return nil }
