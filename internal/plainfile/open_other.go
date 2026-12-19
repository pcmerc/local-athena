//go:build !unix

package plainfile

import (
	"fmt"
	"os"
)

// open looks before it opens: Windows has no FIFOs in the file system, but
// a name can still be a device (NUL, COM1) or a folder.
func open(name string) (*os.File, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file (%s)", name, kind(fi.Mode()))
	}
	return os.Open(name)
}
