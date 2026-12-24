package uitoken

import (
	"errors"
	"syscall"
)

// sharingViolation is ERROR_SHARING_VIOLATION: the file is open elsewhere.
const sharingViolation = syscall.Errno(32)

// busy says whether err can be another local-athena having the token's file
// open: Windows doesn't put a file in the place of one being read, nor open
// one being replaced.
func busy(err error) bool {
	return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, sharingViolation)
}
