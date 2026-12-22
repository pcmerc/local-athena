package engine

import (
	"errors"
	"os"
	"syscall"
)

// sharingViolation is ERROR_SHARING_VIOLATION: another program has the file
// open, and does not share it.
const sharingViolation = syscall.Errno(32)

// fileInUse is whether err says that another program has a file open.
func fileInUse(err error) bool { return errors.Is(err, sharingViolation) }

// databaseInUse is whether opening db failed because another process has it
// open. Windows says why in the user's language, so the file is tried.
func databaseInUse(db, _ string) bool {
	f, err := os.Open(db)
	if err != nil {
		return fileInUse(err)
	}
	f.Close()
	return false
}
