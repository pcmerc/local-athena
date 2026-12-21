//go:build !unix && !windows

package cwlogs

import "os"

// tryLock: where files can't be locked, one local-athena at a time is
// trusted to pull a group.
func tryLock(*os.File) (bool, error) { return true, nil }
