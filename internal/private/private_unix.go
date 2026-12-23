//go:build unix

package private

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkOwner says why others could change the file or folder: it must be
// the user's own, or root's with rootToo.
func checkOwner(name string, fi fs.FileInfo, rootToo bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := os.Getuid(); int(st.Uid) != uid && !(rootToo && st.Uid == 0) {
		return fmt.Errorf("%w: %s belongs to user %d, not to you (%d); use one of your own", ErrNotPrivate, name, st.Uid, uid)
	}
	perm := fi.Mode().Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("%w: every user on this machine can change %s (%v); run chmod o-w on it", ErrNotPrivate, name, perm)
	}
	// Group write is fine for the user's own group (one per user on most
	// Linux systems), not for one shared with others.
	if perm&0o020 != 0 && int(st.Gid) != os.Getgid() {
		return fmt.Errorf("%w: the group %d can change %s (%v); run chmod g-w on it", ErrNotPrivate, st.Gid, name, perm)
	}
	return nil
}
