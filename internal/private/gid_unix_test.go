//go:build unix

package private

import (
	"io/fs"
	"syscall"
)

func fileGid(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}
