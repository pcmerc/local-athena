//go:build !unix

package private

import "io/fs"

func fileGid(fs.FileInfo) int { return -1 }
