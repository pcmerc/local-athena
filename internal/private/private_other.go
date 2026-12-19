//go:build !unix

package private

import "io/fs"

// Windows keeps a user's folders (AppData) private by default, and file
// modes say nothing about who else may write; only links are refused.
func check(name string, fi fs.FileInfo) error { return nil }
