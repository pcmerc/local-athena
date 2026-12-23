// Package private checks that a folder or file can be trusted to hold this
// user's own files, as ssh does with ~/.ssh: someone else who can change
// it could plant files (cache databases, saved queries, a link where a
// folder was) that local-athena then reads, runs or removes as this user.
package private

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// CheckDir reports why the folder dir cannot be trusted, or nil. A link to
// a folder is followed: what counts is the folder it leads to.
func CheckDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	return check(dir, fi)
}

// CheckFile reports why the file name cannot be trusted, or nil. It must
// be a plain file, not a link.
func CheckFile(name string) error {
	fi, err := os.Lstat(name)
	if err != nil {
		return err
	}
	return CheckFileInfo(name, fi)
}

// CheckFileInfo is CheckFile for a file already looked at with Lstat (or
// an os.Root's Lstat).
func CheckFileInfo(name string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file (a link, say)", name)
	}
	return check(name, fi)
}

// CheckSettings is CheckFileInfo for an open settings file, and CheckDir
// for the folder it is in, which may both be the administrator's (root's)
// too.
func CheckSettings(name string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", name)
	}
	if err := checkOwner(name, fi, true); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(name)
	if err != nil {
		return err
	}
	dir := filepath.Dir(real)
	di, err := os.Stat(dir)
	if err != nil {
		return err
	}
	return checkOwner(dir, di, true)
}

func check(name string, fi fs.FileInfo) error { return checkOwner(name, fi, false) }

// ErrNotPrivate is wrapped by the errors CheckDir and CheckFile return for
// a folder or file someone else owns or can change.
var ErrNotPrivate = errors.New("not private")
