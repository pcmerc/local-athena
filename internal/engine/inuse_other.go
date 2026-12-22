//go:build !windows

package engine

import "strings"

// fileInUse is whether err says that another program has a file open:
// locks here are advisory, and never keep a file from being read.
func fileInUse(error) bool { return false }

// databaseInUse is whether opening db failed, saying msg, because another
// process has it open.
func databaseInUse(_, msg string) bool { return strings.Contains(msg, "Could not set lock on file") }
