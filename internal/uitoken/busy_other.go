//go:build !windows

package uitoken

// busy says whether err can be another local-athena having the token's file
// open; that is no trouble here.
func busy(error) bool { return false }
