//go:build !unix

package localfile

import "io/fs"

// ownedByCurrentUser can't be checked portably outside Unix; the mode check still applies.
func ownedByCurrentUser(fs.FileInfo) bool { return true }
