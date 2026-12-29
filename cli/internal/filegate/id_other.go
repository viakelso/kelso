//go:build !unix

package filegate

import (
	"io/fs"
	"os"
)

// openFlags open a file for the gate.
const openFlags = os.O_RDONLY

// fileID identifies a file; this platform has no identity kelso can check, so every read is refused (unverified).
type fileID struct{}

func idOf(fs.FileInfo) (fileID, bool) { return fileID{}, false }
