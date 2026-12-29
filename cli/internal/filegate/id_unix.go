//go:build unix

package filegate

import (
	"io/fs"
	"os"
	"syscall"
)

// openFlags open a file for the gate: read-only, without waiting for a FIFO's writer or taking a terminal.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY

// fileID identifies a file (device and inode).
type fileID struct{ dev, ino uint64 }

func idOf(fi fs.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true //nolint:unconvert // the types differ per OS
}
