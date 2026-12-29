//go:build unix

package config

import (
	"os"
	"syscall"
)

// openNoFollow opens a state file for reading without following a symlink at its last component.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: a file in the user's own config directory
}
