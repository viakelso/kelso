//go:build !unix

package config

import (
	"fmt"
	"os"
)

// openNoFollow opens a state file for reading and refuses a symlink (checked before and after opening, since there
// is no O_NOFOLLOW here).
func openNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config: %s is a symlink", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: a file in the user's own config directory
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = f.Close()
		return nil, fmt.Errorf("config: %s changed while it was opened", path)
	}
	return f, nil
}
