//go:build !unix

package store

import (
	"errors"
	"fmt"
	"os"
)

// openPrivate opens the state file for bbolt and refuses a symlink. There is no O_NOFOLLOW here, so the path is
// checked before opening and the opened descriptor is compared with the path afterwards (os.SameFile), so nothing
// can be swapped in between. Unix owner and mode bits don't exist here; the file's ACL, inherited from the state
// directory, is the protection, as for the broker's socket on these platforms. kelso does not check that ACL (06
// Credential store): the operator keeps the state directory private to the broker's account.
func openPrivate(path string, flag int, mode os.FileMode) (*os.File, error) {
	before, err := os.Lstat(path)
	if err == nil && !before.Mode().IsRegular() {
		return nil, ErrInsecureFile
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, flag, mode&0o600) //nolint:gosec // G304: the operator configures the state path
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !opened.Mode().IsRegular() || !os.SameFile(after, opened) {
		_ = f.Close()
		return nil, ErrInsecureFile
	}
	return f, nil
}

// checkDir refuses a state directory that is not a directory. Ownership and ACLs aren't checked on this platform
// (06 Credential store).
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("store: state directory: %w", err)
	}
	if !fi.IsDir() {
		return ErrInsecureFile
	}
	return nil
}
