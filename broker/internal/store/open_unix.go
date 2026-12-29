//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openPrivate opens the state file for bbolt without following a symlink (O_NOFOLLOW) and checks the descriptor it
// got, so nothing can be swapped in between the check and the open: it must be a regular file owned by this user
// and neither readable nor writable by anyone else. A new file is created with mode 0600.
func openPrivate(path string, flag int, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode&0o600) //nolint:gosec // G304: the operator configures the state path
	if errors.Is(err, syscall.ELOOP) {
		return nil, ErrInsecureFile
	}
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Getuid() {
		_ = f.Close()
		return nil, ErrInsecureFile
	}
	return f, nil
}

// checkDir refuses a state directory that is not a directory owned by this user (or root) or that others may
// write to, since they could replace the file between runs.
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("store: state directory: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 || !ok || (int(st.Uid) != os.Getuid() && st.Uid != 0) {
		return ErrInsecureFile
	}
	return nil
}
