//go:build unix

package hostenv

import (
	"fmt"
	"os"
	"syscall"
)

// trusted checks that path is owned by this user or root and writable by no one else; dir says it must be a
// directory (not a link to one), else a regular file.
func trusted(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	switch {
	case dir && !fi.IsDir():
		return fmt.Errorf("%s is not a directory: %w", path, errUntrusted)
	case !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file: %w", path, errUntrusted)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no owner: %w", path, errUntrusted)
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, neither this user nor root: %w", path, uid, errUntrusted)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by its group or others (mode %v): %w", path, fi.Mode().Perm(), errUntrusted)
	}
	return nil
}
