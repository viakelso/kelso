//go:build linux || darwin

package pool

import "golang.org/x/sys/unix"

// freeBytes is the space on the directory's disk that this user can still fill.
func freeBytes(dir string) (uint64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return s.Bavail * uint64(s.Bsize), nil //nolint:gosec // G115: a block size is positive
}
