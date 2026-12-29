//go:build linux

package config

import (
	"errors"

	"golang.org/x/sys/unix"
)

// On Linux a directory is opened beneath a write root in one call, openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS),
// and a download is moved into place with renameat2(RENAME_NOREPLACE). Both fall back to the portable path where
// the kernel (before 5.6 and 3.15) or a seccomp filter refuses them. The identity walk opens parents with O_PATH.
func init() {
	openat2Hook = openat2Beneath
	renameat2Hook = renameat2NoReplace
	parentFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
}

func openat2Beneath(dir int, path string) (int, error) {
	how := unix.OpenHow{
		Flags:   uint64(dirFlags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	}
	var err error
	for range 3 {
		var fd int
		fd, err = unix.Openat2(dir, path, &how)
		if err == nil {
			return fd, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			break
		}
	}
	switch {
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM), errors.Is(err, unix.E2BIG), errors.Is(err, unix.EINVAL):
		return -1, errFallback
	}
	return -1, err
}

func renameat2NoReplace(dir int, from, to string) error {
	err := unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
	switch {
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.EPERM):
		return errFallback // the file system doesn't support the flag: linkat never replaces either
	}
	return err
}
