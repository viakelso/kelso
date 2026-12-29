//go:build unix

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The Unix primitives of write_roots.go. Linux adds openat2 and renameat2 (openbeneath_linux.go) through the two
// hooks below; every Unix system has the component walk and linkat then unlinkat.

// openat2Hook opens a path of plain components beneath dir in one call; nil where the kernel has no openat2. It
// returns errFallback when the call isn't available at run time (an old kernel, a seccomp filter).
var openat2Hook func(dir int, path string) (int, error)

// renameat2Hook renames within dir without replacing an existing name; nil where there is no renameat2.
var renameat2Hook func(dir int, from, to string) error

// errFallback says to use the portable path.
var errFallback = errors.New("config: fall back to the component walk")

// forceWalk makes openBeneath use the component walk even where openat2 exists, and forceLink makes
// renameNoReplace use linkat then unlinkat even where renameat2 exists (tests cover every path).
var forceWalk, forceLink bool

// parentFlags open a directory's parent for the identity walk; Linux uses O_PATH, which needs no read permission.
var parentFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC

// errNoLinks marks a file system that refuses hard links.
var errNoLinks = errors.New("config: hard links are not supported here")

// staleAge is how old an abandoned temporary file must be before a later download removes it (a process killed
// with SIGKILL can't remove its own).
const staleAge = time.Hour

// tempPrefix and tempSuffix frame the temporary file names (tempName).
const tempPrefix, tempSuffix = ".kelso-download-", ".part"

// checkOwner refuses a directory another user owns, or one others may write to without the sticky bit: they could
// rename or replace the file after kelso reported it.
func checkOwner(dir *os.File, what string) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if int(st.Uid) != os.Getuid() {
		return Refused(ReasonNotOwned, what+" belongs to another user")
	}
	if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
		return Refused(ReasonPermissions, what+" is writable by other users")
	}
	return nil
}

// sweepStale removes kelso's own temporary files older than staleAge from dir (best effort).
func sweepStale(dir *os.File) {
	d, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(d), "")
	defer f.Close()
	names, _ := f.Readdirnames(4096)
	now := time.Now()
	for _, n := range names {
		if !strings.HasPrefix(n, tempPrefix) || !strings.HasSuffix(n, tempSuffix) {
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(int(dir.Fd()), n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
			int(st.Uid) != os.Getuid() {
			continue
		}
		if now.Sub(time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))) > staleAge { //nolint:unconvert // per OS
			_ = unix.Unlinkat(int(dir.Fd()), n, 0)
		}
	}
}

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// openRoot opens a write root by its path, its last component never through a symlink, creating it (mode 0700) when
// it doesn't exist. A private root (kelso's own) is also created with its parents, must belong to this user, and is
// kept at mode 0700.
func openRoot(path string, private bool) (*os.File, error) {
	fd, err := unix.Open(path, dirFlags, 0)
	if errors.Is(err, unix.ENOENT) {
		if private {
			if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
				return nil, fmt.Errorf("config: create the download directory: %w", err)
			}
		}
		if err := unix.Mkdir(path, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			if errors.Is(err, unix.ENOENT) {
				return nil, Refused(ReasonNotFound, "the write root's parent directory doesn't exist")
			}
			return nil, fmt.Errorf("config: create the write root: %w", err)
		}
		fd, err = unix.Open(path, dirFlags, 0)
	}
	if errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			err = unix.ELOOP
		}
	}
	if err != nil {
		return nil, openError(err, "the write root")
	}
	f := os.NewFile(uintptr(fd), path)
	if private {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("config: %w", err)
		}
		if int(st.Uid) != os.Getuid() {
			_ = f.Close()
			return nil, Refused(ReasonNotOwned, "kelso's download directory belongs to another user")
		}
		if st.Mode&0o077 != 0 {
			if err := unix.Fchmod(fd, 0o700); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("config: %w", err)
			}
		}
	}
	return f, nil
}

func dirOf(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

// openBeneath opens the directory reached from dir by parts, never through a symlink and never outside dir. With no
// parts it opens dir again.
func openBeneath(dir *os.File, parts []string) (*os.File, error) {
	if len(parts) == 0 {
		fd, err := unix.Openat(int(dir.Fd()), ".", dirFlags, 0)
		if err != nil {
			return nil, openError(err, "the directory")
		}
		return os.NewFile(uintptr(fd), dir.Name()), nil
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsRune(p, '/') || strings.ContainsRune(p, 0) {
			return nil, Refused(ReasonName, "the path has an empty, . or .. component")
		}
	}
	if openat2Hook != nil && !forceWalk {
		fd, err := openat2Hook(int(dir.Fd()), strings.Join(parts, "/"))
		if err == nil {
			return os.NewFile(uintptr(fd), dir.Name()+"/"+strings.Join(parts, "/")), nil
		}
		// ENOTDIR doesn't say which component, or whether it is a symlink (Linux answers a symlink opened with
		// O_NOFOLLOW | O_DIRECTORY so): the walk names it.
		if !errors.Is(err, errFallback) && !errors.Is(err, unix.ENOTDIR) {
			return nil, openError(err, "a directory on the path")
		}
	}
	return walkBeneath(dir, parts)
}

// walkBeneath opens one component at a time with O_NOFOLLOW | O_DIRECTORY from dir's descriptor.
func walkBeneath(dir *os.File, parts []string) (*os.File, error) {
	cur := int(dir.Fd())
	owned := -1
	for _, p := range parts {
		fd, err := unix.Openat(cur, p, dirFlags, 0)
		if err != nil {
			if errors.Is(err, unix.ENOTDIR) {
				// A symlink to a non-directory gives ENOTDIR on some systems: name it as a symlink.
				var st unix.Stat_t
				if unix.Fstatat(cur, p, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
					err = unix.ELOOP
				}
			}
			if owned >= 0 {
				_ = unix.Close(owned)
			}
			return nil, openError(err, "a directory on the path")
		}
		if owned >= 0 {
			_ = unix.Close(owned)
		}
		cur, owned = fd, fd
	}
	return os.NewFile(uintptr(owned), dir.Name()+"/"+strings.Join(parts, "/")), nil
}

// openError names a failed open as a refusal where it is one.
func openError(err error, what string) error {
	switch {
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EMLINK):
		return Refused(ReasonSymlink, what+" is a symlink")
	case errors.Is(err, unix.ENOTDIR):
		return Refused(ReasonNotRegular, what+" is not a directory")
	case errors.Is(err, unix.ENOENT):
		return Refused(ReasonNotFound, what+" doesn't exist")
	case errors.Is(err, unix.EXDEV):
		return Refused(ReasonOutsideRoots, what+" leads outside the write root")
	}
	return fmt.Errorf("config: open %s: %w", what, err)
}

// statAt reports what name is in dir, without following a symlink.
func statAt(dir *os.File, name string) (fileKind, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return kindNone, os.ErrNotExist
		}
		return kindNone, err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return kindRegular, nil
	case unix.S_IFDIR:
		return kindDir, nil
	case unix.S_IFLNK:
		return kindSymlink, nil
	}
	return kindOther, nil
}

// openParent opens dir's parent.
func openParent(dir *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), "..", parentFlags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), dir.Name()+"/.."), nil
}

func idOf(fi fs.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true //nolint:unconvert // the types differ per OS
}

// createTemp creates a new temporary file in dir with O_CREAT | O_EXCL | O_NOFOLLOW, mode 0600.
func createTemp(dir *os.File) (*os.File, string, error) {
	for range 4 {
		name, err := tempName()
		if err != nil {
			return nil, "", err
		}
		fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), name), name, nil
	}
	return nil, "", errors.New("config: no free temporary name")
}

func unlinkAt(dir *os.File, name string) error { return unix.Unlinkat(int(dir.Fd()), name, 0) }

// renameAt replaces to with from (--force). rename(2) replaces the entry itself, never what a symlink points to.
func renameAt(dir *os.File, from, to string) error {
	return unix.Renameat(int(dir.Fd()), from, int(dir.Fd()), to)
}

// renameNoReplace moves from to to within dir and fails with an error matching os.ErrExist when to exists, even if
// it was created a moment ago: renameat2(RENAME_NOREPLACE), else linkat (which never replaces) then unlinkat.
func renameNoReplace(dir *os.File, from, to string) error {
	fd := int(dir.Fd())
	if renameat2Hook != nil && !forceLink {
		err := renameat2Hook(fd, from, to)
		if err == nil || !errors.Is(err, errFallback) {
			return err
		}
	}
	if err := unix.Linkat(fd, from, fd, to, 0); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMLINK) {
			return fmt.Errorf("%w: %w", errNoLinks, err)
		}
		return err
	}
	// The verified file is in place under its name; a temporary name left behind is removed by the caller's
	// cleanup or a later sweep, never reported as a failed download.
	_ = unix.Unlinkat(fd, from, 0)
	return nil
}
