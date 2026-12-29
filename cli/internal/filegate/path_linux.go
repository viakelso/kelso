//go:build linux

package filegate

import (
	"os"
	"strconv"
	"syscall"
)

// openedPath is the path the kernel reports for the open descriptor.
func openedPath(f *os.File, _ string) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
}

// Magic numbers of the pseudo file systems the gate refuses (statfs(2)).
const (
	procMagic     = 0x9fa0
	sysfsMagic    = 0x62656572
	debugfsMagic  = 0x64626720
	tracefsMagic  = 0x74726163
	securityMagic = 0x73636673
)

// pseudoFile reports whether the open file is on /proc, /sys or another kernel view.
func pseudoFile(f *os.File) (bool, error) {
	var s syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &s); err != nil {
		return false, err
	}
	switch int64(s.Type) { //nolint:unconvert // the type differs per architecture
	case procMagic, sysfsMagic, debugfsMagic, tracefsMagic, securityMagic:
		return true, nil
	}
	return false, nil
}
