package agentiface

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// pty is a pseudo-terminal: kelso reads a terminal on its stdin as a person at it (kelso profile init).
type pty struct{ master, tty *os.File }

func openPTY() (*pty, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 { //nolint:gosec // G103: the pty ioctls
		_ = m.Close()
		return nil, e
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 { //nolint:gosec // G103: the pty ioctls
		_ = m.Close()
		return nil, e
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return &pty{master: m, tty: s}, nil
}

func (p *pty) Close() {
	_ = p.tty.Close()
	_ = p.master.Close()
}
