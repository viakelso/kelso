//go:build unix

package main

import "syscall"

// withUmask runs fn with the process umask set to mask, so a file fn creates (the control socket) never exists with
// looser permissions, even briefly.
func withUmask(mask int, fn func() error) error {
	old := syscall.Umask(mask)
	defer syscall.Umask(old)
	return fn()
}
