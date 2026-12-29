//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package main

import "os"

// noEcho can't turn echo off on this platform; pipe the secret in instead.
func noEcho(*os.File) (restore func(), ok bool) { return func() {}, false }
