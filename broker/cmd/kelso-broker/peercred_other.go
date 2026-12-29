//go:build !linux && !darwin && !freebsd

package main

import "net"

// peerUID can't learn the peer on this platform; the 0700 state directory and the 0600 socket are the only
// protection.
func peerUID(*net.UnixConn) (int, bool) { return 0, false }

// peerCheckSupported reports whether peerUID works here.
const peerCheckSupported = false
