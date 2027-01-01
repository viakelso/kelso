package gatewaydial

import "time"

// SetDialTimeout shortens the time a Dial waits for its connection and handshake.
func SetDialTimeout(d time.Duration) (restore func()) {
	old := dialTimeout
	dialTimeout = d
	return func() { dialTimeout = old }
}
