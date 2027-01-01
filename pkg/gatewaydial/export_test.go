package gatewaydial

import (
	"context"
	"time"
)

// SetDialTimeout shortens the time a Dial waits for its connection and handshake.
func SetDialTimeout(d time.Duration) (restore func()) {
	old := dialTimeout
	dialTimeout = d
	return func() { dialTimeout = old }
}

// Next is the connection that the next request of t goes over, as RoundTrip gets it.
func (t *Transport) Next(ctx context.Context) (*Conn, error) { return t.conn(ctx) }
