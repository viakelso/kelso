package tunneltest

import (
	"context"
	"net"
	"time"
)

// LateHello is a tunnel.Gateway.DialContext on which a stream's Hello is written long after its headers. A gateway that
// doesn't wait for the Hello has refused the stream by then.
func LateHello(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return lateConn{c}, nil
}

type lateConn struct{ net.Conn }

func (c lateConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	time.Sleep(50 * time.Millisecond)
	return n, err
}
