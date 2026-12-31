package tunneltest

import (
	"net"
	"time"
)

// LateHello is c, for a tunnel.Gateway, with a stream's Hello written long after its headers. A gateway that doesn't wait
// for the Hello has refused the stream by then.
func LateHello(c net.Conn) net.Conn { return lateConn{c} }

type lateConn struct{ net.Conn }

func (c lateConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	time.Sleep(50 * time.Millisecond)
	return n, err
}
