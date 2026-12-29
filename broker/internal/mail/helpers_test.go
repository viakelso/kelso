package mail

import (
	"crypto/tls"
	"net/netip"
)

func netip127() netip.Addr { return netip.MustParseAddr("127.0.0.1") }

func tlsDialInsecure(addr string) (*tls.Conn, error) {
	return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
}
