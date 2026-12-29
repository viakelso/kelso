package fakes

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// MMSocket is a minimal WebSocket client of the Mattermost fake (RFC 6455 text frames from the server only), for
// tests that read what the server pushes: the connector's watch tests and, later, the broker's stream host tests.
type MMSocket struct {
	conn     *tls.Conn
	r        *bufio.Reader
	deadline time.Time
}

// DialMattermost opens the fake's WebSocket with token in the Authorization header, as the broker does, and returns
// the socket once the server answered 101. Reads give up at deadline (zero: one minute from now).
func DialMattermost(env *Env, token string, deadline time.Time) (*MMSocket, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{RootCAs: env.CA.Pool, ServerName: HostMattermost,
		NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}}
	nc, err := d.DialContext(ctx, "tcp", env.Addr)
	if err != nil {
		return nil, err
	}
	c := nc.(*tls.Conn) // tls.Dialer always returns a *tls.Conn
	_, err = fmt.Fprintf(c, "GET /api/v4/websocket HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n",
		HostMattermost, token)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = resp.Body.Close() // a 101 has no body; the connection stays open
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		_ = c.Close()
		return nil, fmt.Errorf("fakes: websocket upgrade answered %d", resp.StatusCode)
	}
	if deadline.IsZero() {
		deadline = time.Now().Add(time.Minute)
	}
	return &MMSocket{conn: c, r: r, deadline: deadline}, nil
}

// Next reads one text frame's payload; io.EOF (or another error) when the socket dropped.
func (s *MMSocket) Next() ([]byte, error) {
	_ = s.conn.SetReadDeadline(s.deadline)
	var h [2]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0x81 || h[1]&0x80 != 0 {
		return nil, errors.New("fakes: not an unmasked text frame")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(s.r, b[:]); err != nil {
			return nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(s.r, b[:]); err != nil {
			return nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > 1<<20 {
		return nil, errors.New("fakes: frame too large")
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(s.r, p); err != nil {
		return nil, err
	}
	return p, nil
}

// Close closes the socket.
func (s *MMSocket) Close() error { return s.conn.Close() }
