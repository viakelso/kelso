// Package proxyproto reads the PROXY protocol header that a trusted local TCP proxy sends ahead of a passed-through
// connection, so the gateway sees the real client address instead of the proxy's.
//
// The case it is for: `tailscale serve --tcp=443 --proxy-protocol=2 tcp://127.0.0.1:443` forwards raw TCP (the
// gateway terminates TLS), so without the header every request comes from 127.0.0.1. Only peers in From may send a
// header: a connection from any other peer is passed on untouched, so a header there reaches the TLS or HTTP parser
// and fails like any other garbage.
//
// A connection from a trusted peer must start with a header (the spec's "MUST not try to guess"): otherwise a proxy
// that stopped sending one (`tailscale serve` re-run without --proxy-protocol) would pass a client's own header
// through, and every client could name any address. A peer that speaks for itself sends a LOCAL (v2) or UNKNOWN (v1)
// header, and its own address stands. v1 is read for local tools: `curl --haproxy-protocol` sends it, which is how
// the installer checks a gateway behind the proxy.
//
// Trusting a peer means trusting every process that can connect from it: on 127.0.0.1/32 that is every local user.
// That is the same trust --trusted-proxy gives a peer's X-Forwarded-For.
package proxyproto

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout bounds the wait for the header, so a trusted peer that connects and says nothing can't hold a
// connection's goroutine forever before the HTTP server's own timeouts apply.
const DefaultTimeout = 10 * time.Second

// maxBody caps the address block and TLVs after the 16-byte preamble. Addresses take at most 216 bytes (unix);
// the rest is TLVs, which this package skips.
const maxBody = 2048

// maxV1 is the longest v1 line, CRLF included (the spec's 107 bytes).
const maxV1 = 107

var signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// Listener wraps a listener whose connections from From may begin with a PROXY v2 header.
type Listener struct {
	net.Listener
	From    []netip.Prefix
	Timeout time.Duration // 0: DefaultTimeout
}

// Wrap returns ln itself when from is empty, else a Listener over it.
func Wrap(ln net.Listener, from []netip.Prefix) net.Listener {
	if len(from) == 0 {
		return ln
	}
	return &Listener{Listener: ln, From: from}
}

// Accept returns the next connection. It doesn't read: the header is read on the connection's first Read or
// RemoteAddr, in the goroutine that serves it, so one slow peer doesn't stall the accept loop.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !l.trusted(c.RemoteAddr()) {
		return c, nil
	}
	t := l.Timeout
	if t <= 0 {
		t = DefaultTimeout
	}
	return &conn{Conn: c, timeout: t}, nil
}

func (l *Listener) trusted(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	for _, p := range l.From {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// conn is a connection from a trusted peer. Its remote address is the header's source, once read.
type conn struct {
	net.Conn
	timeout time.Duration

	mu       sync.Mutex
	deadline time.Time // the read deadline the caller last set, restored after the header

	once   sync.Once
	r      *bufio.Reader
	remote net.Addr
	err    error
}

func (c *conn) init() {
	c.once.Do(func() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
		c.r = bufio.NewReader(c.Conn)
		src, err := ReadHeader(c.r)
		c.mu.Lock()
		_ = c.Conn.SetReadDeadline(c.deadline)
		c.mu.Unlock()
		c.remote, c.err = c.Conn.RemoteAddr(), err
		if err == nil && src.IsValid() {
			c.remote = net.TCPAddrFromAddrPort(src)
		}
	})
}

func (c *conn) Read(b []byte) (int, error) {
	c.init()
	if c.err != nil {
		return 0, c.err
	}
	return c.r.Read(b)
}

func (c *conn) RemoteAddr() net.Addr {
	c.init()
	return c.remote
}

func (c *conn) SetDeadline(t time.Time) error {
	c.noteDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.noteDeadline(t)
	return c.Conn.SetReadDeadline(t)
}

func (c *conn) noteDeadline(t time.Time) {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
}

// ErrHeader is wrapped by every error about a missing or malformed header.
var ErrHeader = errors.New("proxyproto: bad PROXY header")

// ReadHeader consumes a PROXY header (v2, or v1 text) from r and returns its source address. It returns the zero
// AddrPort for a v2 LOCAL command or unspecified address family and for v1 UNKNOWN, where the connection's own peer
// address stands. A stream that doesn't start with a header is an error.
func ReadHeader(r *bufio.Reader) (netip.AddrPort, error) {
	b, err := r.Peek(1)
	if err != nil {
		return netip.AddrPort{}, err
	}
	switch b[0] {
	case signature[0]:
		return readV2(r)
	case 'P':
		return readV1(r)
	}
	return netip.AddrPort{}, fmt.Errorf("%w: none", ErrHeader) // TLS starts 0x16, HTTP with a letter
}

func readV2(r *bufio.Reader) (netip.AddrPort, error) {
	b, err := r.Peek(16)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return netip.AddrPort{}, fmt.Errorf("%w: short preamble", ErrHeader)
		}
		return netip.AddrPort{}, err
	}
	if !bytes.Equal(b[:12], signature) {
		return netip.AddrPort{}, fmt.Errorf("%w: none", ErrHeader)
	}
	verCmd, famProto, n := b[12], b[13], int(binary.BigEndian.Uint16(b[14:16]))
	if verCmd>>4 != 2 {
		return netip.AddrPort{}, fmt.Errorf("%w: version %d", ErrHeader, verCmd>>4)
	}
	if n > maxBody {
		return netip.AddrPort{}, fmt.Errorf("%w: %d-byte address block", ErrHeader, n)
	}
	if _, err := r.Discard(16); err != nil {
		return netip.AddrPort{}, err
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return netip.AddrPort{}, fmt.Errorf("%w: short address block", ErrHeader)
		}
		return netip.AddrPort{}, err
	}
	switch verCmd & 0x0f {
	case 0x0: // LOCAL: the proxy's own connection (a health check); the peer address stands
		return netip.AddrPort{}, nil
	case 0x1: // PROXY
	default:
		return netip.AddrPort{}, fmt.Errorf("%w: command %#x", ErrHeader, verCmd&0x0f)
	}
	var alen int
	switch famProto {
	case 0x00: // UNSPEC: the receiver uses the connection's own addresses
		return netip.AddrPort{}, nil
	case 0x11: // TCP over IPv4: src, dst, sport, dport
		alen = 4
	case 0x21: // TCP over IPv6
		alen = 16
	default:
		return netip.AddrPort{}, fmt.Errorf("%w: family/protocol %#x", ErrHeader, famProto)
	}
	if n < 2*alen+4 {
		return netip.AddrPort{}, fmt.Errorf("%w: %d-byte address block for family %#x", ErrHeader, n, famProto)
	}
	ip, _ := netip.AddrFromSlice(body[:alen])
	port := binary.BigEndian.Uint16(body[2*alen : 2*alen+2])
	return netip.AddrPortFrom(ip.Unmap(), port), nil // the TLVs after the addresses are skipped
}

// readV1 reads "PROXY TCP4|TCP6 src dst sport dport\r\n" or "PROXY UNKNOWN ...\r\n", at most maxV1 bytes.
func readV1(r *bufio.Reader) (netip.AddrPort, error) {
	line := make([]byte, 0, maxV1)
	for !bytes.HasSuffix(line, []byte("\r\n")) {
		if len(line) == maxV1 {
			return netip.AddrPort{}, fmt.Errorf("%w: v1 line longer than %d bytes", ErrHeader, maxV1)
		}
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return netip.AddrPort{}, fmt.Errorf("%w: short v1 line", ErrHeader)
			}
			return netip.AddrPort{}, err
		}
		line = append(line, c)
		if len(line) == 6 && string(line) != "PROXY " {
			return netip.AddrPort{}, fmt.Errorf("%w: none", ErrHeader)
		}
	}
	f := strings.Split(string(line[6:len(line)-2]), " ")
	if f[0] == "UNKNOWN" { // the rest of the line is ignored; the peer address stands
		return netip.AddrPort{}, nil
	}
	if len(f) != 5 || (f[0] != "TCP4" && f[0] != "TCP6") {
		return netip.AddrPort{}, fmt.Errorf("%w: v1 line %q", ErrHeader, line)
	}
	src, err1 := v1Addr(f[1], f[0])
	_, err2 := v1Addr(f[2], f[0])
	port, err3 := v1Port(f[3])
	_, err4 := v1Port(f[4])
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: v1 line %q: %w", ErrHeader, line, err)
	}
	return netip.AddrPortFrom(src.Unmap(), port), nil
}

func v1Addr(s, proto string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return a, err
	}
	if a.Zone() != "" || (proto == "TCP4") != a.Is4() {
		return a, fmt.Errorf("%s address %s", proto, s)
	}
	return a, nil
}

func v1Port(s string) (uint16, error) {
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("port %s", s)
	}
	p, err := strconv.ParseUint(s, 10, 16)
	return uint16(p), err
}
