package egress

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// Replies of RFC 1928, section 6.
const (
	granted         = 0
	failed          = 1
	notAllowed      = 2
	hostUnreachable = 4
	noSuchCommand   = 7
	noSuchAddress   = 8
)

// refusal is a request the proxy answers with an error.
type refusal byte

func (refusal) Error() string { return "egress: request refused" }

// errSOCKS is a client that doesn't speak SOCKS5 without a password.
var errSOCKS = errors.New("egress: not SOCKS5")

// request reads a client's greeting and what it wants to connect to. The host is in lower case and without a dot at
// the end.
func request(c io.ReadWriter) (host string, port uint16, err error) {
	var b [256]byte
	read := func(n int) []byte {
		if err == nil {
			_, err = io.ReadFull(c, b[:n])
		}
		return b[:n]
	}
	h := read(2)
	if err != nil || h[0] != 5 {
		return "", 0, errors.Join(errSOCKS, err)
	}
	methods := read(int(h[1]))
	if err != nil || !strings.Contains(string(methods), "\x00") {
		return "", 0, errors.Join(errSOCKS, err)
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", 0, err
	}
	h = read(4)
	if err != nil || h[0] != 5 {
		return "", 0, errors.Join(errSOCKS, err)
	}
	command, kind := h[1], h[3]
	switch kind {
	case 1, 4:
		size := 4
		if kind == 4 {
			size = 16
		}
		a, _ := netip.AddrFromSlice(read(size))
		host = a.Unmap().String()
	case 3:
		size := read(1)[0]
		host = strings.TrimSuffix(strings.ToLower(string(read(int(size)))), ".")
	default:
		return "", 0, refusal(noSuchAddress)
	}
	p := read(2)
	port = uint16(p[0])<<8 | uint16(p[1])
	if err != nil {
		return "", 0, err
	}
	if command != 1 { // CONNECT; the others would open a port or send datagrams
		return "", 0, refusal(noSuchCommand)
	}
	return host, port, nil
}

func reply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func replyFor(err error) byte {
	var dns *net.DNSError
	switch {
	case errors.Is(err, errNotAllowed), errors.Is(err, netguard.ErrBlocked):
		return notAllowed
	case errors.As(err, &dns):
		return hostUnreachable
	default:
		return failed
	}
}

func hostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}
