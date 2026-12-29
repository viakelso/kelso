package testkit

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
)

// Ports FreeAddr picks from: at or above portFloor, below the kernel's ephemeral range.
const (
	portFloor      = 20000
	ephemeralFirst = 32768 // Linux's default first ephemeral port, when /proc doesn't say
)

// FreeAddr returns host:port with a port nothing listens on, for a process that must name its address before it
// listens (a gateway's origin names its port). A port 0 listener would hand out a port of the kernel's ephemeral
// range, which every outgoing connection draws from too, so one could take the port between the check and the
// process's bind; FreeAddr picks a random port below that range instead and checks it by listening on it. Another
// test picking the same port before the process binds it stays possible, but the random pick makes it unlikely. The
// port is never one browsers refuse (badPort).
func FreeAddr(host string) (string, error) {
	addr, release, err := ReserveAddr(host)
	if err != nil {
		return "", err
	}
	release()
	return addr, nil
}

// ReserveAddr is FreeAddr with the port held until release: a listener keeps it, and the kernel gives no outgoing
// connection a port a socket is bound to. A caller that must name the port well before its process binds it (a
// gateway's origin, given to init seconds before serve listens) releases it only just before that process starts.
// Where the ephemeral range leaves no room below it (some hosts give it 1024-65535), the port is the kernel's pick,
// and only holding it keeps outgoing connections off it meanwhile.
func ReserveAddr(host string) (string, func(), error) {
	top := ephemeralStart()
	if top-portFloor < 1000 { // no room below the range: the kernel's pick
		ln, err := Listen(net.JoinHostPort(host, "0"))
		if err != nil {
			return "", nil, err
		}
		return ln.Addr().String(), func() { _ = ln.Close() }, nil
	}
	for range 50 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(top-portFloor)))
		if err != nil {
			return "", nil, err
		}
		port := portFloor + int(n.Int64())
		if badPort[port] {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if a, release, err := listenOn(addr); err == nil {
			return a, release, nil
		}
	}
	return "", nil, errors.New("testkit: no free port found below the ephemeral range")
}

// Listen listens on addr, as net.Listen does; for port 0 it takes the kernel's pick only if a browser may connect to
// it. Each refused pick stays held until a good one is found, so the kernel hands out another, then is let go.
func Listen(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var refused []net.Listener
	defer func() {
		for _, ln := range refused {
			_ = ln.Close()
		}
	}()
	for {
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if err != nil || port != "0" {
			return ln, err
		}
		if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !badPort[tcp.Port] {
			return ln, nil
		}
		refused = append(refused, ln)
	}
}

// badPort holds the ports browsers refuse to fetch from (net::ERR_UNSAFE_PORT in Chrome): the Fetch standard's bad
// ports (https://fetch.spec.whatwg.org/#bad-port). A stack a browser drives must not listen on one.
var badPort = func() map[int]bool {
	m := map[int]bool{}
	for _, p := range []int{1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101,
		102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513,
		514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723,
		2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080} {
		m[p] = true
	}
	return m
}()

func listenOn(addr string) (string, func(), error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return "", nil, err
	}
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

// ephemeralStart is the first port of the kernel's ephemeral range (Linux; elsewhere Linux's default, which is below
// the IANA range macOS and Windows use).
func ephemeralStart() int {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return ephemeralFirst
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return ephemeralFirst
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n <= 0 {
		return ephemeralFirst
	}
	return n
}
