package proxyproto_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/proxyproto"
)

var sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// header builds a v2 header: verCmd, famProto, then the address block as given.
func header(verCmd, famProto byte, body []byte) []byte {
	b := append(append([]byte{}, sig...), verCmd, famProto, 0, 0)
	binary.BigEndian.PutUint16(b[14:16], uint16(len(body)))
	return append(b, body...)
}

func tcp(src, dst netip.AddrPort) []byte {
	famProto := byte(0x11)
	if src.Addr().Is6() {
		famProto = 0x21
	}
	var body []byte
	body = append(body, src.Addr().AsSlice()...)
	body = append(body, dst.Addr().AsSlice()...)
	body = binary.BigEndian.AppendUint16(body, src.Port())
	body = binary.BigEndian.AppendUint16(body, dst.Port())
	return header(0x21, famProto, body)
}

func TestReadHeader(t *testing.T) {
	v4 := netip.MustParseAddrPort("100.101.102.103:51234")
	v6 := netip.MustParseAddrPort("[fd7a:115c:a1e0::1]:443")
	dst4, dst6 := netip.MustParseAddrPort("100.64.0.1:443"), netip.MustParseAddrPort("[fd7a:115c:a1e0::2]:443")
	withTLV := tcp(v4, dst4)
	withTLV = append(withTLV, 0x04, 0, 1, 0xff) // a NOOP TLV
	binary.BigEndian.PutUint16(withTLV[14:16], uint16(len(withTLV)-16))
	cases := []struct {
		name string
		in   []byte
		want netip.AddrPort
		err  bool
	}{
		{"tcp4", tcp(v4, dst4), v4, false},
		{"tcp6", tcp(v6, dst6), v6, false},
		{"tlv skipped", withTLV, v4, false},
		{"local", header(0x20, 0x00, nil), netip.AddrPort{}, false},
		{"unspec", header(0x21, 0x00, nil), netip.AddrPort{}, false},
		{"v1 tcp4", []byte("PROXY TCP4 100.101.102.103 100.64.0.1 51234 443\r\n"), v4, false},
		{"v1 tcp6", []byte("PROXY TCP6 fd7a:115c:a1e0::1 fd7a:115c:a1e0::2 443 443\r\n"), v6, false},
		{"v1 tcp6 mapped", []byte("PROXY TCP6 ::ffff:100.101.102.103 ::1 51234 443\r\n"), v4, false},
		{"v1 unknown", []byte("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n"), netip.AddrPort{}, false},
		{"v1 unknown bare", []byte("PROXY UNKNOWN\r\n"), netip.AddrPort{}, false},
		{"no header: tls", []byte{0x16, 0x03, 0x01, 0x00, 0x05}, netip.AddrPort{}, true},
		{"no header: http", []byte("GET / HTTP/1.1\r\n\r\n"), netip.AddrPort{}, true},
		{"no header: P but not PROXY", []byte("POST / HTTP/1.1\r\n\r\n"), netip.AddrPort{}, true},
		{"no header: cr but no signature", []byte("\r\nGET / HTTP/1.1\r\n\r\n"), netip.AddrPort{}, true},
		{"v1 family mismatch", []byte("PROXY TCP4 fd7a::1 fd7a::2 1 2\r\n"), netip.AddrPort{}, true},
		{"v1 tcp6 with v4", []byte("PROXY TCP6 1.2.3.4 5.6.7.8 1 2\r\n"), netip.AddrPort{}, true},
		{"v1 zone", []byte("PROXY TCP6 fe80::1%eth0 fe80::2 1 2\r\n"), netip.AddrPort{}, true},
		{"v1 port range", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 65536 2\r\n"), netip.AddrPort{}, true},
		{"v1 port sign", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 +1 2\r\n"), netip.AddrPort{}, true},
		{"v1 port leading zero", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n"), netip.AddrPort{}, true},
		{"v1 extra field", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3\r\n"), netip.AddrPort{}, true},
		{"v1 double space", []byte("PROXY TCP4  1.2.3.4 5.6.7.8 1 2\r\n"), netip.AddrPort{}, true},
		{"v1 udp", []byte("PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n"), netip.AddrPort{}, true},
		{"v1 bare lf", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n"), netip.AddrPort{}, true},
		{"v1 too long", []byte("PROXY UNKNOWN " + strings.Repeat("x", 100) + "\r\n"), netip.AddrPort{}, true},
		{"version 1 binary", header(0x11, 0x11, make([]byte, 12)), netip.AddrPort{}, true},
		{"unknown command", header(0x22, 0x11, make([]byte, 12)), netip.AddrPort{}, true},
		{"udp", header(0x21, 0x12, make([]byte, 12)), netip.AddrPort{}, true},
		{"unix", header(0x21, 0x31, make([]byte, 216)), netip.AddrPort{}, true},
		{"short tcp4 block", header(0x21, 0x11, make([]byte, 8)), netip.AddrPort{}, true},
		{"short tcp6 block", header(0x21, 0x21, make([]byte, 12)), netip.AddrPort{}, true},
		{"truncated block", tcp(v4, dst4)[:20], netip.AddrPort{}, true},
		{"truncated preamble", sig[:12], netip.AddrPort{}, true},
		{"oversized block", header(0x21, 0x11, make([]byte, 4096)), netip.AddrPort{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := bufio.NewReader(io.MultiReader(bytes.NewReader(c.in), strings.NewReader("rest")))
			got, err := proxyproto.ReadHeader(r)
			if c.err {
				if !errors.Is(err, proxyproto.ErrHeader) {
					t.Fatalf("err = %v, want ErrHeader", err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("ReadHeader = %v, %v; want %v", got, err, c.want)
			}
			if rest, _ := io.ReadAll(r); string(rest) != "rest" {
				t.Fatalf("after the header: %q, want %q", rest, "rest")
			}
		})
	}
}

// listen starts a wrapped listener on loopback trusting from, and returns it with its address.
func listen(t *testing.T, from ...string) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var pfx []netip.Prefix
	for _, f := range from {
		pfx = append(pfx, netip.MustParsePrefix(f))
	}
	w := proxyproto.Wrap(ln, pfx)
	if l, ok := w.(*proxyproto.Listener); ok {
		l.Timeout = 300 * time.Millisecond
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, ln.Addr().String()
}

// roundTrip serves one HTTP server on ln answering with r.RemoteAddr, sends pre then a GET, and returns the body.
func roundTrip(t *testing.T, ln net.Listener, addr string, pre []byte) (string, error) {
	t.Helper()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.RemoteAddr) // #nosec G705 -- a test server echoing the address to its own client
	}), ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(pre, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"...)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestListenerTrustedPeerHeader(t *testing.T) {
	ln, addr := listen(t, "127.0.0.1/32")
	got, err := roundTrip(t, ln, addr, tcp(netip.MustParseAddrPort("100.101.102.103:51234"), netip.MustParseAddrPort("100.64.0.1:443")))
	if err != nil || got != "100.101.102.103:51234" {
		t.Fatalf("RemoteAddr = %q, %v; want the header's source", got, err)
	}
}

// A trusted peer must send a header: a proxy that stopped sending one would otherwise pass a client's own header
// through, and the client would name its address.
func TestListenerTrustedPeerWithoutHeaderIsRefused(t *testing.T) {
	ln, addr := listen(t, "127.0.0.1/32")
	if got, err := roundTrip(t, ln, addr, nil); err == nil && !strings.HasPrefix(got, "400 Bad Request") {
		t.Fatalf("a trusted peer without a header was served: %q", got)
	}
}

// A peer that speaks for itself (a health check, `curl --haproxy-protocol`) keeps its own address.
func TestListenerTrustedPeerLocalHeader(t *testing.T) {
	for name, pre := range map[string][]byte{
		"v2 local":   header(0x20, 0x00, nil),
		"v1 unknown": []byte("PROXY UNKNOWN\r\n"),
		"v1 tcp4":    []byte("PROXY TCP4 127.0.0.1 127.0.0.1 40000 443\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			ln, addr := listen(t, "127.0.0.1/32")
			got, err := roundTrip(t, ln, addr, pre)
			if err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
				t.Fatalf("RemoteAddr = %q, %v; want the peer's own address", got, err)
			}
		})
	}
}

func TestListenerUntrustedPeerHeaderIsNotRead(t *testing.T) {
	ln, addr := listen(t, "192.0.2.0/24")
	// From an untrusted peer the header is just bytes in front of the request: the HTTP server refuses them.
	got, err := roundTrip(t, ln, addr, tcp(netip.MustParseAddrPort("100.101.102.103:51234"), netip.MustParseAddrPort("100.64.0.1:443")))
	if err == nil && !strings.HasPrefix(got, "400 Bad Request") {
		t.Fatalf("an untrusted peer's header was believed: %q", got)
	}
}

func TestListenerBadHeaderFailsTheConnection(t *testing.T) {
	ln, addr := listen(t, "127.0.0.1/32")
	// The HTTP server answers a read error that isn't a network error with a bare 400; the handler never runs.
	if got, err := roundTrip(t, ln, addr, header(0x22, 0x11, make([]byte, 12))); err == nil && !strings.HasPrefix(got, "400 Bad Request") {
		t.Fatalf("a bad header was served: %q", got)
	}
}

func TestListenerSilentTrustedPeerTimesOut(t *testing.T) {
	ln, addr := listen(t, "127.0.0.1/32")
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		_, err = c.Read(make([]byte, 1))
		done <- err
	}()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case err := <-done:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("Read = %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a silent peer held the connection past the header timeout")
	}
}

func TestListenerRestoresTheCallersDeadline(t *testing.T) {
	ln, addr := listen(t, "127.0.0.1/32")
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Time{}) // none: the header's own timeout must not outlive the header
		_ = c.RemoteAddr()
		time.Sleep(500 * time.Millisecond) // past the 300 ms header timeout
		_, err = c.Read(make([]byte, 4))
		done <- err
	}()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(header(0x20, 0x00, nil)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if _, err := c.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Read after the header = %v", err)
	}
}

func TestWrapWithoutPrefixesIsTheListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if proxyproto.Wrap(ln, nil) != ln {
		t.Fatal("Wrap with no prefixes wrapped")
	}
}
