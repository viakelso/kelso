package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/pkg/netguard"
)

func TestRules(t *testing.T) {
	rs, err := ParseRules([]string{"a.test", "*.b.test", "C.test:8443", "104.192.141.1", "2606:4700::1", "[2606:4700::2]:81"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port uint16
		want bool
	}{
		{"a.test", 443, true}, {"a.test", 80, true}, {"a.test", 22, false}, {"a.test", 8443, false},
		{"x.a.test", 443, false}, {"xa.test", 443, false}, {"a.test.evil.test", 443, false}, {"", 443, false},
		{"b.test", 443, false}, {"x.b.test", 443, true}, {"x.y.b.test", 443, true}, {"xb.test", 443, false}, {"x.b.test", 22, false},
		{"c.test", 8443, true}, {"c.test", 443, false},
		{"104.192.141.1", 443, true}, {"104.192.141.2", 443, false}, {"2606:4700::1", 80, true}, {"2606:4700::2", 81, true}, {"2606:4700::2", 80, false},
	} {
		if got, named := rs.Allow(c.host, c.port); got != c.want || named != c.want {
			t.Errorf("%s port %d: %v", c.host, c.port, got)
		}
	}
	for _, s := range []string{"", "*.", "*:443", "**", "*.*.test", "a.*.test", "a.test:0", "a.test:65536", "a.test:", "a.test:x", "https://a.test", "a.test/x", "*.10.0.0.1", "a b", "a.test."} {
		if _, err := ParseRules([]string{s}); err == nil {
			t.Errorf("%q is a rule", s)
		}
	}
	if ok, _ := (Rules)(nil).Allow("a.test", 443); ok {
		t.Error("no list allows a host")
	}
}

// "*" allows every name on the web's ports, and names none of them: a name it allows may have no private address.
func TestAllPublicSites(t *testing.T) {
	rs, err := ParseRules([]string{"*", "c.test:8443"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host      string
		port      uint16
		ok, named bool
	}{
		{"a.test", 443, true, false}, {"x.y.example", 80, true, false}, {"a.test", 22, false, false},
		{"104.192.141.1", 443, false, false}, {"2606:4700::1", 443, false, false}, {"", 443, false, false},
		{"[104.192.141.1]", 443, false, false}, {"[2606:4700::1]", 443, false, false}, {"a_b.test", 443, false, false},
		{"c.test", 8443, true, true}, {"c.test", 443, true, false},
	} {
		if ok, named := rs.Allow(c.host, c.port); ok != c.ok || named != c.named {
			t.Errorf("%s port %d: %v, named %v", c.host, c.port, ok, named)
		}
	}
}

// world is a proxy with a made-up internet: names resolve as written here, and every connection ends at the test.
type world struct {
	addr    string
	lease   *deadline.Deadline
	remotes chan net.Conn
	served  chan error

	mu     sync.Mutex
	dialed []string
}

func start(t *testing.T, until time.Duration, names netguard.StaticResolver) *world {
	t.Helper()
	return startWith(t, until, names, "*.test", "169.254.169.254", "10.0.0.1")
}

// startWith is start with other rules.
func startWith(t *testing.T, until time.Duration, names netguard.StaticResolver, hosts ...string) *world {
	t.Helper()
	lease, err := deadline.Start(until)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.End)
	far, near := listen(t), listen(t)
	w := &world{addr: near.Addr().String(), lease: lease, remotes: make(chan net.Conn, 16), served: make(chan error, 1)}
	go func() {
		for {
			c, err := far.Accept()
			if err != nil {
				return
			}
			w.remotes <- c
		}
	}()
	rules, err := ParseRules(hosts)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{Rules: rules, Lease: lease, Dialer: &netguard.Dialer{
		Resolver:       names,
		AllowPrivate:   []string{"private.test", "own.test"},
		ExtraForbidden: []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			w.mu.Lock()
			w.dialed = append(w.dialed, address)
			w.mu.Unlock()
			if strings.HasPrefix(address, "104.192.141.9:") { // never answers
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return (&net.Dialer{}).DialContext(ctx, network, far.Addr().String())
		},
	}}
	go func() { w.served <- p.Serve(near) }()
	return w
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// ask sends a request as a browser does and returns the proxy's reply.
func (w *world) ask(t *testing.T, command byte, host string, port uint16) (net.Conn, byte) {
	t.Helper()
	c, err := w.send(t, command, host, port)
	if err != nil {
		t.Fatal(err)
	}
	var b [12]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatalf("no reply: %v", err)
	}
	return c, b[3]
}

// send sends a request without waiting for the reply.
func (w *world) send(t *testing.T, command byte, host string, port uint16) (net.Conn, error) {
	t.Helper()
	c, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	msg := []byte{5, 1, 0, 5, command, 0}
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		msg = append(append(msg, 1), a.AsSlice()...)
	} else if err == nil {
		msg = append(append(msg, 4), a.AsSlice()...)
	} else {
		msg = append(append(msg, 3, byte(len(host))), host...)
	}
	_, err = c.Write(binary.BigEndian.AppendUint16(msg, port))
	return c, err
}

var public = netip.MustParseAddr("104.192.141.1")

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestProxyConnects(t *testing.T) {
	w := start(t, deadline.Now()+time.Minute, netguard.StaticResolver{"a.test": {public}, "private.test": addrs("10.1.2.3")})
	for host, want := range map[string]string{"A.test.": "104.192.141.1:443", "private.test": "10.1.2.3:443"} {
		w.dialed = nil
		c, code := w.ask(t, 1, host, 443)
		if code != granted || len(w.dialed) != 1 || w.dialed[0] != want {
			t.Fatalf("%s: reply %d, connected to %v", host, code, w.dialed)
		}
		remote := <-w.remotes
		// One side is done sending and still gets the answer.
		_, _ = io.WriteString(c, "question")
		_ = c.(*net.TCPConn).CloseWrite()
		if b, err := io.ReadAll(remote); err != nil || string(b) != "question" {
			t.Errorf("the host got %q, %v", b, err)
		}
		_, _ = io.WriteString(remote, "answer")
		_ = remote.Close()
		if b, err := io.ReadAll(c); err != nil || string(b) != "answer" {
			t.Errorf("the browser got %q, %v", b, err)
		}
	}
}

// Whatever is refused, nothing is connected to.
func TestProxyRefuses(t *testing.T) {
	w := start(t, deadline.Now()+time.Minute, netguard.StaticResolver{
		"a.test": {public}, "other.example": {public},
		"inside.test": addrs("10.1.2.3"), "loop.test": addrs("::ffff:127.0.0.1"), "meta.test": addrs("169.254.169.254"),
		"mixed.test": addrs("104.192.141.1", "10.1.2.3"), "private.test": addrs("169.254.169.254"), "own.test": addrs("192.168.7.1"),
	})
	for name, c := range map[string]struct {
		command byte
		host    string
		port    uint16
		want    byte
	}{
		"not listed":                             {1, "other.example", 443, notAllowed},
		"another port":                           {1, "a.test", 22, notAllowed},
		"a private address":                      {1, "inside.test", 443, notAllowed},
		"loopback, written as IPv6":              {1, "loop.test", 443, notAllowed},
		"metadata":                               {1, "meta.test", 80, notAllowed},
		"metadata by address, although listed":   {1, "169.254.169.254", 80, notAllowed},
		"metadata as IPv6":                       {1, "::ffff:169.254.169.254", 80, notAllowed},
		"private by address, although listed":    {1, "10.0.0.1", 80, notAllowed},
		"one good address and one private":       {1, "mixed.test", 443, notAllowed},
		"metadata behind an allowed private one": {1, "private.test", 80, notAllowed},
		"the machine, although private is fine":  {1, "own.test", 443, notAllowed},
		"no such name":                           {1, "none.test", 443, hostUnreachable},
		"a name that isn't one":                  {1, "a\x00.test", 443, failed},
		"opening a port":                         {2, "a.test", 443, noSuchCommand},
		"datagrams":                              {3, "a.test", 443, noSuchCommand},
	} {
		t.Run(name, func(t *testing.T) {
			if _, code := w.ask(t, c.command, c.host, c.port); code != c.want {
				t.Errorf("reply %d, want %d", code, c.want)
			}
		})
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.dialed) != 0 {
		t.Errorf("connected to %v", w.dialed)
	}
}

// With "all public sites", a name connects only to a public address, even one the browser host allows to be private,
// unless a rule names it.
func TestAllPublicSitesStayPublic(t *testing.T) {
	names := netguard.StaticResolver{"a.example": {public}, "private.test": addrs("10.1.2.3"),
		"own.test": addrs("10.1.2.4"), "meta.example": addrs("169.254.169.254")}
	w := startWith(t, deadline.Now()+time.Minute, names, "*", "own.test")
	for host, want := range map[string]byte{
		"a.example": granted, "own.test": granted,
		"private.test": notAllowed, "meta.example": notAllowed, "104.192.141.1": notAllowed,
	} {
		w.dialed = nil
		if _, code := w.ask(t, 1, host, 443); code != want || (want != granted) != (len(w.dialed) == 0) {
			t.Errorf("%s: reply %d, want %d; connected to %v", host, code, want, w.dialed)
		}
	}
	if _, code := w.ask(t, 1, "a.example", 22); code != notAllowed {
		t.Errorf("another port: reply %d", code)
	}
}

// slept is a lease whose end passed while the machine slept, and no timer has noticed yet.
type slept struct{ Lease }

func (slept) Held() bool { return false }

// A browser can't use up the proxy's memory with connections: one too many is closed without an answer, and gets in
// once another one has ended.
func TestTooManyConnections(t *testing.T) {
	w := start(t, deadline.Now()+time.Minute, netguard.StaticResolver{"a.test": {public}, "slow.test": addrs("104.192.141.9")})
	first, code := w.ask(t, 1, "a.test", 443)
	if code != granted {
		t.Fatalf("the first one: %d", code)
	}
	for range maxConns - 1 {
		if _, err := w.send(t, 1, "slow.test", 443); err != nil {
			t.Fatal(err)
		}
	}
	dialed := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.dialed)
	}
	for end := time.Now().Add(20 * time.Second); dialed() < maxConns; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("only %d of %d connections were let in", dialed(), maxConns)
		}
	}

	// try reports whether one more gets in. The proxy may close it before the request is sent.
	try := func() bool {
		c, err := w.send(t, 1, "a.test", 443)
		if err != nil {
			return false
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Read(make([]byte, 1))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("one too many is left waiting")
		}
		return n > 0
	}
	if try() || dialed() != maxConns {
		t.Fatalf("connection %d is let in", maxConns+1)
	}
	_ = first.Close()
	_ = (<-w.remotes).Close()
	for end := time.Now().Add(5 * time.Second); !try(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody gets in although a connection has ended")
		}
	}
}

// The first thing to run after a sleep may be a connection with data that was waiting, before the timer that cuts it.
func TestNothingPassesOnceTheLeaseIsOver(t *testing.T) {
	lease, err := deadline.Start(deadline.Now() + time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.End()
	browser, from := net.Pipe()
	to, host := net.Pipe()
	go (&Proxy{Lease: slept{lease}}).copy(to, from, func(bool, error) {})
	go func() { _, _ = io.WriteString(browser, "late") }()
	_ = host.SetReadDeadline(time.Now().Add(10 * time.Second))
	if b, err := io.ReadAll(host); err != nil || len(b) != 0 {
		t.Errorf("the host got %q, %v", b, err)
	}
}

// The port may still take a connection when the lease is over and nothing has noticed yet. It leads nowhere.
func TestAConnectionTakenAfterTheEndLeadsNowhere(t *testing.T) {
	lease, err := deadline.Start(deadline.Now() + time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.End()
	dialed := make(chan string, 1)
	ln := listen(t)
	p := &Proxy{Rules: Rules{{host: "a.test", ports: webPorts}}, Lease: slept{lease}, Dialer: &netguard.Dialer{
		Resolver: netguard.StaticResolver{"a.test": {public}},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed <- address
			return nil, errors.New("no")
		},
	}}
	go func() { _ = p.Serve(ln) }()
	_, code := (&world{addr: ln.Addr().String()}).ask(t, 1, "a.test", 443)
	select {
	case to := <-dialed:
		t.Errorf("connected to %s after the end", to)
	default:
	}
	if code == granted {
		t.Error("granted after the end")
	}
}

// When the lease ends, everything ends: a connection in use, one whose reader is stuck with data on the way, one that
// is still being made, one that hasn't said what it wants, and the port itself.
func TestTheEndCutsEverything(t *testing.T) {
	for name, stop := range map[string]func(*world){
		"by itself": func(*world) {},
		"at once":   func(w *world) { w.lease.End() },
	} {
		t.Run(name, func(t *testing.T) {
			until := deadline.Now() + time.Minute
			if name == "by itself" {
				until = deadline.Now() + 4*time.Second
			}
			w := start(t, until, netguard.StaticResolver{"a.test": {public}, "slow.test": addrs("104.192.141.9")})
			used, _ := w.ask(t, 1, "a.test", 443)
			usedFar := <-w.remotes
			_, _ = io.WriteString(used, "x")
			if _, err := io.ReadFull(usedFar, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			full, _ := w.ask(t, 1, "a.test", 443)
			fullFar := <-w.remotes
			sent := fill(t, full)
			silent, err := net.Dial("tcp", w.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer silent.Close()
			go func() {
				c, err := net.Dial("tcp", w.addr)
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = c.Write(append([]byte{5, 1, 0, 5, 1, 0, 3, 9}, "slow.test\x01\xbb"...))
				_, _ = io.Copy(io.Discard, c)
			}()
			waitDialed(t, w, "104.192.141.9:443")
			if !w.lease.Held() {
				t.Fatal("the machine is too slow for this test: the lease ended while it was set up")
			}

			stop(w)
			select {
			case err := <-w.served:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the proxy goes on")
			}
			if deadline.Now() < until && name == "by itself" {
				t.Error("ended early")
			}
			for who, c := range map[string]net.Conn{"browser": used, "host": usedFar, "one that said nothing": silent} {
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var late net.Error
				if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || errors.As(err, &late) && late.Timeout() {
					t.Errorf("the %s still has its connection: %v", who, err)
				}
			}
			// What the proxy had taken for the stuck host is thrown away, not sent when the host reads again.
			_ = fullFar.SetReadDeadline(time.Now().Add(10 * time.Second))
			if n, err := io.Copy(io.Discard, fullFar); err == nil || n >= sent {
				t.Errorf("the host got %d of %d bytes and then %v, want a reset", n, sent, err)
			}
			if c, err := net.Dial("tcp", w.addr); err == nil {
				_ = c.Close()
				t.Error("the port is still open")
			}
		})
	}
}

// slowClose is a listener whose port stays open for a moment after Accept has failed, as the system's can.
type slowClose struct {
	net.Listener
	closed chan struct{}
}

func (l slowClose) Close() error {
	err := l.Listener.Close()
	time.Sleep(50 * time.Millisecond)
	close(l.closed)
	return err
}

// Whoever sees that the proxy has ended finds its port closed.
func TestThePortIsClosedWhenServeReturns(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := deadline.Start(deadline.Now() + time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ln := slowClose{inner, make(chan struct{})}
	time.AfterFunc(10*time.Millisecond, lease.End)
	if err := (&Proxy{Lease: lease}).Serve(ln); err != nil {
		t.Error(err)
	}
	select {
	case <-ln.closed:
	default:
		t.Error("the proxy has ended, and its port is still being closed")
	}
}

// fill writes to c until nothing more is taken.
func fill(t *testing.T, c net.Conn) (n int64) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for {
		_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		k, err := c.Write(buf)
		n += int64(k)
		if err != nil {
			return n
		}
	}
}

func waitDialed(t *testing.T, w *world, address string) {
	t.Helper()
	for range 1000 {
		w.mu.Lock()
		last := w.dialed[len(w.dialed)-1]
		w.mu.Unlock()
		if last == address {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never connected to " + address)
}

func FuzzRequest(f *testing.F) {
	f.Add([]byte("\x05\x01\x00\x05\x01\x00\x03\x06a.test\x01\xbb"))
	f.Add([]byte("\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50"))
	f.Add([]byte("\x05\x02\x02\x00\x05\x01\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x0a\x00\x00\x01\x00\x50"))
	f.Fuzz(func(t *testing.T, in []byte) {
		host, _, err := request(struct {
			io.Reader
			io.Writer
		}{strings.NewReader(string(in)), io.Discard})
		if err == nil && host != strings.ToLower(host) {
			t.Errorf("host %q isn't in the form the rules are compared with", host)
		}
	})
}
