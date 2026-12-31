// Package egress is the only way out of a browser container (38 The way out): a SOCKS5 proxy that connects to the
// hosts a profile allows, for as long as the browser's lease runs.
//
// SOCKS and not HTTP, because it names a host and a port for every kind of connection and nothing in it has to be
// parsed and written anew. The proxy decides where a connection goes, not what is said over it.
package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/netguard"
)

const (
	// maxConns is far above what a browser opens through one proxy, and keeps it from using up the proxy's memory.
	maxConns         = 512
	handshakeTimeout = 10 * time.Second
	dialTimeout      = 30 * time.Second
)

// Proxy connects a browser to allowed hosts.
type Proxy struct {
	Rules Rules
	// Dialer resolves a name once, checks every address and connects to one it checked.
	Dialer *netguard.Dialer
	// Lease ends every connection, open ones too, when it ends.
	Lease Lease
	// Trace is told about every connection that ends because of an error, and which side of it failed. It can name what a
	// browser visits. Nil: nobody.
	Trace func(from net.Addr, host string, side string, err error)
}

// Lease is a deadline.Deadline.
type Lease interface {
	// Held asks the clock. It can be false a moment before Done is closed.
	Held() bool
	Done() <-chan struct{}
}

// Serve accepts connections from ln until the lease ends or ln fails, and returns when the port and every
// connection are closed.
func (p *Proxy) Serve(ln net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = ln.Close()
	})
	// Accept fails a moment before the port is closed. Until then the system goes on taking connections.
	defer func() { <-closed }()
	go func() {
		select {
		case <-p.Lease.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	var open sync.WaitGroup
	defer open.Wait()
	defer cancel()
	slots := make(chan struct{}, maxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if !p.Lease.Held() {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			p.trace(c.RemoteAddr(), "", "too many connections", nil)
			_ = c.Close()
			continue
		}
		open.Go(func() {
			defer func() { <-slots }()
			p.serve(ctx, c)
		})
	}
}

func (p *Proxy) serve(ctx context.Context, browser net.Conn) {
	defer browser.Close()
	defer context.AfterFunc(ctx, func() { cut(browser) })()

	_ = browser.SetDeadline(time.Now().Add(handshakeTimeout))
	host, port, err := request(browser)
	if err != nil {
		var r refusal
		if errors.As(err, &r) {
			_ = reply(browser, byte(r))
		}
		return
	}
	_ = browser.SetDeadline(time.Time{})
	remote, err := p.dial(ctx, host, port)
	if err != nil {
		_ = browser.SetDeadline(time.Now().Add(handshakeTimeout))
		_ = reply(browser, replyFor(err))
		return
	}
	defer remote.Close()
	defer context.AfterFunc(ctx, func() { cut(remote) })()
	if reply(browser, granted) != nil {
		return
	}

	var up sync.WaitGroup
	failed := func(side string, err error) { p.trace(browser.RemoteAddr(), host, side, err) }
	up.Go(func() {
		p.copy(remote, browser, func(read bool, err error) { failed(sideOf(read, "browser", "host"), err) })
	})
	p.copy(browser, remote, func(read bool, err error) { failed(sideOf(read, "host", "browser"), err) })
	up.Wait()
}

func sideOf(read bool, from, to string) string {
	if read {
		return "reading from the " + from
	}
	return "writing to the " + to
}

func (p *Proxy) trace(from net.Addr, host, side string, err error) {
	if p.Trace != nil {
		p.Trace(from, host, side, err)
	}
}

// errNotAllowed is a host or port that isn't listed.
var errNotAllowed = errors.New("egress: not an allowed host")

func (p *Proxy) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ok, named := p.Rules.Allow(host, port)
	if !p.Lease.Held() || !ok {
		return nil, errNotAllowed
	}
	d := p.Dialer
	if !named {
		public := *d
		public.AllowPrivate = nil
		d = &public
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return d.DialContext(ctx, "tcp", hostPort(host, port))
}

// copy passes on what from sends until it stops sending. It asks the lease before every write: after a suspend the
// timer that cuts the connections may come later than the data that was waiting. failed hears why it ends early.
func (p *Proxy) copy(to, from net.Conn, failed func(read bool, err error)) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			if !p.Lease.Held() {
				cut(to)
				cut(from)
				return
			}
			if _, err := to.Write(buf[:n]); err != nil {
				failed(false, err)
				cut(from) // nobody takes the rest
				return
			}
		}
		if errors.Is(err, io.EOF) {
			// Only this direction is over: the other side may still answer.
			if c, ok := to.(interface{ CloseWrite() error }); ok {
				_ = c.CloseWrite()
			}
			return
		}
		if err != nil {
			failed(true, err)
			cut(to)
			return
		}
	}
}

// cut closes a connection and throws away what the system hasn't sent yet. A plain close would go on sending it.
func cut(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = c.Close()
}
