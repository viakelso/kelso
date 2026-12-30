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
	up.Go(func() { p.copy(remote, browser) })
	p.copy(browser, remote)
	up.Wait()
}

// errNotAllowed is a host or port that isn't listed.
var errNotAllowed = errors.New("egress: not an allowed host")

func (p *Proxy) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if !p.Lease.Held() || !p.Rules.Allow(host, port) {
		return nil, errNotAllowed
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return p.Dialer.DialContext(ctx, "tcp", hostPort(host, port))
}

// copy passes on what from sends until it stops sending. It asks the lease before every write: after a suspend the
// timer that cuts the connections may come later than the data that was waiting.
func (p *Proxy) copy(to, from net.Conn) {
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
