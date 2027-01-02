package outbound_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/conformance/fakes"
)

// streamWindow answers one HTTP/2 connection with nothing but its settings, and tells what the client announced as the
// window of one response (RFC 9113, 6.5.2).
func streamWindow(c net.Conn) (uint32, error) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")+9)
	if _, err := io.ReadFull(c, head); err != nil {
		return 0, err
	}
	frame := head[len(head)-9:]
	settings := make([]byte, int(frame[0])<<16|int(frame[1])<<8|int(frame[2]))
	if _, err := io.ReadFull(c, settings); err != nil {
		return 0, err
	}
	for s := settings; len(s) >= 6; s = s[6:] {
		if binary.BigEndian.Uint16(s) == 4 { // SETTINGS_INITIAL_WINDOW_SIZE
			return binary.BigEndian.Uint32(s[2:]), nil
		}
	}
	return 65535, nil
}

// A tool call that waits for a person may hold no more than a small window of its response; every other call keeps the
// large one its throughput needs.
func TestOnlyAHeldToolCallHasASmallWindow(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	w := newWorld(t, func(c *outbound.Config) {
		dial := c.Dialer.Dial
		c.Dialer.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ctx.Value(rawServer{}) == nil {
				return dial(ctx, network, addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		}
	})
	con := w.connection("github", true)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	cert, err := w.env.CA.Issue("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	w.out.CloseIdle() // the sign-in above left a connection
	for _, held := range []bool{false, true} {
		type seen struct {
			window uint32
			err    error
		}
		got := make(chan seen, 1)
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				got <- seen{err: err}
				return
			}
			n, err := streamWindow(tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}))
			got <- seen{n, err}
		}()
		c := w.streamCall(con, http.MethodGet, "https://api.github.com/user")
		onWire := 0
		c.ProtocolStream, c.NoRetry, c.OnWire = held, true, func() { onWire++ }
		if _, err := w.out.Do(context.WithValue(w.ctx, rawServer{}, true), c); err == nil {
			t.Fatal("a server without an answer gave one")
		}
		s := <-got
		if s.err != nil {
			t.Fatal(s.err)
		}
		if want := map[bool]uint32{false: 4 << 20, true: 256 << 10}[held]; s.window != want {
			t.Errorf("held %v: a stream may hold %d bytes, want %d", held, s.window, want)
		}
		if onWire == 0 {
			t.Error("the caller was not told that the request had its connection")
		}
	}
	_ = ln.Close()
	c := w.streamCall(con, http.MethodGet, "https://api.github.com/user")
	c.OnWire = func() { t.Error("a request without a connection was called sent") }
	if _, err := w.out.Do(context.WithValue(w.ctx, rawServer{}, true), c); err == nil {
		t.Fatal("no server answered")
	}
}

type rawServer struct{}
