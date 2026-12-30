package stall_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/stall"
)

const (
	after    = time.Second
	patience = 30 * time.Second // far over the limit, for a busy machine
	buffer   = 64 << 10         // of the sockets: a client that reads nothing is noticed after a few of these
)

// conn is a client's connection that can stop reading, as that of a machine that went away.
type conn struct {
	net.Conn
	stuck  atomic.Bool
	closed chan struct{}
}

func (c *conn) Read(p []byte) (int, error) {
	if c.stuck.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Read(p)
}

// each runs f over HTTP/1.1 and HTTP/2, with a function that serves h under the limit and gets its body.
func each(t *testing.T, f func(t *testing.T, get func(h http.HandlerFunc) (io.Reader, *conn))) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			f(t, func(h http.HandlerFunc) (io.Reader, *conn) {
				t.Helper()
				ts := httptest.NewUnstartedServer(h)
				ln, err := testkit.Listen("127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				_ = ts.Listener.Close()
				ts.Listener, ts.EnableHTTP2 = ln, proto == "HTTP/2.0"
				ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
					_ = c.(*tls.Conn).NetConn().(*net.TCPConn).SetWriteBuffer(buffer)
					return ctx
				}
				stall.Limit(ts.Config, after)
				ts.StartTLS()
				var cc *conn
				tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
					ForceAttemptHTTP2: ts.EnableHTTP2, MaxConnsPerHost: 1,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
						if err != nil {
							return nil, err
						}
						_ = c.(*net.TCPConn).SetReadBuffer(buffer)
						cc = &conn{Conn: c, closed: make(chan struct{})}
						return cc, nil
					}}
				res, err := tr.RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil))
				if err != nil {
					ts.Close()
					t.Fatal(err)
				}
				t.Cleanup(func() {
					close(cc.closed)
					ts.CloseClientConnections()
					_ = res.Body.Close()
					tr.CloseIdleConnections()
					ts.Close()
				})
				if res.Proto != proto {
					t.Fatalf("served over %s", res.Proto)
				}
				return res.Body, cc
			})
		})
	}
}

// ended waits for the handler's report.
func ended(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(patience):
		t.Fatalf("the handler still writes after %s", patience)
		return nil
	}
}

// A client that takes nothing ends the handler that writes to it, and with it what the handler holds in memory.
func TestAClientThatNeverReadsIsLeft(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		write int
		stuck bool // nothing is read from the connection, not only from this response
	}{
		"one large write":      {32 << 20, false},
		"many writes":          {32 << 10, false},
		"the connection hangs": {32 << 10, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			each(t, func(t *testing.T, get func(http.HandlerFunc) (io.Reader, *conn)) {
				done, begin := make(chan error, 1), make(chan struct{})
				_, cc := get(func(w http.ResponseWriter, _ *http.Request) {
					w.(http.Flusher).Flush()
					<-begin
					var err error
					for n := 0; n < 32<<20 && err == nil; n += c.write {
						_, err = w.Write(make([]byte, c.write))
					}
					done <- err
				})
				cc.stuck.Store(c.stuck)
				close(begin)
				if ended(t, done) == nil {
					t.Fatal("the whole response was written")
				}
			})
		})
	}
}

// A download that is slow but moves goes on for longer than the limit.
func TestASlowDownloadGoesOn(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, get func(http.HandlerFunc) (io.Reader, *conn)) {
		const size = 4 << 20
		done := make(chan error, 1)
		body, _ := get(func(w http.ResponseWriter, _ *http.Request) {
			_, err := w.Write(make([]byte, size))
			done <- err
		})
		start, n := time.Now(), int64(0)
		for n < size {
			k, err := io.CopyN(io.Discard, body, size/40)
			if n += k; err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("cut after %d bytes and %s: %v", n, time.Since(start), err)
			}
			time.Sleep(after / 10)
		}
		if err := ended(t, done); err != nil || time.Since(start) < 3*after {
			t.Fatalf("%v after %s", err, time.Since(start))
		}
	})
}

// A stream may be quiet for longer than the limit: before its first event, after a write it didn't flush, and after a write
// under a deadline of its own that it took back, as the API's event streams do.
func TestAQuietStreamGoesOn(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, get func(http.HandlerFunc) (io.Reader, *conn)) {
		const event = 8 << 10 // more than net/http keeps back
		done := make(chan error, 1)
		body, _ := get(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			for i := range 4 {
				select {
				case <-r.Context().Done():
					done <- r.Context().Err()
					return
				case <-time.After(after * 3 / 2):
				}
				if i == 1 {
					_ = rc.SetWriteDeadline(time.Now().Add(after))
				}
				if _, err := w.Write(make([]byte, event)); err != nil {
					done <- err
					return
				}
				if i == 1 {
					_ = rc.SetWriteDeadline(time.Time{})
				}
				if i > 1 {
					w.(http.Flusher).Flush()
				}
			}
			done <- nil
		})
		b, err := io.ReadAll(body)
		if err != nil || len(b) != 4*event {
			t.Fatalf("%d bytes: %v", len(b), err)
		}
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
	})
}

// A handler's own shorter deadline stays in force, as event streams and broker sessions have one.
func TestAHandlersOwnDeadlineHolds(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, get func(http.HandlerFunc) (io.Reader, *conn)) {
		// The deadline ends an HTTP/2 stream at once, so the client has to have the headers before it.
		done, begin := make(chan error, 1), make(chan struct{})
		get(func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			<-begin
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				done <- err
				return
			}
			_, err := w.Write(make([]byte, 8<<10)) // little enough to be written at once
			if err == nil {
				done <- errors.New("written past the handler's deadline")
				return
			}
			done <- nil
		})
		close(begin)
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
	})
}
