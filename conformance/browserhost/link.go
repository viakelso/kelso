package browserhost

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
)

// link stands between a host and a gateway and passes their frames on, unless a case tells it otherwise.
type link struct {
	url    string
	client *http.Client
	gw     browserhostv1connect.LinkClient

	mu        sync.Mutex
	down      bool
	twice     bool
	cut       context.CancelFunc // of the connection that is up
	toHost    lane[v1.GatewayFrame]
	toGateway lane[v1.HostFrame]
}

// lane is one direction.
type lane[F any] struct {
	mu   sync.Mutex
	conn context.Context // the connection that is up
	send func(*F) error  // on it; nil: none
	late bool            // conn still waits for its first frame, the Hello, which nothing may overtake
	hold bool
	held []*F
	seen []*F // all that came, in its order
}

func (l *lane[F]) pass(conn context.Context, f *F, twice bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != conn {
		return errCut
	}
	l.seen = append(l.seen, f)
	if l.hold {
		l.held = append(l.held, f)
		return nil
	}
	if twice {
		if err := l.deliver(f); err != nil {
			return err
		}
	}
	return l.deliver(f)
}

func (l *lane[F]) deliver(f *F) error {
	l.late = false
	return l.send(f)
}

// stop holds everything back from now on.
func (l *lane[F]) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hold = true
}

// next lets one held frame through, waiting for it.
func (l *lane[F]) next(w *world) {
	w.Helper()
	w.until("a frame is held", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return len(l.held) > 0 })
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.held) > 0 {
		_ = l.deliver(l.held[0])
		l.held = l.held[1:]
	}
}

// nextUnless lets one held frame through, waiting for it, unless it fits. It reports whether it did.
func (l *lane[F]) nextUnless(w *world, fits func(*F) bool) bool {
	w.Helper()
	w.until("a frame is held", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return len(l.held) > 0 })
	l.mu.Lock()
	first := l.held[0]
	l.mu.Unlock()
	if fits(first) {
		return false
	}
	l.next(w)
	return true
}

// free lets everything through again.
func (l *lane[F]) free() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hold = false
	for _, f := range l.held {
		_ = l.deliver(f)
	}
	l.held = nil
}

// lose lets everything through again, except for what is held.
func (l *lane[F]) lose() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hold, l.held = false, nil
}

// forge sends a frame that the other side didn't, on a connection that has begun: a gateway ends one that begins with
// anything but a Hello, and nobody would send the frame again.
func (l *lane[F]) forge(w *world, f *F) {
	w.Helper()
	w.until("connected", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.send != nil && !l.late })
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.send(f); err != nil {
		w.Fatal(err)
	}
}

// last is the newest frame that fits, waiting for one.
func (l *lane[F]) last(w *world, fits func(*F) bool) *F {
	w.Helper()
	all := l.all(w, fits)
	return all[len(all)-1]
}

// all are the frames that fit, waiting for one.
func (l *lane[F]) all(w *world, fits func(*F) bool) (found []*F) {
	w.Helper()
	w.until("such a frame is seen", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		found = nil
		for _, f := range l.seen {
			if fits(f) {
				found = append(found, f)
			}
		}
		return found != nil
	})
	return found
}

func (l *lane[F]) connect(conn context.Context, send func(*F) error, late bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conn, l.send, l.late, l.held = conn, send, late, nil // what was held got lost with the old connection
}

// disconnect returns when nothing is sent on conn any more.
func (l *lane[F]) disconnect(conn context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == conn {
		l.conn, l.send, l.held = nil, nil, nil
	}
}

var errCut = connect.NewError(connect.CodeUnavailable, errors.New("cut off"))

// Carry refuses every stream: no case has streams yet.
func (*link) Carry(context.Context, *connect.BidiStream[v1.CarryUp, v1.CarryDown]) error {
	return connect.NewError(connect.CodeUnimplemented, errors.New("no streams yet"))
}

// RenewCertificate refuses: no case renews a certificate.
func (*link) RenewCertificate(context.Context, *connect.Request[v1.RenewCertificateRequest]) (*connect.Response[v1.RenewCertificateResult], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("no certificates"))
}

func newLink(t *testing.T, g Gateway) *link {
	url, client := g.Address()
	l := &link{gw: browserhostv1connect.NewLinkClient(client, url)}
	l.url, l.client, _ = serve(t, l)
	return l
}

// serve makes h reachable the way a gateway is: HTTP/2 over TLS.
func serve(t *testing.T, h browserhostv1connect.LinkHandler) (string, *http.Client, *x509.Certificate) {
	mux := http.NewServeMux()
	mux.Handle(browserhostv1connect.NewLinkHandler(h))
	s := httptest.NewUnstartedServer(mux)
	s.EnableHTTP2 = true
	s.Config.HTTP2 = windows()
	s.StartTLS()
	if t, ok := s.Client().Transport.(*http.Transport); ok {
		t.HTTP2 = windows()
	}
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s.URL, s.Client(), s.Certificate()
}

// The worker's default limits (38 Streams).
const defaultStreams, defaultWindow = 32, 1 << 20

// windows are the HTTP/2 windows of a receiver that keeps to the default limits: a stream may have its window unread, and
// the connection all streams' and the reserve. Go's defaults make the connection's window no larger than one stream's,
// so pictures that nobody reads would hold up the whole link, renewals and hand-backs included.
func windows() *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxReceiveBufferPerStream:     defaultWindow,
		MaxReceiveBufferPerConnection: defaultStreams*defaultWindow + defaultWindow,
	}
}

// dial opens a connection that ends with ctx. Without the close, a cancelled one goes on waiting for the other side.
func dial(ctx context.Context, c browserhostv1connect.LinkClient) *connect.BidiStreamForClient[v1.HostFrame, v1.GatewayFrame] {
	s := c.Connect(ctx)
	context.AfterFunc(ctx, func() { _ = s.CloseRequest() })
	return s
}

// Connect is one connection of the host.
func (l *link) Connect(ctx context.Context, host *connect.BidiStream[v1.HostFrame, v1.GatewayFrame]) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.mu.Lock()
	if l.down {
		l.mu.Unlock()
		return errCut
	}
	if l.cut != nil {
		l.cut()
	}
	l.cut = cancel
	twice := l.twice
	gw := dial(ctx, l.gw)
	l.toHost.connect(ctx, host.Send, false)
	l.toGateway.connect(ctx, gw.Send, true)
	defer l.toHost.disconnect(ctx)
	defer l.toGateway.disconnect(ctx)
	l.mu.Unlock()

	go func() {
		defer cancel()
		for {
			f, err := host.Receive()
			if err != nil || ctx.Err() != nil || l.toGateway.pass(ctx, f, twice && f.GetHello() == nil) != nil {
				return
			}
		}
	}()
	go func() {
		defer cancel()
		for {
			f, err := gw.Receive()
			if err != nil || ctx.Err() != nil || l.toHost.pass(ctx, f, twice) != nil {
				return
			}
		}
	}()
	<-ctx.Done()
	return errCut
}

// drop ends the connection and refuses new ones until restore.
func (l *link) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = true
	if l.cut != nil {
		l.cut()
	}
}

func (l *link) restore() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = false
}

// repeat reconnects, and from then on every frame comes twice.
func (l *link) repeat() {
	l.drop()
	l.mu.Lock()
	l.twice = true
	l.mu.Unlock()
	l.restore()
}
