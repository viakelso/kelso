package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/gatewaydial"
	"viakelso.com/kelso/pkg/gatewayid"
)

// piece is what one Send of a test stream carries. Random, because the gateway's sends are compressed: zeros would hardly
// touch a window.
const piece = 64 << 10

var defaults = limits{streams, window, window}

// filling is a gateway whose Carry streams send until nothing goes any more and never read, and whose Connect answers
// every frame at once.
type filling struct {
	browserhostv1connect.UnimplementedLinkHandler
	sent  atomic.Int64 // by all its streams
	ended chan struct{}
}

func (f *filling) Connect(ctx context.Context, s *connect.BidiStream[v1.HostFrame, v1.GatewayFrame]) error {
	defer close(f.ended)
	for {
		if _, err := s.Receive(); err != nil {
			return nil
		}
		if err := s.Send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: &v1.Want{ProfileId: "p", Number: 1}}}); err != nil {
			return nil
		}
	}
}

func (f *filling) Carry(ctx context.Context, s *connect.BidiStream[v1.CarryUp, v1.CarryDown]) error {
	data := random()
	for ctx.Err() == nil {
		if s.Send(&v1.CarryDown{Frame: &v1.CarryDown_Cdp{Cdp: &v1.Piece{Data: data, More: true}}}) != nil {
			break
		}
		f.sent.Add(piece)
	}
	return nil
}

// With every stream that the limits allow full in both directions, and nobody reading any of them, a Connect still gets
// its frames through at once, and its end too. Without the connection's window larger than all streams together, HTTP/2
// would hold the frames of Connect back behind unread data, and renewals would stop (38 Streams).
func TestFullStreamsDontStopControl(t *testing.T) {
	gw := &filling{ended: make(chan struct{})}
	mux := http.NewServeMux()
	mux.Handle(browserhostv1connect.NewLinkHandler(gw))
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/kelso", func(w http.ResponseWriter, _ *http.Request) { // the gateway's identity vouches for its TLS key
		origin, _ := gatewayid.CanonicalOrigin(srv.URL)
		spki := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
		now := uint64(time.Now().Unix())
		b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(identity), gatewayid.Binding{V: 1, Origin: origin,
			SPKI: [][]byte{spki[:]}, Iat: now - 60, Exp: now + 3600})
		if err != nil {
			http.Error(w, "binding", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(gatewayid.Discovery{IdentityPub: identity.Public().(ed25519.PublicKey), TLSBinding: b}.Encode()) //nolint:forcetypeassert // Ed25519
	})
	srv = httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.Config.HTTP2 = receiving(defaults)
	srv.StartTLS()
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	// The worker's own link: its windows, and the check of the gateway's identity on the connection.
	dialer := &gatewaydial.Gateway{URL: srv.URL, GID: gatewayid.GID(identity.Public().(ed25519.PublicKey)), RootCAs: roots, //nolint:forcetypeassert // Ed25519
		HTTP2: receiving(defaults)}
	client := browserhostv1connect.NewLinkClient(&http.Client{Transport: &gatewaydial.Transport{Gateway: dialer}}, srv.URL)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	control := client.Connect(ctx)
	context.AfterFunc(ctx, func() { _ = control.CloseRequest() }) // as the host does: a cancel alone isn't sent
	ask := func() error {
		done := make(chan error, 1)
		go func() {
			err := control.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{}}})
			if err == nil {
				_, err = control.Receive()
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			return errors.New("no answer within 2 seconds")
		}
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}

	var up atomic.Int64
	data := random()
	for range streams {
		s := client.Carry(ctx)
		go func() {
			for s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Cdp{Cdp: &v1.Piece{Data: data, More: true}}}) == nil {
				up.Add(piece)
			}
		}()
	}
	// Wait until nothing moves any more. With the windows right, each side has then sent nearly a window on every stream,
	// and the rest of its last piece waits.
	for last, end := int64(-1), time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		now := up.Load() + gw.sent.Load()
		if now == last {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the streams never stopped: %d up, %d down", up.Load(), gw.sent.Load())
		}
		last = now
	}
	for range 5 {
		if err := ask(); err != nil {
			t.Fatalf("with full streams: %v", err)
		}
		time.Sleep(time.Second)
	}
	if full := int64(streams * (window - 2*piece)); up.Load() < full || gw.sent.Load() < full {
		t.Errorf("the streams weren't full: %d up, %d down", up.Load(), gw.sent.Load())
	}
	cancel()
	select {
	case <-gw.ended:
	case <-time.After(2 * time.Second):
		t.Error("the end of Connect didn't arrive")
	}
}

func random() []byte {
	b := make([]byte, piece)
	_, _ = rand.Read(b)
	return b
}
