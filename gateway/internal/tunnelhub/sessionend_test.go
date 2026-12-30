package tunnelhub_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// ends reads s until it ends, and returns how; it fails when the session outlives d.
func ends(t *testing.T, s stream, d time.Duration) error {
	t.Helper()
	ch := make(chan error, 1)
	go func() {
		for {
			if _, err := s.Receive(); err != nil {
				ch <- err
				return
			}
		}
	}()
	select {
	case err := <-ch:
		return err
	case <-time.After(d):
		t.Fatal("the session goes on")
		return nil
	}
}

// eventually waits until ok holds, at most d.
func eventually(t *testing.T, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it didn't happen in time")
		}
	}
}

// gone waits until no broker is connected.
func (w *world) gone() {
	w.t.Helper()
	eventually(w.t, 10*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 0 })
}

// hello opens a Connect stream as b with a receive window of 1 MiB, and sends its Hello without waiting for the
// Welcome.
func (w *world) hello(b *fakeBroker) stream {
	w.t.Helper()
	tr := w.srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 1 << 20}
	present(tr.TLSClientConfig, b.tlsCert())
	s := brokerv1connect.NewTunnelClient(&http.Client{Transport: tr}, w.srv.URL, connect.WithGRPC()).Connect(w.ctx)
	w.t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, MaxInflight: 8}}}); err != nil {
		w.t.Fatal(err)
	}
	return s
}

// A broker revoked, or moved to another group, while its session is being set up doesn't keep the session: the
// Disconnect that goes with the change finds no session yet.
func TestChangeDuringTheHandshakeEndsTheSession(t *testing.T) {
	for name, change := range map[string]func(w *world, q *store.Queries, b *fakeBroker) error{
		"revoked": func(w *world, q *store.Queries, b *fakeBroker) error {
			return q.BrokerRevoke(w.ctx, string(w.wsp), string(b.id))
		},
		"moved": func(w *world, q *store.Queries, b *fakeBroker) error {
			g := ids.New(ids.PrefixBrokerGroup)
			if _, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: g,
				Name: "other", Labels: []byte(`{}`), RequiredAssurance: "none", Now: time.Now()}); err != nil {
				return err
			}
			return q.BrokerMove(w.ctx, g, string(w.wsp), string(b.id))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			b := newBroker(t)
			w.join(b)
			var once sync.Once
			// The approver set is read for the Welcome: after the status check, before the session is registered.
			w.hub.SetApprovers(func(context.Context, core.WorkspaceID) (brokerlocal.ApproverSet, error) {
				once.Do(func() {
					w.q(func(q *store.Queries) error { return change(w, q, b) })
					w.hub.Disconnect(w.wsp, b.id)
				})
				return brokerlocal.ApproverSet{}, nil
			})
			if err := ends(t, w.hello(b), 10*time.Second); connect.CodeOf(err) != connect.CodePermissionDenied &&
				connect.CodeOf(err) != connect.CodeUnavailable {
				t.Fatalf("ended with %v", err)
			}
			w.gone()
		})
	}
}

// A broker that stops reading its stream loses the session once a frame waited SendTimeout, so it can't hold a
// session open that way past its revocation.
func TestBrokerThatStopsReadingLosesTheSession(t *testing.T) {
	w := newWorld(t, func(c *tunnelhub.Config) { c.SendTimeout = 300 * time.Millisecond })
	b := newBroker(t)
	w.join(b)
	s := w.hello(b)
	if _, err := s.Receive(); err != nil { // the Welcome; nothing after it
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 1 })
	body := make([]byte, tunnelwire.DefaultMaxRequest)
	_, _ = rand.Read(body) // frames are compressed: random bytes fill the window
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	res, err := w.hub.Execute(ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
		Exec: &brokerv1.ExecRequest{ExecId: "big", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: "POST", Url: "https://api.github.com/x", BodySize: tunnelwire.DefaultMaxRequest}}},
		Body: body})
	if err != nil || res.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME {
		t.Fatalf("%v %v", res.Result, err)
	}
	w.gone()
}

// SendTimeout bounds one frame, not the session: an idle session lives past it.
func TestSendTimeoutDoesntEndAnIdleSession(t *testing.T) {
	w := newWorld(t, func(c *tunnelhub.Config) { c.SendTimeout = 3 * time.Second })
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	time.Sleep(4 * time.Second) // longer than the timeout, which leaves a loaded machine time for each frame
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_KeysetRequest{KeysetRequest: &brokerv1.KeysetRequest{}}}); err != nil {
		t.Fatal(err)
	}
	if f, err := s.Receive(); err != nil || f.GetKeyset() == nil {
		t.Fatalf("%v %v", f, err)
	}
}

// shiftedClock is the real clock moved by a duration.
type shiftedClock struct {
	mu sync.Mutex
	by time.Duration
}

func (c *shiftedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.by)
}

func (c *shiftedClock) shift(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.by = by
}

// A session ends when the broker's certificate expires, unless the broker renewed it meanwhile.
func TestSessionEndsWithTheCertificate(t *testing.T) {
	for _, renewed := range []bool{false, true} {
		clock := &shiftedClock{}
		w := newWorld(t, func(c *tunnelhub.Config) { c.Clock = clock })
		b := newBroker(t)
		w.join(b)
		leaf, err := x509.ParseCertificate(b.cert)
		if err != nil {
			t.Fatal(err)
		}
		const left = 2 * time.Second
		clock.shift(time.Until(leaf.NotAfter) - left)
		s := w.session(b)
		if renewed {
			if _, err := w.client(b.tlsCert()).RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{
				Csr: b.csr(t)})); err != nil {
				t.Fatal(err)
			}
			time.Sleep(left + time.Second)
			if len(w.hub.Connected(w.wsp)) != 1 {
				t.Fatal("the session of a broker that renewed its certificate ended")
			}
			continue
		}
		if err := ends(t, s, left+10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("ended with %v", err)
		}
		w.gone()
	}
}

// A cancelled upload gives back its share of the session's window of bodies in transit: later large answers fit.
func TestCancelledUploadsReleaseTheWindow(t *testing.T) {
	const maxr = tunnelwire.MinMaxResponse
	w := newWorld(t, func(c *tunnelhub.Config) { c.MaxResponse = maxr })
	b := newBroker(t)
	w.join(b)
	s := w.client(b.tlsCert()).Connect(w.ctx)
	t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, MaxInflight: 8,
		FileProtocol: grant.UploadProtocol}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Receive(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 1 })
	announce := func(id string) *brokerv1.BrokerFrame {
		return &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: id,
			Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 200, BodySize: maxr}}}}
	}
	request := func(id string) core.ExecRequest {
		return core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{ExecId: id,
			Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "POST", Url: "https://api.github.com/x", BodySize: 1}}}}
	}
	// until reads frames until one is ok.
	until := func(ok func(f *brokerv1.GatewayFrame) bool) {
		t.Helper()
		for {
			f, err := s.Receive()
			if err != nil {
				t.Fatal(err)
			}
			if ok(f) {
				return
			}
		}
	}
	for _, id := range []string{"up1", "up2", "up3"} {
		ctx, cancel := context.WithCancel(w.ctx)
		done := make(chan error, 1)
		go func() {
			_, err := w.hub.ExecuteUpload(ctx, request(id), io.LimitReader(zeros{}, 1))
			done <- err
		}()
		until(func(f *brokerv1.GatewayFrame) bool { return f.GetBody().GetLast() })
		if err := s.Send(announce(id)); err != nil {
			t.Fatal(err)
		}
		// A frame the hub answers: it has read the announcement by then.
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_KeysetRequest{KeysetRequest: &brokerv1.KeysetRequest{}}}); err != nil {
			t.Fatal(err)
		}
		until(func(f *brokerv1.GatewayFrame) bool { return f.GetKeyset() != nil })
		cancel()
		if err := <-done; err == nil {
			t.Fatal("the upload was not cancelled")
		}
	}
	type out struct {
		res core.ExecResult
		err error
	}
	done := make(chan out, 1)
	go func() {
		r, err := w.hub.Execute(w.ctx, request("get"))
		done <- out{r, err}
	}()
	until(func(f *brokerv1.GatewayFrame) bool { return f.GetExec().GetExecId() == "get" })
	if err := s.Send(announce("get")); err != nil {
		t.Fatal(err)
	}
	for seq, left := uint32(0), maxr; left > 0; seq++ {
		n := min(left, tunnelhub.ChunkSize)
		left -= n
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: "get", Seq: seq,
			Data: make([]byte, n), Last: left == 0}}}); err != nil {
			t.Fatal(err)
		}
	}
	if o := <-done; o.err != nil || o.res.Result.GetStatus() != brokerv1.ExecResult_OK || len(o.res.Body) != maxr {
		t.Fatalf("a large answer after cancelled uploads: %v %v", o.res.Result, o.err)
	}
}

// zeros is an endless reader.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
