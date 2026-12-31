package tunnelhub_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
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

// receive returns the next frame of s, or how s ended. It fails when neither comes within ten seconds, and says that it
// waited for what.
func receive(t testing.TB, s stream, what string) (*brokerv1.GatewayFrame, error) {
	t.Helper()
	type res struct {
		f   *brokerv1.GatewayFrame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := s.Receive()
		ch <- res{f, err}
	}()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-time.After(10 * time.Second):
		t.Fatalf("waited 10s for %s", what)
		return nil, nil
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

// sayHello sends h on s. The hub may refuse the certificate before the Hello is written. Send then fails with io.EOF, and
// the reason comes with the next Receive: the test that expects a refusal, or a Welcome, reads it there.
func sayHello(t testing.TB, s stream, h *brokerv1.Hello) {
	t.Helper()
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: h}}); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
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
	sayHello(w.t, s, &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8})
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

// expiryTimer is a timer the hub asked for. It fires when the test resets it, not after the time the hub gave.
type expiryTimer struct {
	after time.Duration
	*time.Timer
}

// A session ends when the broker's certificate expires. If the broker renewed it meanwhile, the session goes on until
// the renewed one expires.
func TestSessionEndsWithTheCertificate(t *testing.T) {
	for name, renewed := range map[string]bool{"not renewed": false, "renewed": true} {
		t.Run(name, func(t *testing.T) {
			clock := &movable{}
			timers := make(chan expiryTimer, 4)
			w := newWorld(t, func(c *tunnelhub.Config) {
				c.Clock = clock
				c.SetExpiryTimer(func(d time.Duration) *time.Timer {
					e := expiryTimer{d, time.NewTimer(24 * time.Hour)}
					timers <- e
					return e.Timer
				})
			})
			// expire waits until the hub times the end of the certificate, checks that time, and lets the end come. The hub
			// asked for the timer after since.
			expire := func(der []byte, since time.Time) {
				t.Helper()
				leaf, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				// The hub's record has the fraction of a second that the certificate leaves out.
				end := leaf.NotAfter.Add(time.Second)
				select {
				case e := <-timers:
					if least, most := leaf.NotAfter.Sub(clock.Now()), end.Sub(since); e.after < least || e.after > most {
						t.Fatalf("the session looks at its certificate after %v, want %v to %v", e.after, least, most)
					}
					clock.add(end.Sub(clock.Now()))
					e.Reset(0)
				case <-time.After(10 * time.Second):
					t.Fatal("the session doesn't wait for its certificate's end")
				}
			}
			b := newBroker(t)
			w.join(b)
			since := clock.Now()
			s := w.session(b)
			last := b.cert
			if renewed {
				clock.add(tunnelhub.CertLife / 2)
				res, err := w.client(b.tlsCert()).RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{
					Csr: b.csr(t)}))
				if err != nil {
					t.Fatal(err)
				}
				last = res.Msg.GetCertificate()
				first := since
				since = clock.Now()
				expire(b.cert, first)
			}
			// After a renewal, only a session that goes on times another end.
			expire(last, since)
			if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated ||
				!strings.Contains(err.Error(), "client certificate expired") {
				t.Fatalf("ended with %v", err)
			}
			w.gone()
		})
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
	sayHello(t, s, &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8,
		FileProtocol: grant.UploadProtocol})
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

// The jobs that wait for a workspace's broker hear when one connects and when it goes.
func TestPresenceIsTold(t *testing.T) {
	told := make(chan core.WorkspaceID, 8)
	w := newWorld(t, func(c *tunnelhub.Config) { c.Presence = func(wsp core.WorkspaceID) { told <- wsp } })
	b := newBroker(t)
	w.join(b)
	next := func(when string) {
		t.Helper()
		select {
		case wsp := <-told:
			if wsp != w.wsp {
				t.Fatalf("%s: told %s", when, wsp)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: not told", when)
		}
	}
	s := w.session(b)
	next("connected")
	if len(told) != 0 {
		t.Fatal("told that it went while it is there")
	}
	_ = s.CloseRequest()
	_ = s.CloseResponse()
	next("gone")
}
