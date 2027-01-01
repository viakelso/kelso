package browsers

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/clock"
)

// An old connection that ends while a new one replaces it leaves the new one alone.
func TestCleaningUpLeavesTheReplacement(t *testing.T) {
	const rounds = 300_000
	l := &line{pending: map[uint64]*question{}}
	old := &conn{end: func() {}}
	// Both sides spin on the round, so that they reach the lock in the same moment.
	var round, cleaned atomic.Int64
	go func() {
		for i := int64(1); i <= rounds; i++ {
			for round.Load() < i {
				runtime.Gosched()
			}
			l.gone(old)
			cleaned.Store(i)
		}
	}()
	forgotten := 0
	for i := int64(1); i <= rounds; i++ {
		c := &conn{end: func() {}}
		l.replace(old)
		round.Store(i)
		for range i % 64 { // now a little earlier, now a little later
			_ = round.Load()
		}
		l.replace(c)
		for cleaned.Load() < i {
			runtime.Gosched()
		}
		if !l.is(c) {
			forgotten++
		}
	}
	if forgotten > 0 {
		t.Errorf("the new connection was forgotten in %d of %d rounds", forgotten, rounds)
	}
}

type hostStream = connect.BidiStreamForClient[v1.HostFrame, v1.GatewayFrame]

// dial connects to s as the host that has the profile's current state.
func (w *world) dial(ctx context.Context, s *Service, con string) *hostStream {
	w.Helper()
	url, client := w.serveOne(s)
	st := browserhostv1connect.NewLinkClient(client, url).Connect(ctx)
	p := w.wanted(con)
	hello := &v1.Hello{Profiles: []*v1.ProfileState{{ProfileId: con, Number: uint64(p.Number), SessionId: deref(p.SessionID)}}}
	if err := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: hello}}); err != nil {
		w.Fatal(err)
	}
	if f, err := st.Receive(); err != nil || f.GetSettings() == nil {
		w.Fatalf("connected: %v, %v", f, err)
	}
	if f, err := st.Receive(); err != nil || f.GetWant() == nil {
		w.Fatalf("connected: %v, %v", f, err)
	}
	return st
}

// Of two gateways on one database, the one with the host's older connection takes nothing from it any more.
func TestAConnectionIsReplacedOnAnotherGateway(t *testing.T) {
	held := func(w *world, con string) *v1.Held {
		return &v1.Held{ProfileId: con, Number: uint64(w.wanted(con).Number)}
	}
	for name, frame := range map[string]func(w *world, con, id string) *v1.HostFrame{
		"the browser is gone": func(w *world, con, _ string) *v1.HostFrame {
			return &v1.HostFrame{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: con, Number: held(w, con).GetNumber(), Failure: v1.Failure_FAILURE_GONE}}}
		},
		"a renewal": func(w *world, con, _ string) *v1.HostFrame {
			return &v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: 1, Idle: durationpb.New(0), Subject: &v1.Renew_Profile{Profile: held(w, con)}}}}
		},
		"an event": func(_ *world, con, id string) *v1.HostFrame {
			return &v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{{Sequence: 1, ProfileId: con, SessionId: id, Event: &v1.Event_AgentConnected{AgentConnected: &v1.AgentConnected{}}}}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			id := w.ran(w.agent(w.owner.ID), con)
			second, err := New(w.cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
			defer cancel()
			old, c := w.dial(ctx, w.s(), con), w.dial(ctx, second, con)
			before, events := w.wanted(con), w.count("browser_sessions")
			w.clock.Advance(Lease / 4)
			if err := old.Send(frame(w, con, id)); err != nil {
				t.Fatal(err)
			}
			ended := make(chan error, 1)
			go func() { _, err := old.Receive(); ended <- err }()
			select {
			case err := <-ended:
				if err == nil {
					t.Error("the older connection is answered")
				}
			case <-time.After(5 * time.Second):
				t.Error("the older connection goes on")
			}
			after, b := w.wanted(con), w.row(id)
			if b.State != stateReady || b.ActiveAt != nil || after.Number != before.Number || !after.LeaseEnd.Equal(*before.LeaseEnd) || w.count("browser_sessions") != events {
				t.Errorf("%+v, before %+v, after %+v", b, before, after)
			}
			if t.Failed() {
				return // the older one has used the frame up
			}
			if err := c.Send(frame(w, con, id)); err != nil {
				t.Fatal(err)
			}
			if f, err := c.Receive(); err != nil {
				t.Errorf("the newer connection ended: %v, %v", f, err)
			}
		})
	}
}

// The token of a connection that was replaced on another gateway isn't handed out: that host may be another process.
func TestTokenOfAReplacedConnection(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	second, err := New(w.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	old := w.dial(ctx, w.s(), con)
	got := make(chan error, 1)
	go func() { _, err := w.s().Token(w.ctx, p, id); got <- err }()
	f, err := old.Receive()
	if err != nil || f.GetToken() == nil {
		t.Fatalf("%v, %v", f, err)
	}
	w.dial(ctx, second, con)
	if err := old.Send(&v1.HostFrame{Frame: &v1.HostFrame_Token{Token: &v1.TokenResult{RequestId: f.GetToken().GetRequestId(),
		Result: &v1.TokenResult_Token{Token: "old"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err == nil {
		t.Error("handed out")
	}
}

// A host that the hub refuses hears why, so a withdrawn one stops asking; renewal is the hub's, and refused without it.
func TestTheHubDecidesWhoIsAHost(t *testing.T) {
	w := newWorld(t, clock.NewFake(time.Now()))
	withdrawn := connect.NewError(connect.CodePermissionDenied, errors.New("browser host withdrawn"))
	w.cfg.Host = func(context.Context) (string, error) { return "", withdrawn }
	w.restart()
	url, client := w.serve()
	st := browserhostv1connect.NewLinkClient(client, url).Connect(w.ctx)
	_ = st.CloseRequest()
	if _, err := st.Receive(); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "withdrawn") {
		t.Errorf("a withdrawn host: %v", err)
	}
	renew := browserhostv1connect.NewLinkClient(client, url).RenewCertificate
	if _, err := renew(w.ctx, connect.NewRequest(&v1.RenewCertificateRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("a renewal without the hub: %v", err)
	}
	w.cfg.Renew = func(context.Context, *connect.Request[v1.RenewCertificateRequest]) (*connect.Response[v1.RenewCertificateResult], error) {
		return connect.NewResponse(&v1.RenewCertificateResult{Certificate: []byte("new")}), nil
	}
	w.restart()
	if r, err := renew(w.ctx, connect.NewRequest(&v1.RenewCertificateRequest{})); err != nil || string(r.Msg.GetCertificate()) != "new" {
		t.Errorf("a renewal: %v, %v", r, err)
	}
}
