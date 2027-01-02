package browsers

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/api/problem"
)

// remote is a browser host on a real connection: what it says, and what it hears in its order.
type remote struct {
	*world
	con    string
	client browserhostv1connect.LinkClient
	conn   *hostStream
	heard  chan *v1.GatewayFrame // closed with the connection
}

type carried = connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown]

// remote connects as the host, with a browser of con running.
func (w *world) remote(con string, l *v1.Limits) *remote {
	w.Helper()
	url, client := w.serve()
	r := &remote{world: w, con: con, client: browserhostv1connect.NewLinkClient(client, url)}
	r.connect(l)
	if f := r.hear(); f.GetSettings().GetLease().AsDuration() != Lease || f.GetSettings().GetLimits().GetStreams() != maxStreams {
		w.Fatalf("first: %v, want the settings", f)
	}
	if f := r.hear(); f.GetWant() == nil {
		w.Fatalf("second: %v, want what is wanted", f)
	}
	return r
}

func (r *remote) connect(l *v1.Limits) {
	r.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	r.Cleanup(cancel)
	r.conn, r.heard = r.client.Connect(ctx), make(chan *v1.GatewayFrame, 64)
	p := r.wanted(r.con)
	r.say(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{Limits: l,
		Profiles: []*v1.ProfileState{{ProfileId: r.con, Number: uint64(p.Number), SessionId: deref(p.SessionID)}}}}})
	go func(conn *hostStream, heard chan<- *v1.GatewayFrame) {
		defer close(heard)
		for {
			f, err := conn.Receive()
			if err != nil {
				return
			}
			heard <- f
		}
	}(r.conn, r.heard)
}

func (r *remote) say(f *v1.HostFrame) {
	r.Helper()
	if err := r.conn.Send(f); err != nil {
		r.Fatal(err)
	}
}

// hear is the next frame, nil once the connection has ended.
func (r *remote) hear() *v1.GatewayFrame {
	r.Helper()
	select {
	case f := <-r.heard:
		return f
	case <-time.After(10 * time.Second):
		r.Fatal("the gateway says nothing")
		return nil
	}
}

type opened struct {
	st  *Stream
	err error
}

// ask opens a stream at the profile's present number, and returns the Open that the host got.
func (r *remote) ask(ctx context.Context) (*v1.Open, <-chan opened) {
	r.Helper()
	got := make(chan opened, 1)
	number := uint64(r.wanted(r.con).Number)
	go func() {
		st, err := r.s().line(r.host).open(ctx, &v1.Open{Kind: v1.Open_KIND_CDP, Profile: &v1.Held{ProfileId: r.con, Number: number}})
		got <- opened{st, err}
	}()
	o := r.hear().GetOpen()
	if o.GetProfile().GetProfileId() != r.con || o.GetProfile().GetNumber() != number || o.GetKind() != v1.Open_KIND_CDP || len(o.GetLink()) != 16 {
		r.Fatalf("the host got %v", o)
	}
	return o, got
}

func (r *remote) attach(id uint64, link []byte) *carried {
	r.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Minute) // no test hangs on a stream that should have ended
	r.Cleanup(cancel)
	c := r.client.Carry(ctx)
	if err := c.Send(&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{StreamId: id, Link: link}}}); err != nil {
		r.Fatal(err)
	}
	return c
}

// stream opens one from both sides.
func (r *remote) stream() (*Stream, *carried) {
	r.Helper()
	o, got := r.ask(r.ctx)
	c := r.attach(o.GetStreamId(), o.GetLink())
	x := <-got
	if x.err != nil {
		r.Fatal(x.err)
	}
	return x.st, c
}

// closed is why the gateway ended a stream. It waits for the end.
func (r *remote) closed(c *carried) (why v1.Closed_Reason) {
	r.Helper()
	end := make(chan struct{})
	go func() {
		defer close(end)
		for {
			f, err := c.Receive()
			if err != nil {
				return
			}
			if f.GetClosed() != nil {
				why = f.GetClosed().GetReason()
			}
		}
	}()
	select {
	case <-end:
	case <-time.After(10 * time.Second):
		r.Error("the stream goes on")
	}
	return why
}

func up(data []byte, more bool) *v1.CarryUp {
	return &v1.CarryUp{Frame: &v1.CarryUp_Cdp{Cdp: &v1.Piece{Data: data, More: more}}}
}

func down(data []byte) *v1.CarryDown {
	return &v1.CarryDown{Frame: &v1.CarryDown_Cdp{Cdp: &v1.Piece{Data: data}}}
}

func browsing(t *testing.T) (w *world, con, session string) {
	w = testWorld(t)
	con = w.profile("shop")
	return w, con, w.ran(w.agent(w.owner.ID), con)
}

// Only the host's answer to an Open that waits on its present connection becomes a stream, and only once. Whoever else
// has a certificate of a host must not get what an agent does.
func TestAttachIsChecked(t *testing.T) {
	w, con, _ := browsing(t)
	r := w.remote(con, nil)
	no := func(what string, id uint64, link []byte) {
		t.Helper()
		answer := make(chan error, 1)
		c := r.attach(id, link)
		go func() { _, err := c.Receive(); answer <- err }()
		select {
		case err := <-answer:
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: taken", what)
		}
	}
	o, got := r.ask(t.Context())
	no("another link", o.GetStreamId(), make([]byte, 16))
	no("no link", o.GetStreamId(), nil)
	no("a stream nobody opened", o.GetStreamId()+1, o.GetLink())
	c := r.client.Carry(t.Context())
	if err := c.Send(up([]byte("x"), false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Receive(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("no Attach at all: %v", err)
	}
	c = r.attach(o.GetStreamId(), o.GetLink())
	x := <-got
	if x.err != nil {
		t.Fatal(x.err)
	}
	no("a second time", o.GetStreamId(), o.GetLink())
	if err := c.Send(up([]byte("from the browser"), true)); err != nil {
		t.Fatal(err)
	}
	if f, err := x.st.Receive(); err != nil || string(f.GetCdp().GetData()) != "from the browser" || !f.GetCdp().GetMore() {
		t.Errorf("the gateway got %v, %v", f, err)
	}
	if err := x.st.Send(down([]byte("from the agent"))); err != nil {
		t.Fatal(err)
	}
	if f, err := c.Receive(); err != nil || string(f.GetCdp().GetData()) != "from the agent" {
		t.Errorf("the host got %v, %v", f, err)
	}
	x.st.Close(v1.Closed_REASON_ENDED)
	if why := r.closed(c); why != v1.Closed_REASON_ENDED {
		t.Errorf("closed because of %v", why)
	}

	late, got := r.ask(t.Context())
	r.say(&v1.HostFrame{Frame: &v1.HostFrame_Refused{Refused: &v1.Refused{StreamId: late.GetStreamId(), Reason: v1.Closed_REASON_CONTROL}}})
	x = <-got
	w.refused(x.err, problem.Conflict)
	no("after its refusal", late.GetStreamId(), late.GetLink())

	ctx, cancel := context.WithCancel(t.Context())
	late, got = r.ask(ctx)
	cancel()
	x = <-got
	w.refused(x.err, problem.Transient)
	no("after it was given up", late.GetStreamId(), late.GetLink())

	late, got = r.ask(t.Context())
	r.connect(nil)
	x = <-got
	w.refused(x.err, problem.Transient)
	no("of an earlier connection", late.GetStreamId(), late.GetLink())
}

// A stream ends with what it was opened for, also when the host does nothing about it.
func TestStreamsEndWithAccess(t *testing.T) {
	for name, c := range map[string]struct {
		do  func(r *remote, session string) error
		why v1.Closed_Reason
	}{
		"a person takes over": {func(r *remote, session string) error {
			b := r.row(session)
			return r.s().change(r.ctx, b.ConnectionID, func(p *profile) error { return p.want("vw_1") })
		}, v1.Closed_REASON_NUMBER},
		"the session ends": {func(r *remote, session string) error {
			return r.s().change(r.ctx, r.con, func(p *profile) error { return p.end(p.cur, "closed") })
		}, v1.Closed_REASON_NUMBER},
		"another gateway changed it, and this one hears by the lease": {func(r *remote, _ string) error {
			number := r.wanted(r.con).Number
			r.exec(`UPDATE browser_profiles SET number = number + 1 WHERE connection_id = '%s'`, r.con)
			r.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: 1, Idle: durationpb.New(0),
				Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: r.con, Number: uint64(number)}}}}})
			return nil
		}, v1.Closed_REASON_NUMBER},
		"the host is paused":     {func(r *remote, _ string) error { r.s().cutBelow(r.host, 1<<40); return nil }, v1.Closed_REASON_ENDED},
		"the host connects anew": {func(r *remote, _ string) error { r.connect(nil); return nil }, v1.Closed_REASON_ENDED},
	} {
		t.Run(name, func(t *testing.T) {
			w, con, session := browsing(t)
			r := w.remote(con, nil)
			st, up := r.stream()
			if err := c.do(r, session); err != nil {
				t.Fatal(err)
			}
			if why := r.closed(up); why != c.why {
				t.Errorf("closed because of %v, want %v", why, c.why)
			}
			if err := st.Send(down([]byte("click"))); err == nil {
				t.Error("the agent's message still goes out")
			}
			if f, err := st.Receive(); err == nil {
				t.Errorf("still received: %v", f)
			}
		})
	}
}

// Another gateway on the database ends the session or gives a person control, and the host, which hangs, asks nothing. The
// gateway with the stream finds it out by itself, or the agent would click on in a session that is over.
func TestAnotherGatewayEndsStreams(t *testing.T) {
	end := func(p *profile) error { return p.end(p.cur, "closed") }
	for name, c := range map[string]struct {
		do      func(p *profile) error
		waiting bool // for the host's Attach
	}{
		"the session ends":                   {end, false},
		"a person takes over":                {func(p *profile) error { return p.want("vw_1") }, false},
		"the session ends before the Attach": {end, true},
	} {
		t.Run(name, func(t *testing.T) {
			w, con, _ := browsing(t)
			w.s().recheck = 50 * time.Millisecond
			other, err := New(w.cfg)
			if err != nil {
				t.Fatal(err)
			}
			r := w.remote(con, nil)
			o, got := r.ask(t.Context())
			var x opened
			var host *carried
			if !c.waiting {
				host = r.attach(o.GetStreamId(), o.GetLink())
				if x = <-got; x.err != nil {
					t.Fatal(x.err)
				}
				time.Sleep(10 * w.s().recheck) // as long as nothing has changed, a look ends nothing
				if err := x.st.Send(down([]byte("click"))); err != nil {
					t.Fatal(err)
				}
				if f, err := host.Receive(); err != nil || string(f.GetCdp().GetData()) != "click" {
					t.Fatalf("the host got %v, %v", f, err)
				}
			}
			if err := other.change(r.ctx, con, c.do); err != nil {
				t.Fatal(err)
			}
			if c.waiting {
				w.refused((<-got).err, problem.Conflict)
			} else {
				if why := r.closed(host); why != v1.Closed_REASON_NUMBER {
					t.Errorf("closed because of %v", why)
				}
				if err := x.st.Send(down([]byte("click"))); err == nil {
					t.Error("the agent's message still goes out")
				}
			}
			if f := r.hear(); f.GetWant().GetNumber() != uint64(w.wanted(con).Number) {
				t.Errorf("the host hears %v, want what is wanted now", f)
			}
		})
	}
}

// A question of the host about an earlier number makes the gateway repeat what is wanted. Nothing has changed by that, so the
// agent keeps its browser.
func TestARepeatedStateEndsNoStream(t *testing.T) {
	w, con, _ := browsing(t)
	r := w.remote(con, nil)
	st, host := r.stream()
	number := uint64(r.wanted(con).Number)
	r.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: 1, Idle: durationpb.New(0),
		Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: number - 1}}}}})
	for want := 2; want > 0; want-- { // the refusal and the state, in either order
		if f := r.hear(); f.GetRenewed() == nil && f.GetWant().GetNumber() != number {
			t.Fatalf("the gateway says %v", f)
		}
	}
	if err := st.Send(down([]byte("click"))); err != nil {
		t.Fatal(err)
	}
	if f, err := host.Receive(); err != nil || string(f.GetCdp().GetData()) != "click" {
		t.Errorf("the host got %v, %v", f, err)
	}
}

// What the contract doesn't allow on a stream ends that one alone.
func TestWrongFramesOnAStream(t *testing.T) {
	w, con, _ := browsing(t)
	r := w.remote(con, nil)
	for name, c := range map[string]struct {
		f   *v1.CarryUp
		why v1.Closed_Reason
	}{
		"a picture for an agent":      {&v1.CarryUp{Frame: &v1.CarryUp_Picture{Picture: &v1.Picture{}}}, v1.Closed_REASON_FAULT},
		"a left out key for an agent": {&v1.CarryUp{Frame: &v1.CarryUp_LeftOut{LeftOut: &v1.LeftOut{}}}, v1.Closed_REASON_FAULT},
		"a second Attach":             {&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{}}}, v1.Closed_REASON_FAULT},
		"nothing":                     {&v1.CarryUp{}, v1.Closed_REASON_FAULT},
		"a piece too large":           {up(make([]byte, piece+1), false), v1.Closed_REASON_LIMIT},
	} {
		st, host := r.stream()
		go func() { _ = host.Send(c.f) }() // more than a window holds waits for the gateway to read
		if f, err := st.Receive(); err == nil {
			t.Errorf("%s: received %v", name, f)
		}
		if why := r.closed(host); why != c.why {
			t.Errorf("%s: closed because of %v, want %v", name, why, c.why)
		}
	}
	r.stream() // the connection goes on
}

// The smaller limit of the two sides counts, and a stream that waits for its Attach counts too.
func TestStreamsAreLimited(t *testing.T) {
	w, con, _ := browsing(t)
	r := w.remote(con, &v1.Limits{Streams: 2})
	first, c := r.stream()
	_, got := r.ask(t.Context())
	open := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := r.s().line(r.host).open(ctx, &v1.Open{Kind: v1.Open_KIND_CDP, Profile: &v1.Held{ProfileId: con, Number: uint64(r.wanted(con).Number)}})
		return err
	}
	w.refused(open(), problem.RateLimited)
	first.Close(v1.Closed_REASON_ENDED)
	r.closed(c)
	o, second := r.ask(t.Context()) // its place is free again
	r.attach(o.GetStreamId(), o.GetLink())
	if x := <-second; x.err != nil {
		t.Error(x.err)
	}
	select {
	case x := <-got:
		t.Errorf("the one that waits: %+v", x)
	default:
	}
}

// A host whose limits no HTTP/2 connection can keep is told so and not served: its streams would hold up the control.
func TestImpossibleLimitsEndTheConnection(t *testing.T) {
	w, con, _ := browsing(t)
	url, client := w.serve()
	for name, l := range map[string]*v1.Limits{
		"streams":       {Streams: 257},
		"window":        {StreamWindow: 1 << 10},
		"large window":  {StreamWindow: 16<<20 + 1},
		"reserve":       {Control: 1},
		"large reserve": {Control: 16<<20 + 1},
		"all together":  {Streams: 128, StreamWindow: 16 << 20},
	} {
		st := browserhostv1connect.NewLinkClient(client, url).Connect(t.Context())
		if err := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{Limits: l}}}); err != nil {
			t.Fatal(err)
		}
		if f, err := st.Receive(); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v, %v", name, f, err)
		}
	}
	w.remote(con, &v1.Limits{Streams: 126, StreamWindow: 16 << 20, Control: 16 << 20}) // the most that fits
}

// Every stream is full in both directions and nobody reads any. The lease is renewed all the same, and an end arrives: by
// them kelso takes the browser away from an agent, so no agent may be able to hold them up by not reading.
func TestUnreadStreamsLeaveRoomForControl(t *testing.T) {
	w, con, session := browsing(t)
	r := w.remote(con, nil)
	var sent atomic.Int64
	data := bytes.Repeat([]byte("x"), piece/16) // as easy to compress as can be
	for range maxStreams {
		st, c := r.stream()
		go func() {
			for st.Send(down(data)) == nil {
				sent.Add(1)
			}
		}()
		go func() {
			for c.Send(up(data, false)) == nil {
				sent.Add(1)
			}
		}()
	}
	for last, since := int64(-1), time.Now(); time.Since(since) < time.Second; time.Sleep(20 * time.Millisecond) {
		if n := sent.Load(); n != last {
			last, since = n, time.Now()
		}
	}
	// A compressed stream takes a thousand times as much before its window is full, and as much of the gateway's time.
	if n := sent.Load(); n > 2*maxStreams*(streamWindow/int64(len(data))+2) {
		t.Errorf("%d streams took %d pieces of %d bytes, more than their windows hold", maxStreams, n, len(data))
	}
	number := uint64(w.wanted(con).Number)
	r.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: 7, Idle: durationpb.New(0),
		Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: number}}}}})
	if f := r.hear(); f.GetRenewed().GetLease().AsDuration() != Lease {
		t.Errorf("the renewal: %v", f)
	}
	if err := w.s().change(w.ctx, con, func(p *profile) error { return p.end(p.cur, "closed") }); err != nil {
		t.Fatal(err)
	}
	if f := r.hear(); f.GetWant().GetStopped() == nil || f.GetWant().GetNumber() != number+1 {
		t.Errorf("the end: %v", f)
	}
	w.isOver(session, stateEnding, "closed")
	l, n := w.s().line(w.host), -1
	for begun := time.Now(); n != 0 && time.Since(begun) < 20*time.Second; time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		n = len(l.conn.streams)
		l.mu.Unlock()
	}
	if n != 0 {
		t.Errorf("%d streams are held open by their senders", n)
	}
}
