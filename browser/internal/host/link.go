package host

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"sync"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/deadline"
)

const (
	backlog = 1024 // frames that wait for a gateway that takes nothing. After that the connection ends
	batch   = 100  // events in one frame

	soonest = time.Second
	latest  = 30 * time.Second
)

// conn is one connection to the gateway. What was asked on it is forgotten with it.
type conn struct {
	out  chan *v1.HostFrame
	end  context.CancelFunc
	seen uint64 // the highest request; the turn guards it
	// waits: no question since then has got an answer. h.mu guards both.
	waits bool
	since time.Duration

	lease   time.Duration   // of its Settings; 0: none yet. h.mu guards it
	ctx     context.Context // ends with the connection, and its streams with it
	carry   carrier         // nil: no streams on this connection
	stream  uint64          // the highest stream id of an Open. h.mu guards it and streams
	streams int             // open now
}

// Connect keeps the host connected until ctx ends or the host is closed. It returns memory.ErrStuck when only a new process
// can go on. The HTTP client of c must send pings: a connection that died without a word is otherwise noticed only when no
// question about a lease gets an answer, and never while nothing runs.
func (h *Host) Connect(ctx context.Context, c browserhostv1connect.LinkClient) error {
	return h.connect(ctx, c, soonest, latest)
}

func (h *Host) connect(ctx context.Context, c browserhostv1connect.LinkClient, soonest, latest time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(h.stuck, cancel)()
	wait := soonest
	for ctx.Err() == nil && h.ctx.Err() == nil {
		began := h.cfg.Now()
		err := h.once(ctx, c)
		h.cfg.Log.Info("the connection to the gateway ended", "error", err)
		if h.cfg.Now()-began > latest {
			wait = soonest
		}
		spread, _ := rand.Int(rand.Reader, big.NewInt(int64(wait/2)+1)) // so that not all hosts come at once. It can't fail
		select {
		case <-ctx.Done():
		case <-h.ctx.Done():
		case <-time.After(wait/2 + time.Duration(spread.Int64())):
		}
		wait = min(2*wait, latest)
	}
	return context.Cause(h.stuck)
}

// once is one connection, from its Hello to its end.
func (h *Host) once(ctx context.Context, client browserhostv1connect.LinkClient) error {
	ctx, cancel := context.WithCancel(ctx)
	var sending sync.WaitGroup
	defer sending.Wait()
	defer cancel()
	s := client.Connect(ctx)
	// Without this, a cancelled connection goes on waiting for the other side.
	context.AfterFunc(ctx, func() { _ = s.CloseRequest() })
	c := h.attach(cancel)
	if c != nil {
		c.ctx, c.carry = ctx, client.Carry
	}
	defer func() {
		h.mu.Lock()
		h.drop(c)
		h.mu.Unlock()
	}()
	if c == nil {
		return context.Canceled
	}
	sending.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case f := <-c.out:
				if s.Send(f) != nil {
					cancel()
					return
				}
			}
		}
	})
	for {
		f, err := s.Receive()
		if err != nil {
			return err
		}
		if err := h.handle(c, f); err != nil {
			return err
		}
	}
}

// attach makes c the host's connection. Its first frame says what the host has at this moment, and everything after that
// follows it. It returns nil once the host is closed.
func (h *Host) attach(end context.CancelFunc) *conn {
	h.turn.Lock()
	defer h.turn.Unlock()
	h.order.Lock()
	defer h.order.Unlock()
	events := h.cfg.Memory.Events()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ctx.Err() != nil {
		return nil
	}
	h.drop(h.conn)
	h.conn = &conn{out: make(chan *v1.HostFrame, backlog), end: end}
	hello := &v1.Hello{Version: h.cfg.Version, FreeSlots: uint32(max(h.cfg.Slots-h.running(), 0)), Limits: h.cfg.Limits} //nolint:gosec // a small number
	for id, p := range h.profiles {
		st := &v1.ProfileState{ProfileId: id, Number: p.want.GetNumber(), Presence: presence(p)}
		// Also one that starts, or that isn't gone yet: without it the gateway would take the session for ended while its
		// browser can still come.
		for _, r := range []*run{p.next, p.run} {
			if r != nil {
				st.SessionId = r.session
			}
		}
		hello.Profiles = append(hello.Profiles, st)
	}
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: hello}})
	h.held = nil // the gateway says all of it again
	h.report(events...)
	for _, p := range h.profiles {
		h.ask(p)
	}
	return h.conn
}

// presence is what the gateway may conclude about a profile's browser. NONE only when no run is left: a run is dropped
// after the backend has said that its browser is gone, and the backend has ended those of an earlier process. One that
// has to end is UNSURE until then, or the gateway would free the profile while the old browser still writes to it. The
// caller holds h.mu.
func presence(p *profile) v1.Presence {
	switch {
	case p.run != nil && p.run.over:
		return v1.Presence_PRESENCE_UNSURE
	case p.run != nil || p.next != nil:
		return v1.Presence_PRESENCE_RUNNING
	default:
		return v1.Presence_PRESENCE_NONE
	}
}

// drop ends a connection. Its streams end with it, and once it returns nothing of them passes to the browser any more:
// a command that was on its way can't arrive after whatever comes on the next connection. The caller holds h.mu.
func (h *Host) drop(c *conn) {
	if c == nil {
		return
	}
	for _, p := range h.profiles {
		for _, r := range []*run{p.run, p.next} {
			if r == nil {
				continue
			}
			for st := range r.streams {
				if st.conn == c {
					st.close(v1.Closed_REASON_ENDED)
				}
			}
		}
	}
	c.end()
	if h.conn == c {
		h.conn = nil
		for _, p := range h.profiles {
			if p.run != nil {
				p.run.questions = nil // answers to them may still come, on a later connection
			}
		}
		for _, v := range h.viewers {
			v.questions = nil
			if v.waits != nil && v.waits.c == c {
				h.unwait(v) // the gateway gives it up
			}
		}
	}
}

// say sends a frame, in the order of the calls, without waiting for anything. The caller holds h.mu.
func (h *Host) say(f *v1.HostFrame) {
	if h.conn == nil {
		return // the gateway asks again after the next Hello
	}
	select {
	case h.conn.out <- f:
	default:
		h.cfg.Log.Warn("the gateway takes nothing, so the connection ends")
		h.drop(h.conn)
	}
}

// handle does what a frame says. After an error the connection has to end, so that the gateway says it again.
func (h *Host) handle(c *conn, f *v1.GatewayFrame) error {
	h.turn.Lock()
	defer h.turn.Unlock()
	h.mu.Lock()
	old := h.conn != c
	h.mu.Unlock()
	if old {
		return context.Canceled
	}
	switch f := f.GetFrame().(type) {
	case *v1.GatewayFrame_Want:
		return h.want(f.Want)
	case *v1.GatewayFrame_Renewed:
		h.renewed(f.Renewed)
	case *v1.GatewayFrame_Token:
		if c.first(f.Token.GetRequestId()) {
			h.token(f.Token)
		}
	case *v1.GatewayFrame_View:
		if c.first(f.View.GetRequestId()) { // nobody can watch yet
			h.mu.Lock()
			defer h.mu.Unlock()
			h.say(&v1.HostFrame{Frame: &v1.HostFrame_View{View: &v1.ViewResult{RequestId: f.View.GetRequestId(),
				Result: &v1.ViewResult_Failure{Failure: v1.Failure_FAILURE_UNKNOWN}}}})
		}
	case *v1.GatewayFrame_EndView:
		h.endView(f.EndView.GetViewerId())
	case *v1.GatewayFrame_EventsStored:
		return h.confirmed(f.EventsStored.GetSequence())
	case *v1.GatewayFrame_Open:
		h.open(c, f.Open)
	case *v1.GatewayFrame_Settings:
		return h.settings(c, f.Settings)
	case *v1.GatewayFrame_DeleteProfiles:
		if c.first(f.DeleteProfiles.GetRequestId()) {
			h.work.Go(func() { h.deleteProfiles(c, f.DeleteProfiles) })
		}
	}
	return nil
}

// first reports whether a request is new. A repeated one would replace the token that was just handed out.
func (c *conn) first(request uint64) bool {
	if request <= c.seen {
		return false
	}
	c.seen = request
	return true
}

// settings takes the gateway's lease and limits. Outside their bounds the host can't keep to them, so the connection ends.
func (h *Host) settings(c *conn, s *v1.Settings) error {
	lease := deadline.Default
	if s.GetLease() != nil {
		if !s.GetLease().IsValid() {
			return errors.New("host: the gateway names a lease that isn't one")
		}
		lease = s.GetLease().AsDuration()
	}
	if err := errors.Join(checkLease(lease), CheckLimits(s.GetLimits())); err != nil {
		h.cfg.Log.Error("the gateway's settings can't be kept", "error", err)
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	c.lease, h.limits = lease, s.GetLimits()
	return nil
}
