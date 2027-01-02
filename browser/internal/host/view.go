package host

import (
	"bytes"
	"context"
	"errors"
	"image/jpeg"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/screen"
)

const (
	// DefaultViewers is how many viewers a profile may have at once, unless the worker's owner says otherwise.
	DefaultViewers = 3
	// DefaultRate is the most pictures a second for a viewer, unless the worker's owner says otherwise.
	DefaultRate = 5
	// MaxRate is the most pictures a second that the worker's owner may allow.
	MaxRate = 10
	// giveUp is how long the gateway waits for the answer to an Open.
	giveUp = 15 * time.Second
	// tidyEvery is how often what Neko didn't do is asked again.
	tidyEvery = 5 * time.Second
	// maxPending is how many accounts at Neko may wait for their removal: of ended viewers, and of uncertain making. While
	// there are as many, no new viewer is let in and no account is made.
	maxPending = 8
)

// viewer is one person who watches a profile's browser in one session (38 Viewers). It never comes back once it has
// ended. h.mu guards it, except neko.
type viewer struct {
	id, profile, session string
	number               uint64 // of its newest Open
	ended                bool

	until     time.Duration // the end of its lease; 0: none
	granted   time.Duration // the length of the last lease given
	asked     time.Duration
	questions []question // for number, the oldest first
	waits     *waiting   // an Open that waits for its first lease
	stream    *stream    // its stream now; nil: none

	neko    *screen.Viewer // its account at Neko, once one was made for a stream. The run's view.mu guards it
	account bool           // it has an account at Neko: neko isn't nil
}

// waiting is an Open that waits for a viewer's first lease.
type waiting struct {
	c  *conn
	o  *v1.Open
	at time.Duration
}

// view is what a run has at Neko. mu is held while Neko is asked, and orders what is asked.
type view struct {
	mu     sync.Mutex
	keeper *screen.Keeper
	holder *viewer          // the viewer that Neko may have given control to; nil: nobody
	given  *stream          // the holder's stream that control was given for
	stale  []*screen.Viewer // accounts that may be there without a viewer, to be removed
}

// openView answers an Open of a picture: a stream once the viewer has a lease, or a refusal. The caller holds h.mu, and
// has checked that the profile is at the Open's number with its session's browser.
func (h *Host) openView(c *conn, o *v1.Open, p *profile, r *run) v1.Closed_Reason {
	id, number := o.GetViewerId(), o.GetProfile().GetNumber()
	v := h.viewers[id]
	if v != nil {
		h.expire(v)
	}
	switch {
	case id == "":
		return v1.Closed_REASON_FAULT
	case v != nil && (v.ended || v.profile != r.profile || v.session != r.session):
		return v1.Closed_REASON_VIEWER
	case v != nil && number < v.number:
		return v1.Closed_REASON_NUMBER
	case v == nil && (h.watching(r) >= h.viewerLimit() || h.pending(r) >= maxPending):
		return v1.Closed_REASON_LIMIT
	case c.carry == nil || c.streams >= h.streamLimit():
		return v1.Closed_REASON_LIMIT
	}
	if v == nil {
		v = &viewer{id: id, profile: r.profile, session: r.session, number: number}
		h.viewers[id] = v
	}
	if v.waits != nil { // the gateway has given it up, or will
		h.refuse(v.waits.c, v.waits.o.GetStreamId(), v1.Closed_REASON_FAULT)
		v.waits = nil
	}
	rose := number > v.number
	if v.stream != nil { // a viewer has one stream
		why := v1.Closed_REASON_ENDED
		if rose {
			why = v1.Closed_REASON_NUMBER
		}
		v.stream.close(why)
		v.stream = nil
	}
	if rose {
		v.number, v.questions = number, nil // answers for the number before don't count
	}
	now := h.cfg.Now()
	if v.until > now {
		h.show(c, o, p, r, v)
		if rose {
			h.askViewer(v)
		}
		return 0
	}
	v.waits = &waiting{c: c, o: o, at: now}
	h.askViewer(v)
	return 0
}

// expire ends a viewer whose lease is over, before anything else could give it time. The caller holds h.mu.
func (h *Host) expire(v *viewer) {
	if !v.ended && v.until > 0 && h.cfg.Now() >= v.until {
		h.endViewer(v, v1.Closed_REASON_VIEWER)
	}
}

// leased reports whether a viewer still has its lease, and ends it otherwise.
func (h *Host) leased(v *viewer) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expire(v)
	return !v.ended
}

// outdated refuses the Opens of a profile's viewers that wait at a number below this one. The caller holds h.mu.
func (h *Host) outdated(profile string, number uint64) {
	for _, v := range h.viewers {
		if w := v.waits; w != nil && v.profile == profile && v.number < number {
			h.refuse(w.c, w.o.GetStreamId(), v1.Closed_REASON_NUMBER)
			h.unwait(v)
		}
	}
}

// unwait forgets an Open that waits for a viewer's lease. A viewer that never had one is forgotten with it: it may come
// again with a later Open, and doesn't take the place of another meanwhile. The caller holds h.mu.
func (h *Host) unwait(v *viewer) {
	v.waits = nil
	if v.until == 0 && !v.ended && v.stream == nil {
		delete(h.viewers, v.id)
	}
}

// watching counts the viewers of a run's session that haven't ended. The caller holds h.mu.
func (h *Host) watching(r *run) (n int) {
	for _, v := range h.viewers {
		if !v.ended && v.profile == r.profile && v.session == r.session {
			n++
		}
	}
	return n
}

// pending counts the accounts of a run that wait for their removal at Neko. The caller holds h.mu.
func (h *Host) pending(r *run) int {
	n := r.stale
	for _, v := range h.viewers {
		if v.ended && v.account && v.profile == r.profile && v.session == r.session {
			n++
		}
	}
	return n
}

func (h *Host) viewerLimit() int {
	if h.cfg.Viewers > 0 {
		return h.cfg.Viewers
	}
	return DefaultViewers
}

// rate is the pictures a second for an asked rate, within the worker's limit. 0 asks for the limit.
func (h *Host) rate(asked uint32) uint32 {
	limit := uint32(DefaultRate)
	if h.cfg.Rate > 0 {
		limit = min(h.cfg.Rate, MaxRate)
	}
	if asked == 0 {
		return limit
	}
	return min(asked, limit)
}

// refuse answers an Open with Refused, if it came on the present connection. The caller holds h.mu.
func (h *Host) refuse(c *conn, stream uint64, why v1.Closed_Reason) {
	if c == h.conn {
		h.say(&v1.HostFrame{Frame: &v1.HostFrame_Refused{Refused: &v1.Refused{StreamId: stream, Reason: why}}})
	}
}

// show starts a viewer's stream. The caller holds h.mu.
func (h *Host) show(c *conn, o *v1.Open, p *profile, r *run, v *viewer) {
	ctx, end := context.WithCancelCause(c.ctx)
	st := &stream{id: o.GetStreamId(), number: o.GetProfile().GetNumber(), end: end, viewer: v, fence: &cdp.Fence{}, conn: c}
	r.add(st)
	v.stream = st
	c.streams++
	b, link, rate := r.browser, o.GetLink(), h.rate(o.GetRate())
	h.work.Go(func() {
		h.picture(ctx, c.carry, st, link, b, p, r, rate)
		h.mu.Lock()
		delete(r.streams, st)
		c.streams--
		if v.stream == st {
			v.stream = nil
		}
		h.mu.Unlock()
		_ = h.settleView(r, b)
	})
}

// askViewer asks whether a viewer may go on watching, at its number. The caller holds h.mu.
func (h *Host) askViewer(v *viewer) {
	if h.conn == nil || v.ended {
		return
	}
	h.question++
	v.asked = h.cfg.Now()
	if !h.conn.waits {
		h.conn.waits, h.conn.since = true, v.asked
	}
	v.questions = h.forget(v.questions)
	v.questions = append(v.questions[max(len(v.questions)-h.window()+1, 0):], question{h.question, v.asked})
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: h.question,
		Subject: &v1.Renew_ViewerId{ViewerId: v.id}, Number: v.number}}})
}

// viewerRenewed is an answer about a viewer's lease. It reports whether it was one. The caller holds h.mu.
func (h *Host) viewerRenewed(a *v1.RenewResult) bool {
	for _, v := range h.viewers {
		i := slices.IndexFunc(v.questions, func(q question) bool { return q.id == a.GetRequestId() })
		if i < 0 {
			continue
		}
		q, now := v.questions[i], h.cfg.Now()
		v.questions = slices.Delete(v.questions, i, i+1)
		if h.conn != nil {
			h.conn.waits = false
		}
		if h.expire(v); v.ended { // an answer doesn't bring it back, also before the tick has seen its end
			return true
		}
		if q.over(now, h.lease()) || h.profiles[v.profile].want.GetNumber() != v.number { // it counts only while the profile is at it
			return true
		}
		length := a.GetLease().AsDuration()
		if a.GetLease() != nil && (!a.GetLease().IsValid() || length > h.lease()) {
			h.cfg.Log.Error("the gateway gives a viewer a lease that can't be one", "lease", length)
			length = 0
		}
		if length <= 0 {
			h.endViewer(v, v1.Closed_REASON_VIEWER)
			return true
		}
		if until := q.at + length; until > now {
			v.until, v.granted = max(v.until, until), length
		}
		if w := v.waits; w != nil && v.until > now {
			v.waits = nil
			p := h.profiles[v.profile]
			if r := p.run; w.c == h.conn && p.want.GetNumber() == v.number && r != nil && !r.over && r.browser != nil && r.session == v.session {
				h.show(w.c, w.o, p, r, v)
			} else {
				h.refuse(w.c, w.o.GetStreamId(), v1.Closed_REASON_NUMBER)
			}
		}
		return true
	}
	return false
}

// endViewer ends a viewer for good, with its stream and an Open that waits. The caller holds h.mu.
func (h *Host) endViewer(v *viewer, why v1.Closed_Reason) {
	if v.ended {
		return
	}
	v.ended, v.until, v.questions = true, 0, nil
	if w := v.waits; w != nil {
		h.refuse(w.c, w.o.GetStreamId(), why)
		v.waits = nil
	}
	if v.stream != nil {
		v.stream.close(why)
		v.stream = nil
	}
	p := h.profiles[v.profile]
	if r := p.run; r != nil && r.session == v.session && r.browser != nil && !r.over {
		b := r.browser
		h.work.Go(func() { _ = h.settleView(r, b) })
	}
}

// endView is the gateway's EndView.
func (h *Host) endView(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v := h.viewers[id]; v != nil {
		h.endViewer(v, v1.Closed_REASON_VIEWER)
	}
}

// tickViewers ends viewers whose lease or session is over, gives up Opens that wait too long, and asks for leases. The
// caller holds h.mu.
func (h *Host) tickViewers(now time.Duration) {
	for id, v := range h.viewers {
		r := h.profiles[v.profile].run
		if v.ended {
			// Forgotten once its session's browser is gone, and Neko with it. The gateway never uses a viewer's id again
			// (38 Streams), which also holds after a restart of the worker.
			if r == nil || r.session != v.session {
				delete(h.viewers, id)
			}
			continue
		}
		switch {
		case r == nil || r.over || r.session != v.session:
			h.endViewer(v, v1.Closed_REASON_ENDED)
		case v.waits != nil && now-v.waits.at >= giveUp: // the gateway has given it up
			h.refuse(v.waits.c, v.waits.o.GetStreamId(), v1.Closed_REASON_VIEWER)
			h.unwait(v)
		case v.until > 0 && now >= v.until:
			h.endViewer(v, v1.Closed_REASON_VIEWER)
		case v.until > 0 && now-v.asked >= h.every(v.granted):
			h.askViewer(v)
		}
	}
}

// settleView brings Neko to what the gateway wants: control for the viewer that has it at the present number and a
// stream for it, for nobody otherwise; and no account for a viewer that has ended. Control moves only through Neko's
// reset, which lets go of held keys; if Neko doesn't reset, the account that may have control is removed. It returns an
// error while Neko may give control to somebody the gateway doesn't. What isn't done is tried again on a tick.
func (h *Host) settleView(r *run, b backend.Browser) error {
	r.view.mu.Lock()
	defer r.view.mu.Unlock()
	h.mu.Lock()
	if r.over || h.profiles[r.profile].run != r { // Neko ends with the browser
		h.mu.Unlock()
		return nil
	}
	var gone []*viewer
	var give *viewer
	for _, v := range h.viewers {
		switch {
		case v.profile != r.profile || v.session != r.session:
		case v.ended && v.neko != nil:
			gone = append(gone, v)
		case v.stream != nil && v.stream.connected && v.neko != nil && h.controls(v, v.stream):
			give = v
		}
	}
	var giveSt *stream
	if give != nil {
		giveSt = give.stream
	}
	h.control(r, give) // before it is given: a hand-over waits for Neko from now on
	r.untidy, r.tidied = true, h.cfg.Now()
	h.mu.Unlock()
	tidy, ok := false, true
	defer func() {
		h.mu.Lock()
		h.control(r, nil)
		r.untidy = !tidy
		h.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
	defer cancel()
	k, err := h.keeper(r, b)
	if err != nil {
		return err
	}
	// Also when only the stream changes: a key that the old one held down is let go.
	if hv := r.view.holder; hv != nil && (hv != give || r.view.given != giveSt) {
		if err := k.Reset(ctx); err != nil {
			h.cfg.Log.Warn("Neko doesn't take control back, so the account that has it is removed", "error", err)
			if err := h.remove(ctx, k, r, hv); err != nil {
				return err
			}
		}
		r.view.holder, r.view.given = nil, nil
		h.mu.Lock()
		h.control(r, give)
		h.mu.Unlock()
	}
	// Given anew for each new stream: Neko takes control away a few seconds after a viewer's WebSocket ends, and the
	// stream before had another one.
	if give != nil && (r.view.holder != give || r.view.given != giveSt) {
		r.view.holder, r.view.given = give, giveSt // also if the answer is lost
		if err := k.Give(ctx, give.neko); err != nil {
			h.cfg.Log.Warn("Neko doesn't give control", "error", err)
			r.view.given, ok = nil, false // asked again on the next tick
		}
	}
	for _, v := range gone {
		if err := h.remove(ctx, k, r, v); err != nil {
			h.cfg.Log.Warn("Neko doesn't remove a viewer", "error", err)
			ok = false
		}
	}
	stale := r.view.stale[:0]
	for _, a := range r.view.stale {
		if err := k.Remove(ctx, a); err != nil {
			h.cfg.Log.Warn("Neko doesn't remove a viewer", "error", err)
			stale = append(stale, a)
		}
	}
	r.view.stale = stale
	h.mu.Lock()
	r.stale = len(stale)
	h.mu.Unlock()
	tidy = ok && len(stale) == 0
	return nil
}

// remove removes a viewer's account at Neko, which ends its WebSocket and control with it. The stream that used it ends.
// The caller holds r.view.mu.
func (h *Host) remove(ctx context.Context, k *screen.Keeper, r *run, v *viewer) error {
	if v.neko == nil { // removed already, as the one that had control
		return nil
	}
	v.neko.Close()
	if err := k.Remove(ctx, v.neko); err != nil {
		return err
	}
	v.neko = nil
	if r.view.holder == v {
		r.view.holder, r.view.given = nil, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	v.account = false
	if v.stream != nil {
		v.stream.close(v1.Closed_REASON_ENDED)
		v.stream = nil
	}
	return nil
}

// control notes, for a hand-over, whom Neko may give control to: the holder, and give. The caller holds h.mu and
// r.view.mu.
func (h *Host) control(r *run, give *viewer) {
	r.control = r.control[:0]
	for _, v := range []*viewer{r.view.holder, give} {
		if v != nil {
			r.control = append(r.control, v.id)
		}
	}
}

// settled reports whether Neko can give control to nobody else than the viewer that a wanted state gives it to. The
// caller holds h.mu.
func (r *run) settled(w *v1.Want) bool {
	return !slices.ContainsFunc(r.control, func(id string) bool { return id != w.GetRunning().GetViewerId() })
}

// controls reports whether a viewer may type on a stream now. The caller holds h.mu.
func (h *Host) controls(v *viewer, st *stream) bool {
	p := h.profiles[v.profile]
	return !v.ended && v.stream == st && h.cfg.Now() < v.until && p.want.GetNumber() == st.number &&
		p.want.GetRunning().GetViewerId() == v.id && p.want.GetRunning().GetSessionId() == v.session
}

// keeper is the run's keeper at Neko, signed in once. The sign-in isn't cut short with a stream: Neko may finish it
// anyway, after a later one, and that would end the later one's session. The caller holds r.view.mu.
func (h *Host) keeper(r *run, b backend.Browser) (*screen.Keeper, error) {
	if r.view.keeper != nil {
		return r.view.keeper, nil
	}
	ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
	defer cancel()
	name, password := b.Keeper()
	k, err := screen.Login(ctx, func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.View) }, name, password)
	if err != nil {
		h.cfg.Log.Warn("Neko doesn't let the keeper in", "error", err)
		return nil, err
	}
	r.view.keeper = k
	return k, nil
}

// account is a viewer's account at Neko, made on its first stream. One whose making fails waits for its removal, and the
// next stream makes another.
func (h *Host) account(ctx context.Context, r *run, b backend.Browser, v *viewer) (*screen.Viewer, error) {
	r.view.mu.Lock()
	defer r.view.mu.Unlock()
	h.mu.Lock()
	ended, full := v.ended, h.pending(r) >= maxPending
	h.mu.Unlock()
	if ended {
		return nil, errEnded
	}
	if v.neko != nil {
		return v.neko, nil
	}
	if full {
		return nil, errPending
	}
	k, err := h.keeper(r, b)
	if err != nil {
		return nil, err
	}
	a := k.Account()
	if err := k.Make(ctx, a); err != nil {
		h.cfg.Log.Warn("Neko doesn't make a viewer", "error", err)
		r.view.stale = append(r.view.stale, a)
		h.mu.Lock()
		r.untidy, r.stale = true, len(r.view.stale)
		h.mu.Unlock()
		return nil, err
	}
	v.neko = a
	h.mu.Lock()
	v.account = true
	h.mu.Unlock()
	return a, nil
}

var errPending = errors.New("host: Neko has accounts to remove first")

var errEnded = errors.New("host: the viewer has ended")

// picture is one viewer's stream: pictures up, input and pace down, until either side or ctx ends it.
func (h *Host) picture(ctx context.Context, open carrier, st *stream, link []byte, b backend.Browser, p *profile, r *run, rate uint32) {
	rpc, cancel := context.WithCancel(context.WithoutCancel(ctx)) // outlives ctx for a moment, to say why: see carry
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(closing, cancel) })
	defer stop()
	s := open(rpc)
	up := &sender{s: s}
	why := v1.Closed_REASON_FAULT
	defer func() {
		var c closed
		if errors.As(context.Cause(ctx), &c) {
			why = v1.Closed_Reason(c)
		}
		time.AfterFunc(closing, cancel)
		up.close(why)
		_ = s.CloseRequest()
	}()
	if err := s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{StreamId: st.id, Link: link}}}); err != nil {
		return
	}
	v := st.viewer
	nv, err := h.account(ctx, r, b, v)
	if err != nil {
		return
	}
	// Its WebSocket is open before it may be given control, and for as long as the stream: Neko takes control away a few
	// seconds after it ends, also from a viewer that hasn't typed yet.
	nv.OnLeftOut(func(keysym uint32) {
		_ = up.send(&v1.CarryUp{Frame: &v1.CarryUp_LeftOut{LeftOut: &v1.LeftOut{Keysym: keysym}}})
	})
	closeWS, err := nv.Connect(ctx)
	if err != nil {
		if ctx.Err() == nil { // not when the stream ended meanwhile, as when a newer one replaces it
			h.cfg.Log.Warn("Neko doesn't connect a viewer", "error", err)
		}
		return
	}
	if !st.fence.Cut(closeWS) { // a send to Neko that hangs ends when the stream closes
		return
	}
	h.mu.Lock()
	st.connected = true
	h.mu.Unlock()
	_ = h.settleView(r, b) // it may have control
	watching, end := context.WithCancelCause(ctx)
	defer end(nil)
	var pace atomic.Uint32
	pace.Store(rate)
	var size atomic.Uint64 // width<<32 | height of the last picture
	go func() {
		end(h.input(watching, s, st, p, r, nv, &pace, &size))
	}()
	err = h.pictures(watching, up, v, nv, &pace, &size)
	var c closed
	switch {
	case errors.As(context.Cause(watching), &c): // the gateway's Closed, or a frame that doesn't belong here
		why = v1.Closed_Reason(c)
	case err == nil:
		why = v1.Closed_REASON_ENDED
	}
}

// pictures sends the screen at the pace that is asked for, and nothing while it doesn't change. It returns nil when ctx
// ends.
func (h *Host) pictures(ctx context.Context, up *sender, v *viewer, nv *screen.Viewer, pace *atomic.Uint32, size *atomic.Uint64) error {
	var last []byte
	var counter uint64
	next := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Until(next)):
		}
		next = time.Now().Add(time.Second / time.Duration(max(pace.Load(), 1)))
		jpg, err := nv.Picture(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if bytes.Equal(jpg, last) {
			continue
		}
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(jpg))
		if err != nil || !screen.Fits(cfg.Width, cfg.Height) {
			continue
		}
		if !h.leased(v) {
			return nil // its stream ends with REASON_VIEWER
		}
		last = jpg
		counter++
		size.Store(uint64(cfg.Width)<<32 | uint64(cfg.Height)) //nolint:gosec // within Fits
		if err := up.send(&v1.CarryUp{Frame: &v1.CarryUp_Picture{Picture: &v1.Picture{Jpeg: jpg,
			Width: uint32(cfg.Width), Height: uint32(cfg.Height), Counter: counter}}}); err != nil { //nolint:gosec // a picture's size
			return err
		}
	}
}

// input passes the viewer's input to Neko while it has control, and drops it otherwise. It returns why the stream ends.
func (h *Host) input(ctx context.Context, s *connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown], st *stream, p *profile, r *run,
	nv *screen.Viewer, pace *atomic.Uint32, size *atomic.Uint64) error {
	for {
		d, err := s.Receive()
		if err != nil {
			return err
		}
		switch f := d.GetFrame().(type) {
		case *v1.CarryDown_Input:
			if pt := f.Input.GetPointer(); pt != nil {
				wh := size.Load()
				if wh == 0 || uint64(pt.GetX()) >= wh>>32 || uint64(pt.GetY()) >= wh&(1<<32-1) {
					continue // outside of what the viewer was shown
				}
			}
			h.mu.Lock()
			ok := h.controls(st.viewer, st) && p.run == r
			if ok {
				r.used = h.cfg.Now()
			}
			h.mu.Unlock()
			if !ok {
				continue
			}
			// Control may move between the check and the send: closing the stream closes the fence first.
			sent, err := st.fence.Pass(func() error { return nv.Input(ctx, f.Input) })
			if !sent {
				return closed(v1.Closed_REASON_NUMBER)
			}
			if err != nil {
				h.cfg.Log.Warn("Neko takes no input", "error", err)
				return err
			}
		case *v1.CarryDown_Pace:
			pace.Store(h.rate(f.Pace.GetRate()))
		case *v1.CarryDown_Closed:
			return closed(v1.Closed_REASON_ENDED)
		default:
			return closed(v1.Closed_REASON_FAULT)
		}
	}
}

// sender sends on a stream, one frame at a time.
type sender struct {
	s  *connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown]
	mu sync.Mutex
}

func (u *sender) send(f *v1.CarryUp) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.s.Send(f)
}

// close says why the stream ends, if there is room for it, without waiting for that.
func (u *sender) close(why v1.Closed_Reason) {
	if !u.mu.TryLock() {
		return
	}
	defer u.mu.Unlock()
	_ = u.s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Closed{Closed: &v1.Closed{Reason: why}}})
}
