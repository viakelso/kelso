package browsers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reqbody"
)

// What this gateway keeps for a host's streams, which is also what a side that names no limits has (38-browser-host,
// Streams).
const (
	maxStreams   = 32      // at once on one connection
	streamWindow = 1 << 20 // bytes that one may have unread
	controlRoom  = 1 << 20 // bytes above all of them, for Connect

	piece      = 1 << 20          // the largest part of a message
	attachTime = 15 * time.Second // from an Open to its Attach
	closing    = time.Second      // for saying why a stream ends
)

// Windows gives the server that hosts connect to the room for every stream's unread data and for Connect on top. With
// Go's own, one stream that nobody reads fills the connection, and no renewal and no end gets through any more.
func Windows(srv *http.Server) {
	if srv.HTTP2 == nil {
		srv.HTTP2 = &http.HTTP2Config{}
	}
	srv.HTTP2.MaxReceiveBufferPerStream = streamWindow
	srv.HTTP2.MaxReceiveBufferPerConnection = maxStreams*streamWindow + controlRoom
}

func ownLimits() *v1.Limits {
	return &v1.Limits{Streams: maxStreams, StreamWindow: streamWindow, Control: controlRoom}
}

// streamsWith is how many streams a host with these limits gets at once.
func streamsWith(l *v1.Limits) (int, error) {
	or := func(n uint32, none int64) int64 {
		if n == 0 {
			return none
		}
		return int64(n)
	}
	streams, window, control := or(l.GetStreams(), maxStreams), or(l.GetStreamWindow(), streamWindow), or(l.GetControl(), controlRoom)
	switch {
	case streams > 256:
		return 0, fmt.Errorf("limits: %d streams, at most 256 are allowed", streams)
	case window < 64<<10 || window > 16<<20:
		return 0, fmt.Errorf("limits: a stream window of %d bytes, allowed are 64 KiB to 16 MiB", window)
	case control < 64<<10 || control > 16<<20:
		return 0, fmt.Errorf("limits: a reserve of %d bytes, allowed are 64 KiB to 16 MiB", control)
	case streams*window+control > 1<<31-1:
		return 0, errors.New("limits: all streams and the reserve together are more than an HTTP/2 window can hold")
	}
	return int(min(streams, maxStreams)), nil
}

// Stream is one Carry of a host, as the side of the agent or the viewer has it.
type Stream struct {
	open *v1.Open
	// connection is the number of the host's connection that it belongs to.
	connection int64
	// anyCharacter: the host's browsers take a key for any character (Hello).
	anyCharacter bool
	s            *connect.BidiStream[v1.CarryUp, v1.CarryDown]
	ctx          context.Context // ends with the stream, its connection or its Carry
	end          context.CancelCauseFunc

	// Held while the Carry is used. Its handler takes both before it returns: net/http panics over a later use.
	sending, receiving sync.Mutex
}

// closed is why a stream ends, as the cause of its context.
type closed v1.Closed_Reason

func (c closed) Error() string { return "the stream is closed: " + v1.Closed_Reason(c).String() }

// Close ends the stream. Nothing passes once it has returned, except for what was being sent.
func (st *Stream) Close(why v1.Closed_Reason) { st.end(closed(why)) }

// Send sends one frame. While the host doesn't read it waits, until the stream ends or the server's stall limit, one minute,
// ends it.
func (st *Stream) Send(f *v1.CarryDown) error {
	st.sending.Lock()
	defer st.sending.Unlock()
	if st.ctx.Err() != nil {
		return context.Cause(st.ctx)
	}
	if err := st.s.Send(f); err != nil {
		st.Close(v1.Closed_REASON_ENDED)
		return err
	}
	return nil
}

// Receive returns the next piece of the browser's message, or the next picture.
func (st *Stream) Receive() (*v1.CarryUp, error) {
	st.receiving.Lock()
	defer st.receiving.Unlock()
	if st.ctx.Err() != nil {
		return nil, context.Cause(st.ctx)
	}
	f, err := st.s.Receive()
	if err != nil {
		st.Close(v1.Closed_REASON_ENDED)
		return nil, err
	}
	if st.ctx.Err() != nil { // what had already been read must not pass any more
		return nil, context.Cause(st.ctx)
	}
	why, size := v1.Closed_REASON_UNSPECIFIED, 0
	switch x := f.GetFrame().(type) {
	case *v1.CarryUp_Cdp:
		if size = len(x.Cdp.GetData()); st.open.GetKind() != v1.Open_KIND_CDP {
			why = v1.Closed_REASON_FAULT
		}
	case *v1.CarryUp_Picture:
		if size = len(x.Picture.GetJpeg()); st.open.GetKind() != v1.Open_KIND_VIEW {
			why = v1.Closed_REASON_FAULT
		}
	case *v1.CarryUp_LeftOut:
		if st.open.GetKind() != v1.Open_KIND_VIEW {
			why = v1.Closed_REASON_FAULT
		}
	case *v1.CarryUp_Closed:
		why = x.Closed.GetReason()
		if why == v1.Closed_REASON_UNSPECIFIED {
			why = v1.Closed_REASON_FAULT
		}
	default:
		why = v1.Closed_REASON_FAULT
	}
	if size > piece {
		why = v1.Closed_REASON_LIMIT
	}
	if why != v1.Closed_REASON_UNSPECIFIED {
		st.Close(why)
		return nil, closed(why)
	}
	return f, nil
}

// serve holds the Carry for as long as the stream lasts, and returns once nobody uses it any more.
func (st *Stream) serve(rc *http.ResponseController) {
	<-st.ctx.Done()
	why := closed(v1.Closed_REASON_ENDED)
	_ = errors.As(context.Cause(st.ctx), &why)
	past := time.Unix(1, 0)
	if st.sending.TryLock() { // else the stream has no room for it, and an end doesn't wait
		_ = rc.SetWriteDeadline(time.Now().Add(closing))
		_ = st.s.Send(&v1.CarryDown{Frame: &v1.CarryDown_Closed{Closed: &v1.Closed{Reason: v1.Closed_Reason(why)}}})
	} else {
		_ = rc.SetWriteDeadline(past)
		st.sending.Lock()
	}
	defer st.sending.Unlock()
	_ = rc.SetReadDeadline(past)
	st.receiving.Lock()
	defer st.receiving.Unlock()
}

// opening is an Open that waits for its Attach or its refusal.
type opening struct {
	open   *v1.Open
	answer chan *Stream // closed: none, because of why
	why    v1.Closed_Reason
}

func (o *opening) refuse(why v1.Closed_Reason) {
	o.why = why
	close(o.answer)
}

// open asks the host for a stream and waits for it. The caller has checked who may have it, and checks that again once it
// has the stream: before, a change would find nothing to end.
func (l *line) open(ctx context.Context, o *v1.Open) (*Stream, error) {
	w := &opening{open: o, answer: make(chan *Stream, 1)}
	l.mu.Lock()
	c := l.conn
	if c == nil {
		l.mu.Unlock()
		return nil, kelso.New(problem.Transient, "the browser host isn't connected")
	}
	if len(c.openings)+len(c.streams) >= c.limit {
		l.mu.Unlock()
		return nil, kelso.New(problem.RateLimited, "too many connections to browsers on this host")
	}
	c.last++
	o.StreamId, o.Link = c.last, c.link
	c.openings[o.StreamId] = w
	l.sendLocked(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: o}})
	l.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, attachTime)
	defer cancel()
	select {
	case st := <-w.answer:
		if st != nil {
			return st, nil
		}
	case <-ctx.Done():
		l.mu.Lock()
		_, waits := c.openings[o.StreamId]
		delete(c.openings, o.StreamId)
		l.mu.Unlock()
		if !waits { // it was answered in this moment
			if st := <-w.answer; st != nil {
				st.Close(v1.Closed_REASON_ENDED)
			}
		}
		return nil, kelso.New(problem.Transient, "the browser host opened no stream in time")
	}
	switch w.why {
	case v1.Closed_REASON_NUMBER, v1.Closed_REASON_CONTROL:
		return nil, kelso.New(problem.Conflict, "control of the browser changed")
	case v1.Closed_REASON_LIMIT:
		return nil, kelso.New(problem.RateLimited, "too many connections to this browser")
	default:
		return nil, kelso.New(problem.Transient, "the browser host opened no stream")
	}
}

// refused is the host's word that it doesn't open a stream.
func (l *line) refused(r *v1.Refused) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil {
		return
	}
	if w := l.conn.openings[r.GetStreamId()]; w != nil {
		delete(l.conn.openings, r.GetStreamId())
		w.refuse(r.GetReason())
	}
}

// attach makes a Carry the stream that waits for it on the host's present connection, nil if none does.
func (l *line) attach(ctx context.Context, a *v1.Attach, s *connect.BidiStream[v1.CarryUp, v1.CarryDown]) *Stream {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.conn
	if a == nil || c == nil || !bytes.Equal(a.GetLink(), c.link) {
		return nil
	}
	w := c.openings[a.GetStreamId()]
	if w == nil {
		return nil
	}
	delete(c.openings, a.GetStreamId())
	st := &Stream{open: w.open, connection: c.from.number, anyCharacter: c.anyCharacter, s: s}
	st.ctx, st.end = context.WithCancelCause(c.ctx)
	context.AfterFunc(ctx, func() { st.Close(v1.Closed_REASON_ENDED) })
	c.streams[st] = struct{}{}
	w.answer <- st
	return st
}

// detach gives the stream's place back.
func (l *line) detach(st *Stream) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != nil {
		delete(l.conn.streams, st)
	}
}

// endBelow ends every stream of a profile for a number lower than this one, without waiting for the host.
func (l *line) endBelow(con string, number uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil {
		return
	}
	over := func(o *v1.Open) bool {
		return o.GetProfile().GetProfileId() == con && o.GetProfile().GetNumber() < number
	}
	for st := range l.conn.streams {
		if over(st.open) {
			st.Close(v1.Closed_REASON_NUMBER)
		}
	}
	for id, w := range l.conn.openings {
		if over(w.open) {
			delete(l.conn.openings, id)
			w.refuse(v1.Closed_REASON_NUMBER)
		}
	}
}

// streaming is the lowest number that c has a stream or a waiting Open for, by profile.
func (l *line) streaming(c *conn) map[string]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	lowest := map[string]uint64{}
	add := func(o *v1.Open) {
		id, n := o.GetProfile().GetProfileId(), o.GetProfile().GetNumber()
		if have, ok := lowest[id]; !ok || n < have {
			lowest[id] = n
		}
	}
	for st := range c.streams {
		add(st.open)
	}
	for _, w := range c.openings {
		add(w.open)
	}
	return lowest
}

// Carry is one stream that this gateway asked for.
func (ls linkService) Carry(ctx context.Context, s *connect.BidiStream[v1.CarryUp, v1.CarryDown]) error {
	rc, host, err := ls.who(ctx)
	if err != nil {
		return err
	}
	f, err := s.Receive()
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return connect.NewError(connect.CodeDeadlineExceeded, errors.New("no Attach"))
		}
		return err
	}
	l := ls.s.line(host)
	st := l.attach(ctx, f.GetAttach(), s)
	if st == nil {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("no such stream"))
	}
	defer l.detach(st)
	reqbody.Stream(ctx) // from here on the stream lasts as long as its connection
	st.serve(rc)
	return nil
}
