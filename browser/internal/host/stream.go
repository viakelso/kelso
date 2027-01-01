package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/journal"
)

const (
	// piece is the largest part of a message on a stream (38 Streams).
	piece = 1 << 20
	// cdpStreams is how many CDP streams one session may have at once.
	cdpStreams = 2
	// closing is how long a stream that ends tries to say why. Ending never waits longer: Closed is sent only if there
	// is room for it.
	closing = time.Second
)

// carrier opens a Carry stream.
type carrier func(context.Context) *connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown]

// stream is one Carry stream of a run.
type stream struct {
	id     uint64
	number uint64
	end    context.CancelCauseFunc
	fence  *cdp.Fence // closed with the stream, at once: nothing passes after that
	conn   *conn      // that it belongs to
	viewer *viewer    // nil: the agent's CDP

	connected bool // a viewer's: its WebSocket at Neko is open. h.mu guards it
}

// closed is why a stream ends, as the cause of its context.
type closed v1.Closed_Reason

func (c closed) Error() string { return "the stream is closed: " + v1.Closed_Reason(c).String() }

// open answers an Open: a stream for the agent's CDP, if the profile is at that number with the agent in control, or for
// a viewer's picture; or a Refused. The caller holds the turn.
func (h *Host) open(c *conn, o *v1.Open) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if o.GetStreamId() <= c.stream { // seen already: ids rise
		return
	}
	c.stream = o.GetStreamId()
	p := h.profiles[o.GetProfile().GetProfileId()]
	var r *run
	if p != nil {
		r = p.run
	}
	var why v1.Closed_Reason
	switch {
	case o.GetKind() != v1.Open_KIND_CDP && o.GetKind() != v1.Open_KIND_VIEW:
		why = v1.Closed_REASON_FAULT
	case p == nil || p.want.GetNumber() != o.GetProfile().GetNumber() || r == nil || r.over || r.browser == nil ||
		r.session != p.want.GetRunning().GetSessionId():
		why = v1.Closed_REASON_NUMBER
	case h.cfg.Now() >= r.until: // its lease is over or hasn't come, and no Tick has noticed yet
		why = v1.Closed_REASON_ENDED
	case o.GetKind() == v1.Open_KIND_VIEW:
		why = h.openView(c, o, p, r)
	case p.want.GetRunning().GetAgent() == nil:
		why = v1.Closed_REASON_CONTROL
	case c.carry == nil || c.streams >= h.streamLimit() || r.cdp >= cdpStreams:
		why = v1.Closed_REASON_LIMIT
	default:
		ctx, end := context.WithCancelCause(c.ctx)
		st := &stream{id: o.GetStreamId(), number: o.GetProfile().GetNumber(), end: end, fence: &cdp.Fence{}, conn: c}
		r.add(st)
		r.cdp++
		c.streams++
		b, j, link := r.browser, h.journalOf(r.lines), o.GetLink()
		h.work.Go(func() {
			h.carry(ctx, c.carry, st, link, b, j, func() {
				h.mu.Lock()
				defer h.mu.Unlock()
				r.used = h.cfg.Now()
			})
			h.mu.Lock()
			defer h.mu.Unlock()
			delete(r.streams, st)
			r.cdp--
			c.streams--
		})
	}
	if why != 0 {
		h.refuse(c, o.GetStreamId(), why)
	}
}

// streamLimit is the smaller of this worker's limit and the gateway's. The caller holds h.mu.
func (h *Host) streamLimit() int {
	n := DefaultStreams
	for _, l := range []*v1.Limits{h.cfg.Limits, h.limits} {
		if s := int(l.GetStreams()); s > 0 && s < n {
			n = s
		}
	}
	return n
}

// add puts a stream among the run's. Another stream with the same id, of another connection, stays: an old one still
// ending must not take the new one's place, or its fence would go unclosed at the next hand-over.
func (r *run) add(st *stream) {
	if r.streams == nil {
		r.streams = map[*stream]struct{}{}
	}
	r.streams[st] = struct{}{}
}

// closeStreams ends the streams of a run below a number, or all of them for 0. Once it returns, none of them passes
// anything to the browser any more, so a new holder of control may be acknowledged. The caller holds h.mu.
func (r *run) closeStreams(below uint64, why v1.Closed_Reason) {
	for st := range r.streams {
		if below == 0 || st.number < below {
			st.close(why)
		}
	}
}

// close ends a stream. Once it returns, nothing of the stream passes to the browser any more. The caller holds h.mu.
func (st *stream) close(why v1.Closed_Reason) {
	st.end(closed(why)) // first, so that the stream says why
	st.fence.Close()
}

// journalOf is where a run's commands are written down.
func (h *Host) journalOf(s *journal.Session) cdp.Journal {
	if h.journal != nil {
		return h.journal(s)
	}
	return s
}

// carry is one CDP stream: it attaches, connects to the browser and relays until either side or ctx ends it. It calls used
// with every message of the agent.
func (h *Host) carry(ctx context.Context, open carrier, st *stream, link []byte, b backend.Browser, j cdp.Journal, used func()) {
	// It outlives ctx for a moment, to say why: cancelling it at once would reset the stream before Closed goes out.
	rpc, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(closing, cancel) })
	defer stop()
	s := open(rpc)
	a := &carried{s: s, used: used}
	why := v1.Closed_REASON_FAULT
	defer func() {
		var c closed
		if errors.As(context.Cause(ctx), &c) { // also while it was still connecting to the browser
			why = v1.Closed_Reason(c)
		}
		time.AfterFunc(closing, cancel)
		a.close(why)
		_ = s.CloseRequest()
	}()
	if err := s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{StreamId: st.id, Link: link}}}); err != nil {
		return
	}
	browser, err := dialCDP(ctx, b)
	if err != nil {
		h.cfg.Log.Warn("the browser's CDP doesn't answer", "error", err)
		return
	}
	defer func() { _ = browser.CloseNow() }()
	err = cdp.Relay(ctx, a, browser, &cdp.Filter{}, j, st.fence)
	switch {
	case errors.Is(err, cdp.ErrAgent):
		why = v1.Closed_REASON_ENDED
	case errors.Is(err, cdp.ErrMessage), errors.Is(err, errTooLarge):
		why = v1.Closed_REASON_LIMIT
	}
}

// dialCDP connects to the browser as a whole at its CDP door.
func dialCDP(ctx context.Context, b backend.Browser) (*websocket.Conn, error) {
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return b.Dial(ctx, backend.CDP)
	}}}
	asked, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Chromium answers only to an address or localhost as the host.
	req, err := http.NewRequestWithContext(asked, http.MethodGet, "http://127.0.0.1/json/version", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		URL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil || v.URL == "" {
		return nil, fmt.Errorf("host: the browser names no address: %w", err)
	}
	c, _, err := websocket.Dial(asked, v.URL, &websocket.DialOptions{HTTPClient: hc}) //nolint:bodyclose // the library closes it
	return c, err
}

var errTooLarge = errors.New("host: a message on a stream is too large")

// carried is the agent's side of a CDP stream: its messages, cut into pieces.
type carried struct {
	s    *connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown]
	used func()
	mu   sync.Mutex // one message at a time towards the gateway
}

var _ cdp.Agent = (*carried)(nil)

func (a *carried) Read(context.Context) (websocket.MessageType, []byte, error) {
	var msg []byte
	for {
		d, err := a.s.Receive()
		if err != nil {
			return 0, nil, err
		}
		switch f := d.GetFrame().(type) {
		case *v1.CarryDown_Cdp:
			data := f.Cdp.GetData()
			if len(data) > piece || len(msg)+len(data) > cdp.MaxCommand {
				return 0, nil, errTooLarge
			}
			msg = append(msg, data...)
			if !f.Cdp.GetMore() {
				a.used()
				return websocket.MessageText, msg, nil
			}
		case *v1.CarryDown_Closed:
			return 0, nil, io.EOF
		default:
			return 0, nil, cdp.ErrMessage
		}
	}
}

func (a *carried) Write(ctx context.Context, typ websocket.MessageType, p []byte) error {
	w, err := a.Writer(ctx, typ)
	if err != nil {
		return err
	}
	if _, err := w.Write(p); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func (a *carried) Writer(context.Context, websocket.MessageType) (io.WriteCloser, error) {
	a.mu.Lock()
	return &pieces{a: a}, nil
}

// close says why the stream ends, if there is room for it. It never waits for that: carry's context ends the stream a
// moment later in any case.
func (a *carried) close(why v1.Closed_Reason) {
	if !a.mu.TryLock() { // a message is half sent
		return
	}
	defer a.mu.Unlock()
	_ = a.s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Closed{Closed: &v1.Closed{Reason: why}}})
}

// pieces sends one message in pieces of at most piece bytes. It holds the agent's lock until it is closed.
type pieces struct {
	a    *carried
	buf  []byte
	done bool
}

func (w *pieces) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(w.buf) == piece {
			if err := w.send(true); err != nil {
				return n - len(p), err
			}
		}
		k := min(piece-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
	}
	return n, nil
}

func (w *pieces) send(more bool) error {
	err := w.a.s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Cdp{Cdp: &v1.Piece{Data: w.buf, More: more}}})
	w.buf = nil
	return err
}

func (w *pieces) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	defer w.a.mu.Unlock()
	return w.send(false)
}
