package browsers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	helloTimeout  = 10 * time.Second
	sendTimeout   = 10 * time.Second // for one frame
	answerTimeout = 10 * time.Second // of a host
	maxFrame      = 4 << 20
	maxOutgoing   = 4096 // frames that wait for a host. One that doesn't take them is cut off, and asks for all of it anew
)

// line is what goes to and comes from one host.
type line struct {
	// turn is held while a frame is handled and while a connection replaces another, so nothing of an older connection
	// counts any more once the newer one's Hello does.
	turn sync.Mutex

	mu      sync.Mutex // never held for longer than a few lines
	conn    *conn      // the newest
	asked   uint64     // rises for as long as the gateway runs
	pending map[uint64]*question
}

type conn struct {
	from from // set before line.conn is
	out  chan *v1.GatewayFrame
	end  context.CancelFunc
}

type question struct {
	number int64
	answer chan string // closed: none
}

func (s *Service) line(host string) *line {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lines[host]
	if l == nil {
		l = &line{pending: map[uint64]*question{}}
		s.lines[host] = l
	}
	return l
}

// replace puts c in place of the connection there is, nil for none.
func (l *line) replace(c *conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.replaceLocked(c)
}

func (l *line) replaceLocked(c *conn) {
	if l.conn != nil {
		l.conn.end()
	}
	l.conn = c
	for _, q := range l.pending {
		close(q.answer)
	}
	clear(l.pending)
}

func (l *line) is(c *conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conn == c
}

// send leaves a frame for the host. Without a connection it is lost: a Hello asks for all that is wanted.
func (l *line) send(f *v1.GatewayFrame) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sendLocked(f)
}

func (l *line) sendLocked(f *v1.GatewayFrame) {
	if l.conn == nil {
		return
	}
	select {
	case l.conn.out <- f:
	default:
		l.conn.end()
	}
}

// token asks the host for a token for the agent that has control at this number. It says on which of the host's connections.
func (l *line) token(ctx context.Context, con string, number int64) (tok string, connection int64, err error) {
	q := &question{number: number, answer: make(chan string, 1)}
	l.mu.Lock()
	if l.conn == nil {
		l.mu.Unlock()
		return "", 0, kelso.New(problem.Transient, "the browser host isn't connected")
	}
	connection = l.conn.from.number
	l.asked++
	id := l.asked
	l.pending[id] = q
	l.sendLocked(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Token{Token: &v1.TokenRequest{RequestId: id,
		Profile: &v1.Held{ProfileId: con, Number: uint64(number)}}}}) //nolint:gosec // never negative: a CHECK
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.pending, id)
	}()
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	select {
	case t, ok := <-q.answer:
		if ok {
			return t, connection, nil
		}
	case <-ctx.Done():
	}
	return "", 0, kelso.New(problem.Transient, "the browser host gave no token")
}

func (l *line) answered(r *v1.TokenResult) {
	l.mu.Lock()
	defer l.mu.Unlock()
	q := l.pending[r.GetRequestId()]
	if q == nil {
		return
	}
	delete(l.pending, r.GetRequestId())
	if t := r.GetToken(); t != "" {
		q.answer <- t
	}
	close(q.answer)
}

// push sends the host what is wanted of a profile now. It reads it again, so that of two that overtake each other the
// later one never sends the older state as news.
func (s *Service) push(ctx context.Context, host, con string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	defer cancel()
	want := &v1.Want{ProfileId: con, State: &v1.Want_Stopped{Stopped: &v1.Stopped{}}}
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileGet(ctx, string(s.cfg.Workspace), con)
		if err != nil || len(rows) != 1 {
			return errors.Join(err, fmt.Errorf("%d profiles", len(rows)))
		}
		want.Number = uint64(rows[0].Number) //nolint:gosec // never negative: a CHECK
		run, err := runningOf(rows[0])
		if run != nil {
			want.State = &v1.Want_Running{Running: run}
		}
		return err
	}); err != nil {
		// Without the wanted state on its way, only a new Hello brings it there.
		s.cfg.Log.ErrorContext(ctx, "browser host: wanted state", "host", host, "connection", con, "err", err.Error())
		s.line(host).cut()
		return
	}
	s.line(host).send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: want}})
}

// RenewCertificate renews the certificate of the host at the other end.
func (ls linkService) RenewCertificate(ctx context.Context, req *connect.Request[v1.RenewCertificateRequest]) (*connect.Response[v1.RenewCertificateResult], error) {
	if ls.s.cfg.Renew == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("no certificates here"))
	}
	return ls.s.cfg.Renew(ctx, req)
}

// Cut ends the connection of a host, if it has one here: after it was paused or withdrawn, so that it is let in no more.
func (s *Service) Cut(host string) {
	s.line(host).cut()
}

// cut ends the connection there is. The host connects again.
func (l *line) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn != nil {
		l.conn.end()
	}
}

type controllerKey struct{}

// Handler serves browser hosts. Whoever mounts it checks their certificates (Config.Host).
func (s *Service) Handler() (path string, h http.Handler) {
	path, inner := browserhostv1connect.NewLinkHandler(linkService{s}, connect.WithReadMaxBytes(maxFrame))
	return path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), controllerKey{}, http.NewResponseController(w))))
	})
}

type linkService struct{ s *Service }

type stream = connect.BidiStream[v1.HostFrame, v1.GatewayFrame]

// Carry refuses every stream: the gateway sends no Open yet.
func (linkService) Carry(context.Context, *connect.BidiStream[v1.CarryUp, v1.CarryDown]) error {
	return connect.NewError(connect.CodeUnimplemented, errors.New("no streams yet"))
}

// Connect is one connection of a host.
func (ls linkService) Connect(ctx context.Context, st *stream) error {
	s := ls.s
	rc, _ := ctx.Value(controllerKey{}).(*http.ResponseController)
	if rc == nil {
		return connect.NewError(connect.CodeInternal, errors.New("no response controller"))
	}
	host, err := s.cfg.Host(ctx)
	if err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) { // a withdrawn host hears so, and stops asking
			return ce
		}
		return connect.NewError(connect.CodeUnauthenticated, errors.New("no browser host"))
	}
	if err := s.admitted(ctx, host); err != nil {
		return err
	}
	reqbody.Stream(ctx) // an active host with its certificate: from here on the connection has no end
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, c := s.line(host), &conn{out: make(chan *v1.GatewayFrame, maxOutgoing), end: cancel}
	ended := make(chan error, 1)
	go func() {
		// A panic over what a host sent ends its connection, never the gateway.
		defer func() {
			if v := recover(); v != nil {
				s.cfg.Log.Error("browser host: receive panicked", "host", host, "type", fmt.Sprintf("%T", v))
				ended <- connect.NewError(connect.CodeInternal, errors.New("internal error"))
			}
		}()
		ended <- s.receive(ctx, l, c, host, st)
	}()
	defer func() {
		cancel()
		l.gone(c)
	}()
	recheck := time.NewTicker(s.recheck)
	defer recheck.Stop()
	for {
		select {
		case <-recheck.C:
			// A store that can't be read says nothing about the host.
			if err := s.admitted(ctx, host); connect.CodeOf(err) == connect.CodePermissionDenied {
				return err
			}
		case <-ctx.Done():
			return connect.NewError(connect.CodeUnavailable, errors.New("replaced or gone"))
		case err := <-ended:
			return err
		case f := <-c.out:
			if err := errors.Join(rc.SetWriteDeadline(time.Now().Add(sendTimeout)), st.Send(f), rc.SetWriteDeadline(time.Time{})); err != nil {
				return connect.NewError(connect.CodeUnavailable, errors.New("the host doesn't take what is sent"))
			}
		}
	}
}

// gone forgets c, unless another connection has replaced it.
func (l *line) gone(c *conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == c {
		l.replaceLocked(nil)
	}
}

func (s *Service) admitted(ctx context.Context, host string) error {
	active := false
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserHostGet(ctx, string(s.cfg.Workspace), host)
		active = len(rows) == 1 && rows[0].Status == "active"
		return err
	}); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("store unavailable"))
	}
	if !active {
		return connect.NewError(connect.CodePermissionDenied, errors.New("the browser host isn't active"))
	}
	return nil
}

// receive handles what a host says, frame by frame.
func (s *Service) receive(ctx context.Context, l *line, c *conn, host string, st *stream) error {
	late := time.AfterFunc(helloTimeout, c.end)
	f, err := st.Receive()
	if !late.Stop() || err != nil || f.GetHello() == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("no Hello"))
	}
	if err := func() error {
		l.turn.Lock()
		defer l.turn.Unlock()
		if c.from, err = s.connected(ctx, host); err != nil {
			return err
		}
		l.replace(c)
		return s.hello(ctx, c.from, f.GetHello())
	}(); err != nil {
		s.cfg.Log.ErrorContext(ctx, "browser host: hello", "host", host, "err", err.Error())
		return connect.NewError(connect.CodeUnavailable, errors.New("store unavailable"))
	}
	for {
		f, err := st.Receive()
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, errors.New("the host is gone"))
		}
		if !s.handle(ctx, l, c, f) {
			return connect.NewError(connect.CodeUnavailable, errors.New("replaced"))
		}
	}
}

// handle handles one frame. It reports whether the connection is still the host's.
func (s *Service) handle(ctx context.Context, l *line, c *conn, f *v1.HostFrame) bool {
	l.turn.Lock()
	defer l.turn.Unlock()
	if !l.is(c) {
		return false
	}
	var err error
	switch f := f.GetFrame().(type) {
	case *v1.HostFrame_Reached:
		if err = s.reached(ctx, c.from, f.Reached); err != nil {
			c.end() // it says this only once: its next Hello has to
		}
	case *v1.HostFrame_Renew:
		var ok bool
		if ok, err = s.renew(ctx, c.from, f.Renew); err == nil {
			r := &v1.RenewResult{RequestId: f.Renew.GetRequestId()}
			if ok {
				r.Lease = durationpb.New(Lease)
			}
			l.send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: r}})
		}
	case *v1.HostFrame_Token:
		l.answered(f.Token)
	case *v1.HostFrame_Events:
		var last uint64
		if last, err = s.events(ctx, c.from, f.Events.GetEvents()); err == nil {
			l.send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EventsStored{EventsStored: &v1.EventsStored{Sequence: last}}})
		}
	}
	if errors.Is(err, errReplaced) {
		return false
	}
	if err != nil {
		s.cfg.Log.ErrorContext(ctx, "browser host: frame", "host", c.from.host, "kind", fmt.Sprintf("%T", f.GetFrame()), "err", err.Error())
	}
	return true
}
