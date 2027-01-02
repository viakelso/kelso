package browsers

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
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

	mu    sync.Mutex        // never held for longer than a few lines
	conn  *conn             // the newest
	below int64             // a cut ended every connection numbered below it, also those that get their number after it
	asked uint64            // rises for as long as the gateway runs
	ends  map[uint64]*order // the orders of the end of the workspace that wait for an answer, by request
}

type conn struct {
	from  from // set before line.conn is, as limit is
	limit int  // streams at once
	out   chan *v1.GatewayFrame
	ctx   context.Context // of its streams too
	end   func()          // ends the connection, also while a frame is being sent
	asks  atomic.Bool     // somebody asks whether its agents still have access
	again chan struct{}   // look at once whether the host is still let in on it
	link  []byte          // names it in an Attach
	// anyCharacter: its browsers take a key for any character. Set as limit is.
	anyCharacter bool

	// line.mu guards these.
	last     uint64 // stream id
	openings map[uint64]*opening
	streams  map[*Stream]struct{}
}

func (s *Service) line(host string) *line {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lines[host]
	if l == nil {
		l = &line{ends: map[uint64]*order{}}
		s.lines[host] = l
	}
	return l
}

// replace puts c in place of the connection there is. A c that a cut has ended already is ended and put nowhere.
func (l *line) replace(c *conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.from.number < l.below {
		c.end()
		return false
	}
	l.replaceLocked(c)
	return true
}

// numberOf is c's number, if c is the host's connection.
func (l *line) numberOf(c *conn) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return c.from.number, l.conn == c
}

func (l *line) replaceLocked(c *conn) {
	if l.conn != nil {
		l.conn.end()
		for _, w := range l.conn.openings {
			w.refuse(v1.Closed_REASON_ENDED)
		}
		clear(l.conn.openings)
	}
	l.conn = c
	for _, o := range l.ends {
		close(o.answer)
	}
	clear(l.ends)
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
		if rows[0].DeletionRequestedAt != nil {
			want.State = &v1.Want_Deleted{Deleted: &v1.Deleted{}}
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

// cutBelow ends the connection of a host here if its number is below n, and every one that gets such a number later: after
// the host was paused or withdrawn, which raised the number to n. A connection that comes after a resume is spared.
func (s *Service) cutBelow(host string, n int64) {
	l := s.line(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.below = max(l.below, n)
	if l.conn != nil && l.conn.from.number < n {
		l.conn.end()
	}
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
	// By default Connect compresses every frame for the host. That costs the gateway more time than it saves on the way: most
	// commands are small, and an uploaded file is often compressed already. A host may still compress what it sends.
	path, inner := browserhostv1connect.NewLinkHandler(linkService{s}, connect.WithReadMaxBytes(maxFrame), connect.WithCompressMinBytes(math.MaxInt))
	return path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), controllerKey{}, http.NewResponseController(w))))
	})
}

type linkService struct{ s *Service }

type stream = connect.BidiStream[v1.HostFrame, v1.GatewayFrame]

// who is the host at the other end of a request.
func (ls linkService) who(ctx context.Context) (*http.ResponseController, string, error) {
	rc, _ := ctx.Value(controllerKey{}).(*http.ResponseController)
	if rc == nil {
		return nil, "", connect.NewError(connect.CodeInternal, errors.New("no response controller"))
	}
	host, err := ls.s.cfg.Host(ctx)
	if err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) { // a withdrawn host hears so, and stops asking
			return nil, "", ce
		}
		return nil, "", connect.NewError(connect.CodeUnauthenticated, errors.New("no browser host"))
	}
	return rc, host, nil
}

// Connect is one connection of a host.
func (ls linkService) Connect(ctx context.Context, st *stream) error {
	s := ls.s
	rc, host, err := ls.who(ctx)
	if err != nil {
		return err
	}
	if err := s.stillIn(ctx, nil, host, nil); err != nil {
		return err
	}
	reqbody.Stream(ctx) // an active host with its certificate: from here on the connection has no end
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, c := s.line(host), &conn{out: make(chan *v1.GatewayFrame, maxOutgoing), ctx: ctx, again: make(chan struct{}, 1), link: make([]byte, 16),
		openings: map[uint64]*opening{}, streams: map[*Stream]struct{}{}}
	_, _ = rand.Read(c.link) // never fails
	// The deadline in the past breaks off a frame that is being sent. The response controller can't be used after
	// Connect returns, nor be given a deadline for the next frame after the connection has ended.
	var sending sync.Mutex
	done := false
	c.end = func() {
		cancel()
		sending.Lock()
		defer sending.Unlock()
		if !done {
			_ = rc.SetWriteDeadline(time.Now())
		}
	}
	send := func(f *v1.GatewayFrame) error {
		sending.Lock()
		err := ctx.Err()
		if err == nil {
			err = rc.SetWriteDeadline(time.Now().Add(sendTimeout))
		}
		sending.Unlock()
		if err != nil {
			return err
		}
		if err := st.Send(f); err != nil {
			return err
		}
		sending.Lock()
		defer sending.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return rc.SetWriteDeadline(time.Time{})
	}
	defer func() {
		sending.Lock()
		done = true
		sending.Unlock()
	}()
	s.mu.Lock()
	s.conns[c] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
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
	go s.watch(ctx, l, host, c)
	for {
		select {
		case <-ctx.Done():
			return connect.NewError(connect.CodeUnavailable, errors.New("replaced or gone"))
		case err := <-ended:
			return err
		case f := <-c.out:
			if err := send(f); err != nil {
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

var (
	errNotLetIn    = connect.NewError(connect.CodePermissionDenied, errors.New("the browser host isn't active"))
	errUnconfirmed = connect.NewError(connect.CodeUnavailable, errors.New("store unavailable"))
)

// stillIn looks, within lookLimit, whether host is let in: active, and, for its connection c (if it has its number), c
// still its newest. errUnconfirmed when the store couldn't say. It ends the streams of c whose profile has a higher number
// by now: another gateway process that raised it has told nobody here.
func (s *Service) stillIn(ctx context.Context, l *line, host string, c *conn) error {
	ctx, cancel := context.WithTimeout(ctx, s.lookLimit)
	defer cancel()
	var streaming map[string]uint64
	if c != nil {
		streaming = l.streaming(c)
	}
	var rows []store.BrowserHost
	var numbers []store.BrowserProfileNumbersRow
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		if rows, err = q.BrowserHostGet(ctx, string(s.cfg.Workspace), host); err != nil || len(streaming) == 0 {
			return err
		}
		numbers, err = q.BrowserProfileNumbers(ctx, string(s.cfg.Workspace), slices.Collect(maps.Keys(streaming)))
		return err
	}); err != nil {
		return errUnconfirmed
	}
	if len(rows) != 1 || rows[0].Status != "active" {
		return errNotLetIn
	}
	if c != nil {
		if n, ok := l.numberOf(c); ok && n != rows[0].Connection {
			return errNotLetIn
		}
	}
	for _, p := range numbers {
		if n := uint64(p.Number); n > streaming[p.ConnectionID] { //nolint:gosec // never negative: a CHECK
			l.endBelow(p.ConnectionID, n)
			go s.push(ctx, host, p.ConnectionID) // not waited for: the look has to confirm the connection in time
		}
	}
	return nil
}

// stillAllowed ends the sessions with a stream on c whose access was taken away: a login that was revoked, a member who was
// removed, a connection that was disabled. Who does that tells nobody here, and the host asks only when its lease is due. It
// waits for the profiles' locks, so the look at the connection doesn't wait for it, and one of them at a time is enough. If
// nobody can tell, nothing changes until the next look.
func (s *Service) stillAllowed(ctx context.Context, l *line, c *conn) {
	if !c.asks.CompareAndSwap(false, true) {
		return
	}
	defer c.asks.Store(false)
	for con := range l.streaming(c) {
		one, cancel := context.WithTimeout(ctx, s.lookLimit)
		err := s.change(one, con, func(p *profile) error {
			if p.cur == nil {
				return nil
			}
			lost := p.over(0)
			if lost == "" {
				var err error
				if lost, err = p.lost(p.cur); err != nil {
					return err
				}
			}
			if lost == "" {
				return nil
			}
			return p.end(p.cur, lost)
		})
		cancel()
		if err != nil && ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "browser session: nobody can tell whether it still has access", "connection", con, "err", err.Error())
		}
	}
}

// watch ends c once it can't confirm that its host is still let in on it: at once when the store says it isn't, and
// confirmWithin after the start of the last look that confirmed it when the store can't say. A look runs beside the
// timer, so a look that hangs doesn't hold up the end, and an answer that comes after the end counts for nothing. After a
// look that failed the next one comes after retryEvery. So a host that is paused or withdrawn while this process misses the
// cut is cut off within confirmWithin, and a short outage of the store ends nothing (cut.go).
func (s *Service) watch(ctx context.Context, l *line, host string, c *conn) {
	deadline := time.Now().Add(s.confirmWithin) // Connect looked just before
	dead := time.NewTimer(s.confirmWithin)
	defer dead.Stop()
	next := time.NewTimer(s.recheck)
	defer next.Stop()
	type look struct {
		began time.Time
		err   error
	}
	looked := make(chan look, 1) // one look at a time: its goroutine never waits
	looking, again := false, false
	start := func() {
		if looking {
			again = true // what made it look again may have come after this look began
			return
		}
		looking, again = true, false
		began := time.Now()
		go func() {
			err := s.stillIn(ctx, l, host, c)
			looked <- look{began, err}
			if err == nil {
				s.stillAllowed(ctx, l, c)
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-dead.C:
			s.cfg.Log.Warn("browser host: its connection can't be confirmed, and ends", "host", host)
			c.end()
			return
		case <-next.C:
			start()
		case <-c.again:
			start()
		case r := <-looked:
			looking = false
			switch {
			case !time.Now().Before(deadline):
				s.cfg.Log.Warn("browser host: its connection can't be confirmed, and ends", "host", host)
				c.end()
				return
			case r.err == nil:
				deadline = r.began.Add(s.confirmWithin)
				dead.Reset(time.Until(deadline))
				next.Reset(s.recheck - time.Since(r.began))
			case errors.Is(r.err, errNotLetIn):
				c.end()
				return
			default:
				next.Reset(s.retry)
			}
			if again {
				start()
			}
		}
	}
}

// lookAgain has every connection look at once whether its host is still let in: after the listener for cuts was away,
// when a cut may have been missed.
func (s *Service) lookAgain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		select {
		case c.again <- struct{}{}:
		default:
		}
	}
}

// receive handles what a host says, frame by frame.
func (s *Service) receive(ctx context.Context, l *line, c *conn, host string, st *stream) error {
	late := time.AfterFunc(helloTimeout, c.end)
	f, err := st.Receive()
	if !late.Stop() || err != nil || f.GetHello() == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("no Hello"))
	}
	if s.afterLook != nil {
		s.afterLook()
	}
	if c.limit, err = streamsWith(f.GetHello().GetLimits()); err != nil {
		s.cfg.Log.WarnContext(ctx, "browser host: its limits can't be kept", "host", host, "err", err.Error())
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	c.anyCharacter = f.GetHello().GetAnyCharacter()
	if err := func() error {
		l.turn.Lock()
		defer l.turn.Unlock()
		if c.from, err = s.connected(ctx, host); err != nil {
			return err
		}
		// Before anybody can send on c: the answer to Hello comes first.
		c.out <- &v1.GatewayFrame{Frame: &v1.GatewayFrame_Settings{Settings: &v1.Settings{Lease: durationpb.New(Lease), Limits: ownLimits()}}}
		if !l.replace(c) {
			return errNotLetIn
		}
		return s.hello(ctx, c.from, f.GetHello())
	}(); errors.Is(err, errNotLetIn) {
		return errNotLetIn
	} else if err != nil {
		s.cfg.Log.ErrorContext(ctx, "browser host: hello", "host", host, "err", err.Error())
		return errUnconfirmed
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
	case *v1.HostFrame_ProfilesDeleted:
		l.ended(c, f.ProfilesDeleted)
	case *v1.HostFrame_Refused:
		l.refused(f.Refused)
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
