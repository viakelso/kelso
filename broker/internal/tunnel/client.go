package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tunnelwire"
	"viakelso.com/kelso/pkg/watchwire"
)

// Protocol and flow-control constants (06 Transport).
const (
	ProtocolMajor      = 1
	DefaultMaxInflight = 32
	// ChunkSize is the largest ExecBody payload.
	ChunkSize = 64 << 10
	// MaxFrame is the largest message the gateway reads from the tunnel: two chunks (tunnelhub reads at most
	// ChunkSize*2). Every frame stays within it: a larger answer travels in ExecBody chunks, and a result that still
	// wouldn't fit fails alone (response_too_large) rather than being sent, since an oversized message ends the whole
	// session.
	MaxFrame = 2 * ChunkSize
	// MaxBufferedRequestBytes bounds the request bodies being assembled at once across all executions.
	MaxBufferedRequestBytes = tunnelwire.MaxMaxRequest
	// HealthInterval is the period of Health frames.
	HealthInterval = 30 * time.Second
	// MaxDrain bounds a Drain deadline.
	MaxDrain = 30 * time.Second
	// MinBackoff and MaxBackoff bound the reconnect delay (exponential, full jitter).
	MinBackoff = time.Second
	MaxBackoff = 60 * time.Second
	// renewCheck is how often a session checks whether the certificate is due for renewal.
	renewCheck = 10 * time.Minute
	// stableSession is how long a session must last before the reconnect backoff starts over.
	stableSession = time.Minute
	// welcomeTimeout bounds the wait for Welcome after Hello.
	welcomeTimeout = 30 * time.Second
)

// Executor runs one execution request (verify.Executor).
type Executor interface {
	Exec(ctx context.Context, req *brokerv1.ExecRequest, body []byte) verify.Result
}

// Config configures the tunnel client.
type Config struct {
	Gateway *Gateway
	// Certificates supplies the client certificate for mTLS and renews it.
	Certificates *Certificates
	Exec         Executor
	State        *state.State
	Keys         *Keys
	BrokerID     string
	Version      string
	MaxInflight  uint32 // default DefaultMaxInflight
	Boot         time.Time
	Log          *slog.Logger
	// MinBackoff and MaxBackoff override the reconnect delays (tests).
	MinBackoff, MaxBackoff time.Duration
	// HealthInterval overrides the Health period (tests).
	HealthInterval time.Duration
	// GatewayClock, when set, is told how far the gateway's clock runs ahead of this one (negative: behind) at
	// every Welcome.
	GatewayClock func(ahead time.Duration)
	// Watch, when set, runs the watch protocol, and must be set exactly when State has a SourceStore
	// (state.Config.Sources; NewClient refuses a mismatch): Hello announces watch_protocol 1, WatchAck and SourceRenew frames
	// go to it, and it gets a sender for each session. Without it the broker announces 0 and ignores those frames
	// (a gateway never sends them to such a broker).
	Watch watch.Scheduler
	// FileProtocol, when set, is told the Welcome.file_protocol of every session, after State has it (the join
	// cap's file fields are written at the first Welcome that announces 1).
	FileProtocol func(v uint32)
	// ReceiptVersion, when set, is told the Welcome.receipt_version of every session (receipts.Log.SetGatewayReads).
	ReceiptVersion func(v uint32)
	// ServiceQuestions is enabled only by a gateway with the complete person-answering path.
	ServiceQuestions    func(version uint32, retention time.Duration)
	ServiceQuestionEnds <-chan *brokerv1.ServiceQuestionEnd
	// DropServiceQuestion, when set, is told of a live question the gateway gave up.
	DropServiceQuestion func(continuation string)
	// OAuthCallback, when set, is told the Welcome.oauth_callback of every session that names one: the gateway's
	// OAuth callback URL, the redirect URI its connectors' OAuth apps register.
	OAuthCallback func(u string)
	// MaxResponse, when set, is told the response size of every session: its Welcome's max_response_body (as
	// tunnelwire.Announced reads it), at most MaxResponseCeiling. The executor reads no more than it from a service.
	MaxResponse func(n uint64)
	// RequestLimits, when set, is told the request sizes of every session: its Welcome's max_request_body
	// (at most MaxRequestCeiling) and max_request_headers. The executor refuses a request over them.
	RequestLimits func(body, headers uint64)
	// MaxResponseCeiling, when set, is this broker's own ceiling on the response size, in bytes: the broker uses the
	// smaller of it and the gateway's (Welcome.max_response_body), so a gateway can't make it hold larger answers
	// than its operator allows (each execution in flight may hold one). 0: none beyond tunnelwire.MaxMaxResponse.
	MaxResponseCeiling uint64
	// MaxRequestCeiling is the same for the size of a request body (Welcome.max_request_body): each execution in flight
	// holds one. 0: none beyond tunnelwire.MaxMaxRequest.
	MaxRequestCeiling uint64
	// Permit, when set, is asked before each connection and gives what Hello.pool_permit names. It waits until the pool may
	// open this store's tunnel (37 Before a store is used).
	Permit func(ctx context.Context) ([]byte, error)
}

// Client keeps the tunnel to the gateway up: it dials (checking the gateway identity on every connection), sends
// Hello and the state report, serves execution requests, change proposals and keysets, and reconnects with
// exponential backoff and full jitter when the tunnel drops.
type Client struct {
	c       Config
	notify  chan struct{}
	running atomic.Int64 // dispatched executions, across sessions: a drop doesn't free their slots
	// questionEnd is a notice taken from Config.ServiceQuestionEnds and not sent yet. Only the running session uses it.
	questionEnd *brokerv1.ServiceQuestionEnd

	mu        sync.Mutex
	connected bool
	end       context.CancelCauseFunc  // ends the current session (nil between sessions)
	cur       *session                 // the welcomed session (nil between sessions)
	offers    map[string]chan<- []byte // ApproversRequest id → its waiter
}

// NewClient returns a tunnel client.
func NewClient(c Config) (*Client, error) {
	if c.Gateway == nil || c.Certificates == nil || c.Exec == nil || c.State == nil || c.Keys == nil || c.BrokerID == "" {
		return nil, errors.New("tunnel: incomplete configuration")
	}
	// The watch protocol is one setting: a scheduler without a SourceStore would announce watch_protocol 1 and then
	// refuse every SOURCE proposal as unsupported.
	if (c.Watch != nil) != c.State.Watches() {
		return nil, errors.New("tunnel: Watch and the state's SourceStore are set together")
	}
	if c.Gateway.Certificate == nil {
		c.Gateway.Certificate = c.Certificates.Current
	}
	if c.MaxInflight == 0 {
		c.MaxInflight = DefaultMaxInflight
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.MinBackoff <= 0 {
		c.MinBackoff = MinBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = MaxBackoff
	}
	if c.HealthInterval <= 0 {
		c.HealthInterval = HealthInterval
	}
	if c.Boot.IsZero() {
		c.Boot = time.Now()
	}
	return &Client{c: c, notify: make(chan struct{}, 1)}, nil
}

// Notify tells the client that broker-local state changed locally; the next StateReport carries the outcome.
func (cl *Client) Notify() {
	select {
	case cl.notify <- struct{}{}:
	default:
	}
}

// Connected reports whether a tunnel session is up.
func (cl *Client) Connected() bool {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return cl.connected
}

// Reconnect ends the current session at once, even mid-dial, and dials again without delay. A local repin calls
// it, so a gateway the operator stopped trusting keeps no live session; the next dial is checked against the new
// pin.
func (cl *Client) Reconnect() {
	cl.mu.Lock()
	end := cl.end
	cl.mu.Unlock()
	if end != nil {
		end(errReconnect)
	}
}

// ApproversTimeout bounds the wait for the gateway's ApproverOffer.
const ApproversTimeout = 10 * time.Second

// ErrNotConnected is returned when an exchange needs the tunnel and no session is up.
var ErrNotConnected = errors.New("tunnel: not connected to the gateway")

// RefreshApprovers asks the gateway for its current approver set (26 Pinned approvers) and keeps the answer as the
// state's offer, so an owner's passkey added or removed since the session began is what the local operator sees
// and pins. The answer is only an offer; nothing is pinned here.
func (cl *Client) RefreshApprovers(ctx context.Context) error {
	var b [12]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	ch := make(chan []byte, 1)
	cl.mu.Lock()
	s := cl.cur
	if s == nil {
		cl.mu.Unlock()
		return ErrNotConnected
	}
	if cl.offers == nil {
		cl.offers = map[string]chan<- []byte{}
	}
	cl.offers[id] = ch
	cl.mu.Unlock()
	defer func() {
		cl.mu.Lock()
		delete(cl.offers, id)
		cl.mu.Unlock()
	}()
	if !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_ApproversRequest{ApproversRequest: &brokerv1.ApproversRequest{RequestId: id}}}) {
		return ErrNotConnected
	}
	t := time.NewTimer(ApproversTimeout)
	defer t.Stop()
	select {
	case offer := <-ch:
		return cl.c.State.SetApproverAnswer(offer)
	case <-t.C:
		return errors.New("tunnel: the gateway did not answer with its current owner passkeys (is it older than this broker?)")
	case <-s.done:
		return ErrNotConnected
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// approverOffer hands an ApproverOffer to the RefreshApprovers waiting for it; an unasked one is dropped.
func (cl *Client) approverOffer(o *brokerv1.ApproverOffer) {
	cl.mu.Lock()
	ch := cl.offers[o.GetRequestId()]
	cl.mu.Unlock()
	if ch != nil {
		select {
		case ch <- o.GetApprovers():
		default:
		}
	}
}

func (cl *Client) setConnected(v bool) {
	cl.mu.Lock()
	cl.connected = v
	cl.mu.Unlock()
}

// Run keeps the tunnel up until ctx ends. Executions in flight when the tunnel drops run to completion (their
// receipts are signed and logged); their results can't be delivered, and the gateway reports them as unknown.
func (cl *Client) Run(ctx context.Context) error {
	attempt := 0
	for {
		start := time.Now()
		welcomed, err := cl.session(ctx)
		if Revoked(err) {
			err = cl.c.Certificates.revoked
		}
		cl.setConnected(false)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, errReconnect) {
			continue // the local operator re-pinned: dial again at once, against the new pin
		}
		// Only a session that stayed up resets the backoff, so a gateway that answers every Welcome with a Drain
		// (or drops at once) can't make the broker reconnect in a tight loop.
		if welcomed && time.Since(start) >= stableSession {
			attempt = 0
		}
		switch {
		case errors.Is(err, errDrained):
			cl.c.Log.Info("tunnel: drained by the gateway; reconnecting")
		case errors.Is(err, ErrIdentityChanged), errors.Is(err, ErrBindingMissing):
			cl.c.Log.Error("tunnel: the gateway failed the identity check; not connecting", "err", err)
		case err != nil:
			cl.c.Log.Warn("tunnel: disconnected", "err", err)
		}
		d := cl.backoff(attempt)
		attempt++
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// backoff returns a full-jitter delay for the attempt: uniform in [0, min(max, min·2^attempt)].
func (cl *Client) backoff(attempt int) time.Duration {
	d := cl.c.MinBackoff
	for i := 0; i < attempt && d < cl.c.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, cl.c.MaxBackoff)
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % (uint64(d) + 1)) //nolint:gosec // G115: d > 0
}

var (
	errDrained      = errors.New("tunnel: drained by the gateway")
	errReconnect    = errors.New("tunnel: reconnecting after a local repin")
	errSessionEnded = errors.New("tunnel: session ended")
)

// session runs one tunnel connection. It reports whether the gateway welcomed the broker.
func (cl *Client) session(ctx context.Context) (bool, error) {
	var permit []byte
	if cl.c.Permit != nil {
		var err error
		if permit, err = cl.c.Permit(ctx); err != nil {
			return false, err
		}
	}
	if err := cl.c.Certificates.Renew(ctx, cl.c.Gateway); err != nil {
		if cl.c.Certificates.Expired() {
			return false, fmt.Errorf("%w: %w", ErrCertificateExpired, err)
		}
		cl.c.Log.Warn("tunnel: certificate renewal failed", "err", err)
	}
	sctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	cl.mu.Lock()
	cl.end = cancel
	cl.mu.Unlock()
	defer func() {
		cl.mu.Lock()
		cl.end = nil
		cl.mu.Unlock()
	}()
	gw := cl.c.Gateway
	conn, err := gw.Dial(sctx)
	if err != nil {
		if c := context.Cause(sctx); errors.Is(c, errReconnect) {
			return false, c
		}
		return false, err
	}
	defer func() { _ = conn.Close() }()
	client := brokerv1connect.NewTunnelClient(conn.Client(), conn.Origin(), connect.WithGRPC())
	stream := client.Connect(sctx)
	s := &session{cl: cl, stream: stream, cancel: cancel, out: make(chan unit, 64), bodies: newScheduler(),
		pending: map[string]*assembly{}, running: map[string]bool{}, done: sctx.Done()}
	s.maxResponse.Store(ResponseSize(0, cl.c.MaxResponseCeiling)) // until the Welcome says
	s.maxRequest.Store(atMost(tunnelwire.DefaultMaxRequest, cl.c.MaxRequestCeiling))
	s.bodies.setWindow(tunnelwire.Window(ResponseSize(0, cl.c.MaxResponseCeiling)))
	go s.write()

	if err := s.hello(permit); err != nil {
		return false, err
	}
	if err := s.welcome(sctx); err != nil {
		return false, err
	}
	cl.setConnected(true)
	cl.mu.Lock()
	cl.cur = s
	cl.mu.Unlock()
	defer func() {
		cl.mu.Lock()
		cl.cur = nil
		cl.mu.Unlock()
	}()
	cl.c.Keys.attach(s.keysetRequest)
	defer cl.c.Keys.attach(nil)
	s.report()
	s.sendQuestionEnd(sctx)
	if w := cl.c.Watch; w != nil {
		w.Connected(sessionSender{s})
		defer w.Disconnected()
	}
	cl.c.Log.Info("tunnel: connected", "gateway", conn.Origin())

	frames := make(chan *brokerv1.GatewayFrame)
	go func() {
		defer close(frames)
		for {
			f, err := stream.Receive()
			if err != nil {
				cancel(err)
				return
			}
			select {
			case frames <- f:
			case <-sctx.Done():
				return
			}
		}
	}()
	health := time.NewTicker(cl.c.HealthInterval)
	defer health.Stop()
	renew := time.NewTicker(renewCheck)
	defer renew.Stop()
	var renewing sync.Mutex
	for {
		select {
		case <-sctx.Done():
			return true, context.Cause(sctx)
		case f, ok := <-frames:
			if !ok {
				return true, context.Cause(sctx)
			}
			if d := s.handle(ctx, f); d != nil {
				s.drain(*d)
				return true, errDrained
			}
		case ended := <-cl.c.ServiceQuestionEnds:
			if cl.questionEnd = ended; !s.sendQuestionEnd(sctx) {
				return true, context.Cause(sctx)
			}
		case <-health.C:
			// A renewal changes a slot's expiry without a change from anyone: the next report carries it.
			if d := credentialsDigest(cl.c.State.CredentialStates(), cl.c.State.ConsentReport(ctx)); d != s.credsSent() {
				s.report()
			}
			s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{
				TimeUnixMs: time.Now().UnixMilli(), Inflight: s.inflight(), Alerts: cl.c.Keys.Alerts()}}})
		case <-cl.notify:
			s.report()
		case <-renew.C:
			// A long session renews in the background; the next connection presents the new certificate.
			if cl.c.Certificates.Due() && renewing.TryLock() {
				go func() {
					defer renewing.Unlock()
					if err := cl.c.Certificates.Renew(ctx, cl.c.Gateway); err != nil {
						cl.c.Log.Warn("tunnel: certificate renewal failed", "err", err)
					}
				}()
			}
		}
	}
}

// session is one tunnel connection's state.
type session struct {
	cl         *Client
	stream     *connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame]
	cancel     context.CancelCauseFunc
	out        chan unit
	bodies     *scheduler // execution results, interleaved frame by frame within the window (results.go)
	done       <-chan struct{}
	maxRequest atomic.Uint64 // the request size: the gateway's, at most MaxRequestCeiling
	// maxResponse is the gateway's response size (Welcome.max_response_body, tunnelwire.Announced).
	maxResponse atomic.Uint64

	reporting sync.Mutex // held by report, and taken before mu

	mu      sync.Mutex
	pending map[string]*assembly // exec id → request whose body is still arriving
	running map[string]bool      // exec id → dispatched
	// cancelled are the dispatched executions the gateway cancelled before their result was queued (cancelResult).
	cancelled map[string]bool
	buffered  int // bytes held in pending bodies
	draining  bool
	wg        sync.WaitGroup
	files     streams                // streamed executions and their credit (stream.go)
	mcpBody   atomic.Bool            // the gateway's Welcome.mcp_result_body: MCP answers may follow in ExecBody frames
	creds     [32]byte               // credentialsDigest of the last report
	uploads   map[string]*uploadBody // upload steps whose body is arriving (upload.go)
}

// assembly is a request waiting for its ExecBody chunks.
type assembly struct {
	req  *brokerv1.ExecRequest
	size uint64
	seq  uint32
	body []byte
}

// unit is frames sent together (a result and its body chunks); flushed, if set, is closed once they are sent.
type unit struct {
	frames  []*brokerv1.BrokerFrame
	flushed chan struct{}
	close   bool // end the request stream after this unit; the writer stops
}

// write is the single writer of the request stream. Units are sent in order, each whole; execution results
// (s.bodies) go one frame at a time, in turn with each other and with the units, so a large answer doesn't hold back
// the others. Closing the request stream sends every result already queued first.
func (s *session) write() {
	for {
		busy := false
		select {
		case <-s.done:
			return
		case u := <-s.out:
			if !s.writeUnit(u) {
				return
			}
			busy = true
		default:
		}
		if f, fin := s.bodies.pop(); f != nil {
			if !s.sendFrame(f) {
				return
			}
			fin.finish()
			busy = true
		}
		if busy {
			continue
		}
		select {
		case <-s.done:
			return
		case u := <-s.out:
			if !s.writeUnit(u) {
				return
			}
		case <-s.bodies.wake:
		}
	}
}

// writeUnit sends one unit; false when the writer stops (a failed send, or the unit closed the request stream).
func (s *session) writeUnit(u unit) bool {
	for _, f := range u.frames {
		if !s.sendFrame(f) {
			return false
		}
	}
	if u.close {
		for f, fin := s.bodies.pop(); f != nil; f, fin = s.bodies.pop() {
			if !s.sendFrame(f) {
				return false
			}
			fin.finish()
		}
		_ = s.stream.CloseRequest()
	}
	if u.flushed != nil {
		close(u.flushed)
	}
	return !u.close
}

func (s *session) sendFrame(f *brokerv1.BrokerFrame) bool {
	if err := s.stream.Send(f); err != nil {
		// The gateway may refuse the stream before the Hello is written. Then Send has only io.EOF and the reason comes with
		// Receive, where welcome waits: ending the session here would lose it.
		if f.GetHello() == nil || !errors.Is(err, io.EOF) {
			s.cancel(fmt.Errorf("tunnel: send: %w", err))
		}
		return false
	}
	return true
}

// send queues frames to be sent together, in order. It reports false if the session ended first.
func (s *session) send(frames ...*brokerv1.BrokerFrame) bool {
	select {
	case s.out <- unit{frames: frames}:
		return true
	case <-s.done:
		return false
	}
}

// sendQuestionEnd sends the notice the client holds. An ended session leaves it to the next one: the end of a session is
// itself what ends a question, so the two often come together.
func (s *session) sendQuestionEnd(ctx context.Context) bool {
	end := s.cl.questionEnd
	if end == nil {
		return true
	}
	if ctx.Err() != nil || !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{TimeUnixMs: time.Now().UnixMilli(), ServiceQuestionEnd: end}}}) {
		return false
	}
	s.cl.questionEnd = nil
	return true
}

// closeRequest sends everything queued before it, then ends the request stream; it returns when that is done or
// the session ended.
func (s *session) closeRequest() {
	ch := make(chan struct{})
	select {
	case s.out <- unit{flushed: ch, close: true}:
	case <-s.done:
		return
	}
	select {
	case <-ch:
	case <-s.done:
	}
}

// sessionSender is the watch.Sender of one session.
type sessionSender struct{ s *session }

// SendWatchBatch sends b, chunked when its frame would exceed watchwire.MaxInlineBytes (the tunnel reads messages
// of at most 128 KiB): the header and its chunks go out as one unit, so no other batch interleaves.
func (x sessionSender) SendWatchBatch(b *brokerv1.WatchBatch) error {
	frames, err := WatchBatchFrames(b)
	if err != nil {
		return err
	}
	if !x.s.send(frames...) {
		return watch.ErrNoSession
	}
	return nil
}

// WatchBatchFrames returns the frames that carry b: b itself when it fits watchwire.MaxInlineBytes, else a header
// without pages followed by WatchBatchChunk frames. It refuses pages beyond the watchwire bounds.
func WatchBatchFrames(b *brokerv1.WatchBatch) ([]*brokerv1.BrokerFrame, error) {
	if err := watchwire.CheckBatch(b.GetCursorAfter(), b.GetPages()); err != nil {
		return nil, err
	}
	whole := &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: b}}
	if proto.Size(whole) <= watchwire.MaxInlineBytes {
		return []*brokerv1.BrokerFrame{whole}, nil
	}
	enc, err := watchwire.EncodePages(b.GetPages())
	if err != nil {
		return nil, err
	}
	chunks := watchwire.Split(enc)
	hdr := proto.CloneOf(b)
	hdr.Pages, hdr.Chunks = nil, uint32(len(chunks)) //nolint:gosec // G115: at most watchwire.MaxChunks
	frames := make([]*brokerv1.BrokerFrame, 0, len(chunks)+1)
	frames = append(frames, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatch{WatchBatch: hdr}})
	for i, c := range chunks {
		frames = append(frames, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_WatchBatchChunk{WatchBatchChunk: &brokerv1.WatchBatchChunk{
			SourceId: b.GetSourceId(), Epoch: b.GetEpoch(), Seq: b.GetSeq(), Index: uint32(i), Data: c}}})
	}
	return frames, nil
}

func (x sessionSender) SendPollSummary(p *brokerv1.PollSummary) error {
	if !x.s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_PollSummary{PollSummary: p}}) {
		return watch.ErrNoSession
	}
	return nil
}

func (s *session) keysetRequest(r *brokerv1.KeysetRequest) bool {
	return s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_KeysetRequest{KeysetRequest: r}})
}

func (s *session) hello(permit []byte) error {
	c := s.cl.c
	digest, _, err := c.State.Digest()
	if err != nil {
		return fmt.Errorf("tunnel: state digest: %w", err)
	}
	h := &brokerv1.Hello{BrokerId: c.BrokerID, Version: c.Version, ProtocolVersions: []uint32{ProtocolMajor},
		StateDigest: digest[:], Manifests: c.State.ManifestRefs(), StoreMode: "local", MaxInflight: c.MaxInflight,
		BootTimeUnix: c.Boot.Unix(), Run: c.State.Run(), ConsumerProtocol: grant.SourceUseProtocol,
		PoolPermit: permit, ReceiptVersion: grant.ReceiptV4, ServiceQuestions: 1}
	if c.Watch != nil {
		h.WatchProtocol = watch.Protocol
	}
	h.FileProtocol = verify.FileProtocol() // streamed file steps (stream.go)
	if c.State.Store().TakesOrders() {
		h.DestroyProtocol = 1
		if executor, ok := c.Exec.(interface{ StagingProtocol() uint32 }); ok {
			h.StagingProtocol = executor.StagingProtocol()
		}
		if executor, ok := c.Exec.(interface{ SealedStagingProtocol() uint32 }); ok {
			h.SealedStagingProtocol = executor.SealedStagingProtocol()
		}
	}
	if !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: h}}) {
		return errSessionEnded
	}
	return nil
}

func (s *session) welcome(ctx context.Context) error {
	type res struct {
		f   *brokerv1.GatewayFrame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := s.stream.Receive()
		ch <- res{f, err}
	}()
	t := time.NewTimer(welcomeTimeout)
	defer t.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return fmt.Errorf("tunnel: connect: %w", r.err)
		}
		w := r.f.GetWelcome()
		if w == nil {
			return errors.New("tunnel: the gateway did not answer Hello with Welcome")
		}
		if w.GetSelected() != ProtocolMajor {
			return fmt.Errorf("tunnel: the gateway selected protocol %d; this broker speaks %d", w.GetSelected(), ProtocolMajor)
		}
		s.mcpBody.Store(w.GetMcpResultBody())
		if s.cl.c.ServiceQuestions != nil {
			seconds := w.GetServiceQuestionRetentionSeconds()
			if seconds == 0 {
				seconds = 24 * 60 * 60
			}
			seconds = min(seconds, 365*24*60*60)
			s.cl.c.ServiceQuestions(w.GetServiceQuestions(), time.Duration(seconds)*time.Second)
		}
		maxr := ResponseSize(w.GetMaxResponseBody(), s.cl.c.MaxResponseCeiling)
		if gw := tunnelwire.Announced(w.GetMaxResponseBody()); maxr < gw {
			s.cl.c.Log.Info("tunnel: the response size is this broker's ceiling, below the gateway's",
				"gateway_bytes", gw, "ceiling_bytes", maxr)
		}
		s.maxResponse.Store(maxr)
		s.bodies.setWindow(tunnelwire.Window(maxr))
		if s.cl.c.MaxResponse != nil {
			s.cl.c.MaxResponse(maxr)
		}
		maxReq, maxHeaders := tunnelwire.RequestLimits(w.GetMaxRequestBody(), w.GetMaxRequestHeaders())
		if own := atMost(maxReq, s.cl.c.MaxRequestCeiling); own < maxReq {
			s.cl.c.Log.Info("tunnel: the request size is this broker's ceiling, below the gateway's",
				"gateway_bytes", maxReq, "ceiling_bytes", own)
			maxReq = own
		}
		s.maxRequest.Store(maxReq)
		if s.cl.c.RequestLimits != nil {
			s.cl.c.RequestLimits(maxReq, maxHeaders)
		}
		if s.cl.c.State != nil {
			s.cl.c.State.SetGatewayFileProtocol(w.GetFileProtocol()) // gates file fields (state/local.go)
			s.cl.c.State.SetApproverOffer(w.GetApprovers())          // 26: offered, pinned only by the local operator
		}
		if s.cl.c.FileProtocol != nil {
			s.cl.c.FileProtocol(w.GetFileProtocol())
		}
		if s.cl.c.ReceiptVersion != nil {
			s.cl.c.ReceiptVersion(w.GetReceiptVersion())
		}
		if cb := w.GetOauthCallback(); cb != "" && s.cl.c.OAuthCallback != nil {
			s.cl.c.OAuthCallback(cb)
		}
		if st := w.GetServerTimeUnixMs(); st > 0 && s.cl.c.GatewayClock != nil {
			s.cl.c.GatewayClock(time.Until(time.UnixMilli(st)))
		}
		return nil
	case <-t.C:
		s.cancel(errors.New("tunnel: no Welcome"))
		return errors.New("tunnel: the gateway did not answer Hello")
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// report sends a StateReport; its outcomes are requeued if it can't be sent. One at a time, from building to queueing: the
// gateway takes the last report as the present state, so an older one mustn't overtake.
func (s *session) report() {
	s.reporting.Lock()
	defer s.reporting.Unlock()
	rep, err := s.cl.c.State.Report()
	if err != nil {
		s.cl.c.Log.Warn("tunnel: state report", "err", err)
		return
	}
	if !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: rep}}) {
		s.cl.c.State.Requeue(rep.GetChanges())
		return
	}
	d := credentialsDigest(rep.GetCredentials(), rep.GetConsents())
	s.mu.Lock()
	s.creds = d
	s.mu.Unlock()
}

func (s *session) credsSent() [32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.creds
}

// credentialsDigest identifies what a report says of the credentials and their consents, without the number of the report
// (deterministic encoding).
func credentialsDigest(cs []*brokerv1.CredentialSlotState, consents *brokerv1.ConsentReport) [32]byte {
	h := sha256.New()
	add := func(m proto.Message) {
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		_ = binary.Write(h, binary.BigEndian, uint32(len(b))) //nolint:gosec // G115: a small message
		h.Write(b)
	}
	for _, c := range cs {
		add(c)
	}
	if consents != nil {
		add(&brokerv1.ConsentReport{Slots: consents.GetSlots(), SignIns: consents.GetSignIns()})
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (s *session) inflight() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint32(len(s.pending) + int(s.cl.running.Load())) //nolint:gosec // G115: bounded by MaxInflight
}

// handle processes one gateway frame. It returns the Drain deadline when the gateway asks the broker to drain.
func (s *session) handle(ctx context.Context, f *brokerv1.GatewayFrame) *time.Duration {
	switch fr := f.GetFrame().(type) {
	case *brokerv1.GatewayFrame_Exec:
		s.exec(ctx, fr.Exec)
	case *brokerv1.GatewayFrame_Body:
		s.body(ctx, fr.Body)
	case *brokerv1.GatewayFrame_Cancel:
		s.cancelExec(fr.Cancel.GetExecId())
	case *brokerv1.GatewayFrame_BodyCredit:
		s.files.grant(fr.BodyCredit) // stream.go
	case *brokerv1.GatewayFrame_Keyset:
		if err := s.cl.c.Keys.Accept(fr.Keyset.GetDocument()); err != nil {
			s.cl.c.Log.Warn("tunnel: keyset refused", "err", err)
		}
	case *brokerv1.GatewayFrame_Change:
		s.cl.c.State.Apply(ctx, fr.Change)
		s.report()
	case *brokerv1.GatewayFrame_ServiceQuestionDrop:
		if drop := s.cl.c.DropServiceQuestion; drop != nil {
			drop(fr.ServiceQuestionDrop.GetContinuation())
		}
	case *brokerv1.GatewayFrame_WatchAck:
		if w := s.cl.c.Watch; w != nil {
			w.Ack(fr.WatchAck)
		}
	case *brokerv1.GatewayFrame_SourceRenew:
		if w := s.cl.c.Watch; w != nil {
			w.Renew(fr.SourceRenew)
		}
	case *brokerv1.GatewayFrame_ApproverOffer:
		s.cl.approverOffer(fr.ApproverOffer) // 26: the answer to RefreshApprovers
	case *brokerv1.GatewayFrame_RecordRequest:
		id := fr.RecordRequest.GetConnectionId()
		obj, revision, none, err := s.cl.c.State.RecordObject(id)
		if err != nil {
			s.cl.c.Log.Warn("tunnel: record request", "err", err)
			return nil
		}
		s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_RecordAnswer{RecordAnswer: &brokerv1.RecordAnswer{
			ConnectionId: id, Object: obj, RecordRevision: revision, NoConnection: none}}})
	case *brokerv1.GatewayFrame_EntryNumberRequest:
		q := fr.EntryNumberRequest
		a := &brokerv1.EntryNumber{RequestId: q.GetRequestId()}
		var err error
		if a.Number, err = s.cl.c.State.EntryNumber(q.GetConnectionId(), q.GetSlot()); err != nil {
			a.Code = state.Code(err)
		}
		s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_EntryNumber{EntryNumber: a}})
	case *brokerv1.GatewayFrame_Drain:
		d := time.Duration(fr.Drain.GetDeadlineMs()) * time.Millisecond
		if d <= 0 || d > MaxDrain {
			d = MaxDrain
		}
		return &d
	}
	return nil
}

func (s *session) refuse(id, code string) {
	s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{
		ExecId: id, Status: brokerv1.ExecResult_REFUSED, Refusal: code}}})
}

// refuseBusy refuses an exec the session can't take now (draining, max_inflight, buffered bodies) with
// rate_limited, a short wait and a log line (every rate_limited refusal carries both).
func (s *session) refuseBusy(id, reason string) {
	s.cl.c.Log.Warn("request refused: rate_limited", "reason", reason, "retry_after", ceiling.BusyRetry)
	s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{
		ExecId: id, Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited,
		RetryAfterMs: uint32(ceiling.BusyRetry / time.Millisecond)}}})
}

func (s *session) exec(ctx context.Context, req *brokerv1.ExecRequest) {
	id := req.GetExecId()
	if id == "" || len(id) > 128 {
		return // nothing to correlate an answer with
	}
	s.mu.Lock()
	switch {
	case s.pending[id] != nil || s.running[id]:
		// A duplicate of a live exec id: an answer under that id would read as the original's (which may be a
		// running write), so the duplicate gets none.
		s.mu.Unlock()
		s.cl.c.Log.Warn("tunnel: duplicate exec id ignored")
		return
	case s.draining:
		s.mu.Unlock()
		s.refuseBusy(id, "draining")
		return
	case len(s.pending)+int(s.cl.running.Load()) >= int(s.cl.c.MaxInflight):
		s.mu.Unlock()
		s.refuseBusy(id, "max_inflight")
		return
	}
	if isUpload(req) { // upload.go: dispatched now, its body streams under credit
		s.startUpload(ctx, req)
		return
	}
	size := req.GetHttp().GetBodySize() + req.GetMail().GetBodySize() // a oneof: at most one is set
	if size == 0 {
		s.running[id] = true
		s.cl.running.Add(1)
		s.mu.Unlock()
		s.dispatch(ctx, req, nil)
		return
	}
	if size > s.maxRequest.Load() || s.buffered+int(size) > MaxBufferedRequestBytes { //nolint:gosec // G115: at most MaxMaxRequest, checked first
		s.mu.Unlock()
		if size > s.maxRequest.Load() {
			s.refuse(id, grant.RefusalRequestMismatch)
		} else {
			s.refuseBusy(id, "buffered request bodies")
		}
		return
	}
	s.buffered += int(size) //nolint:gosec // G115: bounded by MaxMaxRequest
	s.pending[id] = &assembly{req: req, size: size}
	s.mu.Unlock()
}

// body appends a request body chunk: chunks arrive in order, each ≤ ChunkSize, and the total is the declared size.
func (s *session) body(ctx context.Context, b *brokerv1.ExecBody) {
	if s.uploadFrame(b) { // upload.go
		return
	}
	id := b.GetExecId()
	s.mu.Lock()
	a := s.pending[id]
	if a == nil {
		s.mu.Unlock()
		return
	}
	bad := b.GetSeq() != a.seq || len(b.GetData()) > ChunkSize ||
		uint64(len(a.body))+uint64(len(b.GetData())) > a.size ||
		(b.GetLast() && uint64(len(a.body))+uint64(len(b.GetData())) != a.size)
	if bad {
		delete(s.pending, id)
		s.buffered -= int(a.size) //nolint:gosec // G115: bounded by MaxMaxRequest
		s.mu.Unlock()
		s.refuse(id, grant.RefusalRequestMismatch)
		return
	}
	a.body = append(a.body, b.GetData()...)
	a.seq++
	if !b.GetLast() {
		s.mu.Unlock()
		return
	}
	delete(s.pending, id)
	s.buffered -= int(a.size) //nolint:gosec // G115: bounded by MaxMaxRequest
	s.running[id] = true
	s.cl.running.Add(1)
	s.mu.Unlock()
	s.dispatch(ctx, a.req, a.body)
}

// cancelExec drops a request whose body is still arriving. Once dispatched, an execution is not aborted: it may
// already have reached the service, and its outcome is whatever happens (06 Failure behaviour). A request still held
// for its rate tokens is the exception: it hasn't been sent, so it ends.
func (s *session) cancelExec(id string) {
	// A request held for its rate tokens hasn't reached the service: it ends, refused (06 Held requests). Its result
	// is then dropped below as any dispatched execution's.
	if hc, ok := s.cl.c.Exec.(interface{ CancelHeld(string) bool }); ok {
		hc.CancelHeld(id)
	}
	if s.files.cancel(id) { // a streamed execution stops, and its trailer says canceled (stream.go)
		return
	}
	if s.cancelUpload(id) { // the upload's body breaks before its end (upload.go)
		return
	}
	if s.cancelResult(id) { // a dispatched execution: its result is dropped and frees the window (results.go)
		return
	}
	s.mu.Lock()
	a := s.pending[id]
	if a != nil {
		delete(s.pending, id)
		s.buffered -= int(a.size) //nolint:gosec // G115: bounded by MaxMaxRequest
	}
	s.mu.Unlock()
	if a != nil {
		s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{
			ExecId: id, Status: brokerv1.ExecResult_FAILED}}})
	}
}

// dispatch runs an execution. Its context is the client's, not the session's: a tunnel drop doesn't abort a call
// that may already have reached the service, and its receipt is still signed and logged.
func (s *session) dispatch(ctx context.Context, req *brokerv1.ExecRequest, body []byte) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.cl.running.Add(-1)
		res := s.cl.c.Exec.Exec(ctx, req, body)
		if res.Stream != nil {
			s.pump(ctx, req.GetExecId(), res) // stream.go
		} else {
			frames := resultFrames(req.GetExecId(), res, s.mcpBody.Load(), s.maxResponse.Load())
			sent := s.sendResult(req.GetExecId(), frames)
			if res.Sent != nil {
				if frames[0].GetResult().GetStatus() != brokerv1.ExecResult_OK {
					sent = verify.NotSent // one too large left without the question
				}
				res.Sent(sent)
			}
		}
		if req.GetCredential() != nil {
			s.report() // a slot may have been filled or renewed: the gateway shows it
		}
		s.mu.Lock()
		delete(s.running, req.GetExecId())
		delete(s.cancelled, req.GetExecId())
		s.mu.Unlock()
	}()
}

// resultFrames returns the result and its body in ExecBody chunks (none for an empty body). An MCP answer too large
// to travel inside the result frame follows in ExecBody chunks too (McpResult.result_size) when the gateway takes
// that (mcpBody); otherwise, for any result frame that would still exceed MaxFrame, and for a body larger than the
// gateway's response size maxResponse (one read under an earlier session's), the result fails alone with
// response_too_large: sending it would end the session and every execution in flight on it, or the gateway would
// refuse it. The call already ran, so an answer lost that way is UNKNOWN_OUTCOME (a write may have changed
// something), as the receipt says it ran; a result that was already not OK keeps its status.
func resultFrames(id string, res verify.Result, mcpBody bool, maxResponse uint64) []*brokerv1.BrokerFrame {
	fr := res.Frame
	if fr == nil {
		fr = &brokerv1.ExecResult{Status: brokerv1.ExecResult_FAILED}
	}
	fr.ExecId = id
	body := res.Body
	if m := fr.GetMcp(); m != nil && len(body) == 0 && len(m.GetResult()) > ChunkSize && mcpBody {
		body = m.GetResult()
		fr.Mcp = &brokerv1.McpResult{ResultSize: uint64(len(body))}
	}
	if uint64(len(body)) > maxResponse ||
		proto.Size(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: fr}}) > MaxFrame {
		st, code := fr.GetStatus(), fr.GetRefusal()
		if st == brokerv1.ExecResult_OK {
			st, code = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalResponseTooLarge
		}
		fr = &brokerv1.ExecResult{ExecId: id, Status: st, Refusal: code, Receipt: fr.GetReceipt(),
			ReceiptOpening: fr.GetReceiptOpening()} // kept nowhere else: without it the entry could never be compared
		if proto.Size(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: fr}}) > MaxFrame {
			fr.Receipt, fr.ReceiptOpening = nil, nil // a receipt alone would be reported as one whose content is missing
		}
		body = nil
	}
	out := []*brokerv1.BrokerFrame{{Frame: &brokerv1.BrokerFrame_Result{Result: fr}}}
	for seq := uint32(0); len(body) > 0; seq++ {
		n := min(len(body), ChunkSize)
		out = append(out, &brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{
			ExecId: id, Seq: seq, Data: body[:n], Last: n == len(body)}}})
		body = body[n:]
	}
	return out
}

// drain stops taking executions and waits for running ones up to d, so their results are delivered.
func (s *session) drain(d time.Duration) {
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	case <-s.done:
	}
	// Deliver what the finished executions queued, end the request stream and give the gateway a moment to close.
	s.closeRequest()
	t2 := time.NewTimer(5 * time.Second)
	defer t2.Stop()
	select {
	case <-s.done:
	case <-t2.C:
	}
}
