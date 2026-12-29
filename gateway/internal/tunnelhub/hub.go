// Package tunnelhub serves the broker tunnel (06 Transport, Registration, Messages): Register with join tokens,
// the long-lived Connect stream over mTLS, certificate renewal, and the router (core.BrokerRouter) that sends
// executions and change proposals down the connected sessions.
//
// A session starts with the broker's Hello, checked against its client certificate and its broker record (active,
// not revoked), and the gateway's Welcome. Executions are correlated by exec_id; request bodies go down in chunks of
// at most 64 KiB, response bodies come back the same way after the ExecResult. A session that ends after an
// execution was sent answers it UNKNOWN_OUTCOME: the broker may have reached the service (06 Failure behaviour).
package tunnelhub

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/tunnelwire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Limits of the tunnel (06 Messages).
const (
	ChunkSize      = 64 << 10         // body chunk
	HelloTimeout   = 30 * time.Second // the first frame
	ProtocolMajor  = 1
	sendBuffer     = 64
	maxInflightCap = 1024
)

// DefaultSendTimeout is the default of Config.SendTimeout.
const DefaultSendTimeout = 30 * time.Second

// InflightLimitDetail is the detail of the rate_limited error a call gets when its broker already has as many calls
// and streams in flight as its hello allows: the broker's own limit, not the service's (the health view tells them
// apart by it).
const InflightLimitDetail = "the broker is at its in-flight limit"

// inflightRetry is the retry delay of InflightLimitDetail: a slot frees when a call in flight ends (every rate_limited
// refusal carries a wait).
const inflightRetry = time.Second

func inflightLimited() error {
	return &kelso.Error{Code: problem.RateLimited, Detail: InflightLimitDetail, RetryAfter: inflightRetry}
}

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// StateSink is told what a broker reports about its local state: every StateReport (object digests and change
// outcomes, including connections the local operator created) after its session's Hello (routing updates the
// connection records).
type StateSink interface {
	BrokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, r *brokerv1.StateReport) error
}

// Config configures a Hub.
type Config struct {
	Workspace core.WorkspaceID // the gateway's one workspace
	Tx        Tx
	Data      DataKeys  // seals the broker CA key
	Grant     GrantKeys // the grant keys the keyset publishes
	// GID is the gateway identity hash (ADR-0025) the trust bundle carries.
	GID []byte
	// State receives StateReports; optional.
	State StateSink
	// Instance names this gateway instance in broker_sessions.
	Instance string
	Clock    core.Clock
	Log      *slog.Logger
	// MaxResponse is the largest response body the hub assembles, in bytes: an HTTP response's body or an MCP answer
	// (06 Transport). It is told to every broker in Welcome (max_response_body), which reads no more than it from a
	// service, so the two can't disagree; a larger answer fails that execution alone (response_too_large). 0:
	// tunnelwire.DefaultMaxResponse; otherwise within tunnelwire.CheckMaxResponse's bounds.
	MaxResponse uint64
	// MaxRequest is the largest request body of one execution and MaxHeaders its HTTP headers' names and values
	// together, in bytes. Welcome tells both to every broker. 0: tunnelwire.DefaultMaxRequest and DefaultMaxHeaders;
	// otherwise within the bounds of tunnelwire.CheckMaxRequest and CheckMaxHeaders.
	MaxRequest, MaxHeaders uint64
	// SendTimeout is how long one frame to a broker may wait to be written. A broker that reads nothing for that long
	// loses its session. 0: DefaultSendTimeout.
	SendTimeout time.Duration
	// OAuthCallback is the gateway's OAuth callback URL (its public origin + "/oauth/callback"), told to every
	// broker in Welcome: the redirect URI its authorization requests name. Empty: Welcome names none.
	OAuthCallback string

	// Optional hooks. Intake takes WatchBatch and PollSummary frames; without it a batch is refused with a log line and
	// never acked, so the broker keeps its cursor and re-sends. Sources is told when a broker connects
	// (SourceManager.BrokerUp) to replay its sources; a broker whose Hello.watch_protocol is 0 gets none, and SOURCE
	// proposals to it are refused here with "unsupported".
	Intake  core.WatchIntake
	Sources core.SourceManager
}

// Hub is the tunnel hub. It is safe for concurrent use.
type Hub struct {
	cfg   Config
	trust *trust

	mu        sync.Mutex
	sessions  map[core.BrokerID]*session
	approverF func(ctx context.Context) (brokerlocal.ApproverSet, error)
}

// SetApprovers sets where the approver set comes from (26 Pinned approvers): RegisterResult and Welcome carry it.
// Without it, they carry none. Set before serving.
func (h *Hub) SetApprovers(f func(ctx context.Context) (brokerlocal.ApproverSet, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.approverF = f
}

// approvers returns the encoded approver set to send, or nil (none known, none set, or an error, which is logged:
// a broker then simply gets no set, and nothing is pinned or offered).
func (h *Hub) approvers(ctx context.Context) []byte {
	h.mu.Lock()
	f := h.approverF
	h.mu.Unlock()
	if f == nil {
		return nil
	}
	set, err := f(ctx)
	if err == nil && len(set.Approvers) == 0 {
		return nil
	}
	var b []byte
	if err == nil {
		b, err = brokerlocal.MarshalApproverSet(set)
	}
	if err != nil {
		h.cfg.Log.WarnContext(ctx, "approver set", "err", err)
		return nil
	}
	return b
}

// Management returns what a connected broker reported of its management mode and locks (27); a broker that is
// connected but hasn't reported is remote. ok is false when the broker isn't connected.
func (h *Hub) Management(wsp core.WorkspaceID, brk core.BrokerID) (Management, bool) {
	if wsp != h.cfg.Workspace {
		return Management{}, false
	}
	h.mu.Lock()
	ss := h.sessions[brk]
	h.mu.Unlock()
	if ss == nil {
		return Management{}, false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	m := ss.management
	if m.Mode == "" {
		m.Mode = brokerlocal.ModeRemote
	}
	m.Locks = maps.Clone(m.Locks)             // the Lock values share no mutable state: Max is replaced, never changed
	m.Credentials = maps.Clone(m.Credentials) // each report replaces the slices, never changes them
	if m.Locks == nil {
		m.Locks = map[string]Lock{}
	}
	return m, true
}

// PinnedBy lists the connected brokers that reported the credential id cred pinned (26 Pinned approvers), sorted.
func (h *Hub) PinnedBy(wsp core.WorkspaceID, cred []byte) []core.BrokerID {
	if wsp != h.cfg.Workspace || len(cred) == 0 {
		return nil
	}
	h.mu.Lock()
	ss := make([]*session, 0, len(h.sessions))
	for _, s := range h.sessions {
		ss = append(ss, s)
	}
	h.mu.Unlock()
	var out []core.BrokerID
	for _, s := range ss {
		s.mu.Lock()
		if slices.ContainsFunc(s.approverCreds, func(c []byte) bool { return bytes.Equal(c, cred) }) {
			out = append(out, s.brk)
		}
		s.mu.Unlock()
	}
	slices.Sort(out)
	return out
}

// ApproverCreds returns the credential ids a connected broker reported pinned (26 Pinned approvers); ok is false
// when the broker isn't connected or hasn't reported yet (an older broker never does).
func (h *Hub) ApproverCreds(wsp core.WorkspaceID, brk core.BrokerID) ([][]byte, bool) {
	if wsp != h.cfg.Workspace {
		return nil, false
	}
	h.mu.Lock()
	ss := h.sessions[brk]
	h.mu.Unlock()
	if ss == nil {
		return nil, false
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.approverCreds == nil {
		return nil, false
	}
	return slices.Clone(ss.approverCreds), true
}

var _ core.BrokerRouter = (*Hub)(nil)

// New returns a Hub.
func New(cfg Config) (*Hub, error) {
	if cfg.Workspace == "" || cfg.Tx == nil || cfg.Data == nil || cfg.Grant == nil || len(cfg.GID) != 32 {
		return nil, errors.New("tunnelhub: Workspace, Tx, Data, Grant and a 32-byte GID are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Instance == "" {
		cfg.Instance = "gateway"
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = DefaultSendTimeout
	}
	if cfg.MaxResponse == 0 {
		cfg.MaxResponse = tunnelwire.DefaultMaxResponse
	}
	if err := tunnelwire.CheckMaxResponse(cfg.MaxResponse); err != nil {
		return nil, fmt.Errorf("tunnelhub: MaxResponse: %w", err)
	}
	if cfg.MaxRequest == 0 {
		cfg.MaxRequest = tunnelwire.DefaultMaxRequest
	}
	if err := tunnelwire.CheckMaxRequest(cfg.MaxRequest); err != nil {
		return nil, fmt.Errorf("tunnelhub: MaxRequest: %w", err)
	}
	if cfg.MaxHeaders == 0 {
		cfg.MaxHeaders = tunnelwire.DefaultMaxHeaders
	}
	if err := tunnelwire.CheckMaxHeaders(cfg.MaxHeaders); err != nil {
		return nil, fmt.Errorf("tunnelhub: MaxHeaders: %w", err)
	}
	h := &Hub{cfg: cfg, sessions: map[core.BrokerID]*session{}}
	h.trust = &trust{tx: cfg.Tx, data: cfg.Data, grant: cfg.Grant, gid: cfg.GID, now: cfg.Clock.Now}
	return h, nil
}

// MaxResponse returns the largest response body the hub assembles (Config.MaxResponse).
func (h *Hub) MaxResponse() uint64 { return h.cfg.MaxResponse }

// TrustBundle returns the workspace's trust bundle and its hash (what a join token commits to).
func (h *Hub) TrustBundle(ctx context.Context) ([]byte, []byte, error) {
	return h.trust.bundle(ctx, h.cfg.Workspace)
}

// CA returns the workspace broker CA certificate (the mTLS client CA).
func (h *Hub) CA(ctx context.Context) (*x509.Certificate, error) {
	c, err := h.trust.loadCA(ctx, h.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	return c.cert, nil
}

// Keyset returns the current signed keyset document.
func (h *Hub) Keyset(ctx context.Context) ([]byte, error) {
	return h.trust.keyset(ctx, h.cfg.Workspace)
}

// Connected lists the brokers with a live session.
func (h *Hub) Connected() []core.BrokerID {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.BrokerID, 0, len(h.sessions))
	for b := range h.sessions {
		out = append(out, b)
	}
	slices.Sort(out)
	return out
}

func (h *Hub) session(wsp core.WorkspaceID, brk core.BrokerID) (*session, error) {
	if wsp != h.cfg.Workspace {
		return nil, kelso.New(problem.BrokerUnavailable, "")
	}
	h.mu.Lock()
	s := h.sessions[brk]
	h.mu.Unlock()
	if s == nil {
		return nil, kelso.New(problem.BrokerUnavailable, "the broker is not connected")
	}
	return s, nil
}

// Disconnect ends a broker's session (revocation).
func (h *Hub) Disconnect(brk core.BrokerID) {
	h.mu.Lock()
	s := h.sessions[brk]
	h.mu.Unlock()
	if s != nil {
		s.close()
	}
}

// Pick chooses the broker that executes for a connection: the broker holding the connection's record when it is
// connected, otherwise (no record yet) the connected broker of the connection's group with the fewest executions in
// flight. broker_unavailable when there is none.
func (h *Hub) Pick(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (core.BrokerID, error) {
	if wsp != h.cfg.Workspace {
		return "", kelso.New(problem.BrokerUnavailable, "")
	}
	var row store.Connection
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(wsp), string(con))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "connection")
		}
		row = rows[0]
		return nil
	}); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if row.BrokerID != nil {
		if s := h.sessions[core.BrokerID(*row.BrokerID)]; s != nil {
			return s.brk, nil
		}
		return "", kelso.New(problem.BrokerUnavailable, "the broker holding the connection is not connected")
	}
	var best *session
	for _, s := range h.sessions {
		if s.group != row.BrokerGroupID {
			continue
		}
		if best == nil || s.inflight() < best.inflight() || (s.inflight() == best.inflight() && s.brk < best.brk) {
			best = s
		}
	}
	if best == nil {
		return "", kelso.New(problem.BrokerUnavailable, "no broker of the connection's group is connected")
	}
	return best.brk, nil
}

// Execute sends one execution with its body and waits for the result and the response body.
func (h *Hub) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	if req.Exec == nil || req.Exec.GetExecId() == "" {
		return core.ExecResult{}, kelso.New(problem.Internal, "")
	}
	if uint64(len(req.Body)) > h.cfg.MaxRequest {
		return core.ExecResult{}, kelso.New(problem.InvalidInput, "request body too large")
	}
	var headers uint64
	for _, kv := range req.Exec.GetHttp().GetHeaders() {
		headers += uint64(len(kv.GetName()) + len(kv.GetValue()))
	}
	if headers > h.cfg.MaxHeaders {
		return core.ExecResult{}, kelso.New(problem.InvalidInput, "request headers too large")
	}
	s, err := h.session(req.Workspace, req.Broker)
	if err != nil {
		return core.ExecResult{}, err
	}
	if err := filePeer(req.Exec.GetGrant(), s.hello.GetFileProtocol()); err != nil { // files.go
		return core.ExecResult{}, err
	}
	res, err := s.execute(ctx, req)
	if err == nil {
		res.Manifests = maps.Clone(s.manifests)
	}
	return res, err
}

// Propose sends a change proposal and waits for its outcome in a StateReport.
func (h *Hub) Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (*brokerv1.ChangeOutcome, error) {
	if p == nil {
		return nil, kelso.New(problem.Internal, "")
	}
	if p.GetChangeId() == "" {
		p.ChangeId = ids.New(ids.PrefixChange)
	}
	s, err := h.session(wsp, brk)
	if err != nil {
		return nil, err
	}
	if p.GetKind() == brokerv1.ChangeProposal_SOURCE && s.hello.GetWatchProtocol() == 0 {
		return &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: "refused", Code: brokerlocal.CodeUnsupported,
			Kind: p.GetKind()}, nil
	}
	return s.propose(ctx, p)
}

// RenewSource sends a SourceRenew to a connected broker that speaks the watch protocol. The broker clamps exp to at
// most 24 hours after it receives it and ignores unknown or lapsed sources.
func (h *Hub) RenewSource(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, r *brokerv1.SourceRenew) error {
	s, err := h.session(wsp, brk)
	if err != nil {
		return err
	}
	if s.hello.GetWatchProtocol() == 0 {
		return kelso.New(problem.BrokerUpgradeNeeded, "watch_protocol")
	}
	return s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_SourceRenew{SourceRenew: r}})
}

// Offer sends a change proposal without waiting for its outcome: a CREDENTIAL proposal is held by the broker until
// the grant naming its change id arrives (06 Putting a credential in), and its outcome follows that execution.
func (h *Hub) Offer(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) error {
	if p == nil || p.GetChangeId() == "" {
		return kelso.New(problem.Internal, "")
	}
	s, err := h.session(wsp, brk)
	if err != nil {
		return err
	}
	if err := s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Change{Change: p}}); err != nil {
		if errors.Is(err, errClosed) {
			return kelso.New(problem.BrokerUnavailable, "the broker disconnected")
		}
		return err
	}
	return nil
}

func (h *Hub) add(s *session) {
	h.mu.Lock()
	old := h.sessions[s.brk]
	h.sessions[s.brk] = s
	h.mu.Unlock()
	if old != nil {
		// A broker has one session per gateway instance; the newer one wins (the old one is half-dead).
		old.close()
	}
}

func (h *Hub) remove(s *session) {
	h.mu.Lock()
	if h.sessions[s.brk] == s {
		delete(h.sessions, s.brk)
	}
	h.mu.Unlock()
}
