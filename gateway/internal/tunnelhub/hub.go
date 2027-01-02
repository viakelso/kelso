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
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/tunnelwire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Limits of the tunnel (06 Messages).
const (
	ChunkSize      = 64 << 10         // body chunk
	HelloTimeout   = 30 * time.Second // the first frame
	ProtocolMajor  = 1
	sendBuffer     = 64
	maxInflightCap = 1024 // calls and streams in flight at one broker, whatever its Hello says
)

// DefaultSendTimeout is the default of Config.SendTimeout.
const DefaultSendTimeout = 30 * time.Second

// DefaultRecheck is the default of Config.Recheck.
const DefaultRecheck = time.Minute

// DefaultRecheckLimit is the default of Config.RecheckLimit: long enough that a restart or a failover of the database
// ends no session.
const DefaultRecheckLimit = 5 * time.Minute

// DefaultAskAgain is the default of Config.AskAgain.
const DefaultAskAgain = 30 * time.Second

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

// Locators finds the workspace of a credential that names none, and keeps which role a key has (store.Identity).
type Locators interface {
	// ClaimKey claims a key for a role and a record, unless it was claimed before, and returns the claim that holds.
	ClaimKey(ctx context.Context, wsp ids.WorkspaceID, key, role, record string, now time.Time) (store.KeyClaim, error)
	AddLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID, expires *time.Time) error
	Locate(ctx context.Context, kind store.LocatorKind, publicID string) (ids.WorkspaceID, error)
	Located(ctx context.Context, kind store.LocatorKind) ([]string, error)
	KeepLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID) error
	DropLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID) error
}

// StateSink is told what a broker reports about its local state: every StateReport (object digests and change
// outcomes, including connections the local operator created) after its session's Hello (routing updates the
// connection records). run is the broker's, as core.ExecResult.Run. What they return is left to do at the broker, which the session does (records.go).
type StateSink interface {
	BrokerState(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, r *brokerv1.StateReport) (core.RecordFollowUp, error)
	// BrokerRecord records the encoded record a broker answered with when it was asked for connection con's, and its place.
	// core.ErrRecordRefused: asking for the same record again is no use.
	BrokerRecord(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string, object []byte, at core.RecordPlace) (core.RecordFollowUp, error)
	// Disabling returns the proposal that disables con at the broker, one of RecordFollowUp.Disable, or nil when nothing is
	// to be sent any more. stop names the disabling it is for. later: the broker's record isn't known at the moment.
	Disabling(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string) (p *brokerv1.ChangeProposal, stop int64, later bool, err error)
	// BrokerDisabled is told that the broker disabled con as the gateway asked, or that it has no such connection (d.Deleted).
	BrokerDisabled(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con string, d core.Disabled) error
}

// Config configures a Hub.
type Config struct {
	// ServiceQuestions is enabled only with the complete person-answering path. Zero advertises none.
	ServiceQuestions         uint32
	ServiceQuestionRetention time.Duration
	// QuestionRun ends pending live questions from earlier broker runs. QuestionEnd handles one best-effort
	// end notice, scoped to the authenticated session's existing run number.
	QuestionRun func(context.Context, core.WorkspaceID, core.BrokerID, int64) error
	QuestionEnd func(context.Context, core.WorkspaceID, core.BrokerID, int64, *brokerv1.ServiceQuestionEnd) error
	Tx          Tx
	Locators    Locators  // finds the workspace of a join token and of a broker CA
	Data        DataKeys  // seals the broker CA keys
	Grant       GrantKeys // the grant keys the keyset publishes
	// Pools are the broker pools and whose stores they hold. nil: this gateway takes no pool.
	Pools *brokerpools.Records
	// StoreEnrolled runs after both sides of a pool store's enrolment have committed.
	StoreEnrolled func(context.Context, core.WorkspaceID) error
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
	// Recheck is how often a session's admission is read again: its CA is still its workspace's, its broker active and
	// in its group. While the store answers, it bounds how long a session outlives a change another process made. 0:
	// DefaultRecheck.
	Recheck time.Duration
	// RecheckLimit ends a session whose admission couldn't be confirmed for that long, whatever the store does. 0:
	// DefaultRecheckLimit.
	RecheckLimit time.Duration
	// AskAgain is how long the hub waits before it asks a broker again for a record it could not store, and before it looks
	// again at a disabling whose record wasn't known. 0: DefaultAskAgain.
	AskAgain time.Duration
	// MaxSessions is how many broker sessions the hub holds. 0: DefaultMaxSessions.
	MaxSessions int
	// ResponseMemory is the memory for responses on their way through the hub, in bytes: past it, a workspace that has
	// its part gets no new call through. 0: eight of a session's windows, at least 320 MiB.
	ResponseMemory uint64
	// OAuthCallback is the gateway's OAuth callback URL (its public origin + "/oauth/callback"), told to every
	// broker in Welcome: the redirect URI its authorization requests name. Empty: Welcome names none.
	OAuthCallback string

	// CertLife is the life of the certificates the hub issues. Only the end-to-end test build sets it. 0: CertLife.
	CertLife time.Duration
	// Audit records a broker that came back with an expired certificate or a new join token. nil: neither is recorded.
	Audit core.AuditLog

	// Optional hooks. Intake takes WatchBatch and PollSummary frames; without it a batch is refused with a log line and
	// never acked, so the broker keeps its cursor and re-sends. Sources is told when a broker connects
	// (SourceManager.BrokerUp) to replay its sources; a broker whose Hello.watch_protocol is 0 gets none, and SOURCE
	// proposals to it are refused here with "unsupported".
	Intake  core.WatchIntake
	Sources core.SourceManager
	// Presence is told the workspace of a broker that connected or went. It must not block.
	Presence func(core.WorkspaceID)

	// expiryTimer makes the timer that fires when a session's certificate expires. Only tests set it. nil: time.NewTimer.
	expiryTimer func(time.Duration) *time.Timer
}

// Hub is the tunnel hub. It is safe for concurrent use.
type Hub struct {
	cfg       Config
	trust     *trust
	responses *memory

	mu        sync.Mutex
	sessions  map[sessionKey]*session
	refusals  map[sessionKey]*refusal // refusals.go
	lateAsks  map[sessionKey]lateAsk  // service.go
	attempts  uint64                  // how many attempts to open a session began
	approverF func(ctx context.Context, wsp core.WorkspaceID) (brokerlocal.ApproverSet, error)
	links     map[core.BrokerID]*poolLink // poollink.go
}

// sessionKey names a session. A broker id alone doesn't: it is the hash of a key, which can be registered in several
// workspaces.
type sessionKey struct {
	wsp core.WorkspaceID
	brk core.BrokerID
}

// SetApprovers sets where a workspace's approver set comes from (26 Pinned approvers): RegisterResult and Welcome carry it.
// Without it, they carry none. Set before serving.
func (h *Hub) SetApprovers(f func(ctx context.Context, wsp core.WorkspaceID) (brokerlocal.ApproverSet, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.approverF = f
}

// approvers returns the encoded approver set to send, or nil (none known, none set, or an error, which is logged:
// a broker then simply gets no set, and nothing is pinned or offered).
func (h *Hub) approvers(ctx context.Context, wsp core.WorkspaceID) []byte {
	h.mu.Lock()
	f := h.approverF
	h.mu.Unlock()
	if f == nil {
		return nil
	}
	set, err := f(ctx, wsp)
	if err == nil && len(set.Approvers) == 0 {
		return nil
	}
	var b []byte
	if err == nil {
		b, err = brokerlocal.MarshalApproverSet(set)
	}
	if err != nil {
		h.cfg.Log.WarnContext(ctx, "approver set", "workspace", string(wsp), "err", err)
		return nil
	}
	return b
}

// ConsumerProtocol returns a connected broker's Hello.consumer_protocol, 0 for one that isn't connected.
func (h *Hub) ConsumerProtocol(wsp core.WorkspaceID, brk core.BrokerID) uint32 {
	ss := h.live(wsp, brk)
	if ss == nil {
		return 0
	}
	return ss.hello.GetConsumerProtocol()
}

// InstallMode returns whether a connected broker serves other people's workspaces (40 Standalone or hosted). It is "", which
// counts as hosted, for one that isn't connected or hasn't reported yet.
func (h *Hub) InstallMode(wsp core.WorkspaceID, brk core.BrokerID) appuse.Mode {
	ss := h.live(wsp, brk)
	if ss == nil {
		return ""
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.installMode
}

// Management returns what a connected broker reported of its management mode and locks (27); a broker that is
// connected but hasn't reported is remote. ok is false when the broker isn't connected.
func (h *Hub) Management(wsp core.WorkspaceID, brk core.BrokerID) (Management, bool) {
	ss := h.live(wsp, brk)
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

// PinnedBy lists the workspace's connected brokers that reported the credential id cred pinned (26 Pinned approvers), sorted.
func (h *Hub) PinnedBy(wsp core.WorkspaceID, cred []byte) []core.BrokerID {
	if len(cred) == 0 {
		return nil
	}
	h.mu.Lock()
	ss := make([]*session, 0, len(h.sessions))
	for k, s := range h.sessions {
		if k.wsp == wsp {
			ss = append(ss, s)
		}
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
	ss := h.live(wsp, brk)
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
	if cfg.Tx == nil || cfg.Locators == nil || cfg.Data == nil || cfg.Grant == nil || len(cfg.GID) != 32 {
		return nil, errors.New("tunnelhub: Tx, Locators, Data, Grant and a 32-byte GID are required")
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
	if cfg.Recheck <= 0 {
		cfg.Recheck = DefaultRecheck
	}
	if cfg.RecheckLimit <= 0 {
		cfg.RecheckLimit = DefaultRecheckLimit
	}
	if cfg.AskAgain <= 0 {
		cfg.AskAgain = DefaultAskAgain
	}
	if cfg.expiryTimer == nil {
		cfg.expiryTimer = time.NewTimer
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
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.ResponseMemory == 0 {
		cfg.ResponseMemory = responseMemory(cfg.MaxResponse)
	}
	h := &Hub{cfg: cfg, responses: newMemory(cfg.ResponseMemory), sessions: map[sessionKey]*session{},
		refusals: map[sessionKey]*refusal{}, lateAsks: map[sessionKey]lateAsk{}, links: map[core.BrokerID]*poolLink{}}
	h.trust = newTrust(cfg)
	return h, nil
}

// MaxResponse returns the largest response body the hub assembles (Config.MaxResponse).
func (h *Hub) MaxResponse() uint64 { return h.cfg.MaxResponse }

// TrustBundle returns a workspace's trust bundle and its hash (what a join token commits to).
func (h *Hub) TrustBundle(ctx context.Context, wsp core.WorkspaceID) ([]byte, []byte, error) {
	b, hash, _, err := h.trust.bundle(ctx, wsp)
	return b, hash, err
}

// CA returns a workspace's broker CA certificate, creating and registering the CA on first use.
func (h *Hub) CA(ctx context.Context, wsp core.WorkspaceID) (*x509.Certificate, error) {
	c, err := h.trust.loadCA(ctx, wsp)
	if err != nil {
		return nil, err
	}
	return c.cert, nil
}

// Prepare makes the hub ready for the brokers of an installation: wsp's CA exists and is registered, the join tokens in
// use there are found, and every CA registered so far is known. Call it before serving.
func (h *Hub) Prepare(ctx context.Context, wsp core.WorkspaceID) error {
	if _, err := h.CA(ctx, wsp); err != nil {
		return err
	}
	if err := h.locateJoinTokens(ctx, wsp); err != nil {
		return err
	}
	lctx, cancel := context.WithTimeout(ctx, learnTime)
	defer cancel()
	if err := h.trust.learn(lctx); err != nil {
		h.cfg.Log.WarnContext(ctx, "tunnel: not every broker CA could be read; the others are read when a broker needs them", "err", err)
	}
	return nil
}

// Keyset returns a workspace's current signed keyset document. It stores a new one when the grant keys have changed, which
// must happen while the key before can still sign it: no broker accepts it otherwise.
func (h *Hub) Keyset(ctx context.Context, wsp core.WorkspaceID) ([]byte, error) {
	return h.trust.keyset(ctx, wsp)
}

// GrantKeyChange changes a workspace's grant key and stores the keyset that brings the change to the brokers, both or neither. It
// needs no hub, so that a command on the gateway's host does it as the running gateway does.
type GrantKeyChange struct {
	Tx    Tx
	Grant GrantKeys // reads and writes through the same store as Tx
	Now   func() time.Time
	// Revoke says that the keys before are taken back. No broker follows such a change, so none before it has to be stored.
	Revoke bool
}

// Do runs change, whose context carries the transaction, while no other change and no other keyset of the workspace goes on. A
// change that was never brought to the brokers is stored first: only the key before it can do that.
func (c GrantKeyChange) Do(ctx context.Context, wsp core.WorkspaceID, change func(ctx context.Context) error) error {
	t := &trust{tx: c.Tx, grant: c.Grant, now: c.Now}
	return t.locked(ctx, wsp, func(ctx context.Context) error {
		if !c.Revoke {
			if _, err := t.nextKeyset(ctx, wsp); err != nil {
				return err
			}
		}
		if err := change(ctx); err != nil {
			return err
		}
		_, err := t.nextKeyset(ctx, wsp)
		return err
	})
}

// Connected lists the workspace's brokers with a live session.
func (h *Hub) Connected(wsp core.WorkspaceID) []core.BrokerID {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []core.BrokerID{}
	for k := range h.sessions {
		if k.wsp == wsp {
			out = append(out, k.brk)
		}
	}
	slices.Sort(out)
	return out
}

// live returns the broker's session in the workspace, or nil.
func (h *Hub) live(wsp core.WorkspaceID, brk core.BrokerID) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[sessionKey{wsp, brk}]
}

func (h *Hub) session(wsp core.WorkspaceID, brk core.BrokerID) (*session, error) {
	s := h.live(wsp, brk)
	if s == nil {
		return nil, kelso.New(problem.BrokerUnavailable, "the broker is not connected")
	}
	return s, nil
}

// Disconnect ends a broker's session in the workspace (revocation).
func (h *Hub) Disconnect(wsp core.WorkspaceID, brk core.BrokerID) {
	if s := h.live(wsp, brk); s != nil {
		s.close()
	}
}

// Pick chooses the broker that executes for a connection: the broker holding the connection's record when it is
// connected, otherwise (no record yet) the connected broker of the connection's group with the fewest executions in
// flight. broker_unavailable when there is none.
func (h *Hub) Pick(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (core.BrokerID, error) {
	var row store.Connection
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(wsp), string(con))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "connection")
		}
		if row = rows[0]; row.BrokerGroupID == nil {
			return kelso.New(problem.NotFound, "a broker for a browser profile")
		}
		return nil
	}); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if row.BrokerID != nil {
		if s := h.sessions[sessionKey{wsp, core.BrokerID(*row.BrokerID)}]; s != nil {
			return s.brk, nil
		}
		return "", kelso.New(problem.BrokerUnavailable, "the broker holding the connection is not connected")
	}
	var best *session
	for _, s := range h.sessions {
		if s.wsp != wsp || s.group != *row.BrokerGroupID {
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
	if core.IsDestroying(ctx) {
		// The answer confirms something of the pool's store that is connected now, and an older copy of the pool may still run.
		if _, err := h.stillAdmitted(ctx, s); err != nil {
			return core.ExecResult{}, kelso.Wrap(problem.BrokerUnavailable, err, "")
		}
	}
	res, err := s.execute(ctx, req)
	if err == nil {
		res.Manifests, res.Run = maps.Clone(s.manifests), s.run
	}
	return res, err
}

// Propose sends a change proposal and waits for its outcome in a StateReport.
func (h *Hub) Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	if p == nil {
		return core.ChangeOutcome{}, kelso.New(problem.Internal, "")
	}
	if p.GetChangeId() == "" {
		p.ChangeId = ids.New(ids.PrefixChange)
	}
	s, err := h.session(wsp, brk)
	if err != nil {
		return core.ChangeOutcome{}, err
	}
	if p.GetKind() == brokerv1.ChangeProposal_SOURCE && s.hello.GetWatchProtocol() == 0 {
		return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: "refused",
			Code: brokerlocal.CodeUnsupported, Kind: p.GetKind()}}, nil
	}
	if !disables(p) {
		return s.propose(ctx, p)
	}
	con := p.GetConnectionId()
	noted := s.records.callerDisables(con)
	out, err := s.propose(ctx, p)
	if noted && s.records.callerDone(con, err == nil && (out.GetStatus() == brokerlocal.OutcomeApplied || out.NoConnection(con))) {
		s.brokerDisabled(ctx, con, core.Disabled{Entry: true})
	}
	return out, err
}

// AskRecord asks a connected broker for the record it holds for connection con. It waits for nothing: the answer is stored
// when it comes (StateSink), and a broker before RecordRequest never answers.
func (h *Hub) AskRecord(wsp core.WorkspaceID, brk core.BrokerID, con string) error {
	s, err := h.session(wsp, brk)
	if err != nil {
		return err
	}
	s.records.want(con)
	return nil
}

// entryNumberTimeout bounds how long a person's page waits for a connected broker that doesn't answer.
const entryNumberTimeout = 10 * time.Second

// EntryNumber asks a connected broker for a number to seal a credential with for one slot (06 A sealed entry is for one
// change). code is the broker's reason for giving none.
func (h *Hub) EntryNumber(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con, slot string) (number []byte, code string, err error) {
	s, err := h.session(wsp, brk)
	if err != nil {
		return nil, "", err
	}
	n, err := s.entryNumber(ctx, con, slot)
	if err != nil {
		return nil, "", err
	}
	if n.GetCode() == "" && len(n.GetNumber()) != hpke.NumberSize {
		return nil, "", kelso.New(problem.BrokerUnavailable, "the broker answered without a number")
	}
	return n.GetNumber(), n.GetCode(), nil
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

// DropServiceQuestion tells the broker that nobody will answer a question. run is the broker run that asked a live one, which no other
// run has, and 0 for one that outlives its run. Best effort: a broker that isn't connected or is busy keeps its place until the deadline.
func (h *Hub) DropServiceQuestion(wsp core.WorkspaceID, brk core.BrokerID, run int64, continuation string) {
	s := h.live(wsp, brk)
	if s == nil || run < 0 || run > 0 && s.run != run || continuation == "" {
		return
	}
	select {
	case s.send <- &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_ServiceQuestionDrop{ServiceQuestionDrop: &brokerv1.ServiceQuestionDrop{Continuation: continuation}}}:
	default:
	}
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

// add makes s its broker's session, and reports whether there was room for it.
func (h *Hub) add(s *session) bool {
	h.mu.Lock()
	old := h.sessions[s.key()]
	if old == nil {
		out, ok := h.makeRoom(s.wsp)
		if !ok {
			h.mu.Unlock()
			return false
		}
		if out != nil {
			delete(h.sessions, out.key())
			old = out
		}
	}
	h.sessions[s.key()] = s
	h.mu.Unlock()
	if old != nil {
		// A broker has one session per gateway instance; the newer one wins (the old one is half-dead).
		old.close()
	}
	return true
}

func (h *Hub) remove(s *session) {
	h.mu.Lock()
	if h.sessions[s.key()] == s {
		delete(h.sessions, s.key())
	}
	h.mu.Unlock()
}

func (h *Hub) presence(wsp core.WorkspaceID) {
	if h.cfg.Presence != nil {
		h.cfg.Presence(wsp)
	}
}

// StagingProtocol is the protocol of the connected pool store, zero when it is absent or not announced.
func (h *Hub) StagingProtocol(wsp core.WorkspaceID, brk core.BrokerID) uint32 {
	ss := h.live(wsp, brk)
	if ss == nil {
		return 0
	}
	return ss.hello.GetStagingProtocol()
}

// SealedStagingProtocol is StagingProtocol for secrets that a person's browser sealed.
func (h *Hub) SealedStagingProtocol(wsp core.WorkspaceID, brk core.BrokerID) uint32 {
	ss := h.live(wsp, brk)
	if ss == nil {
		return 0
	}
	return ss.hello.GetSealedStagingProtocol()
}
