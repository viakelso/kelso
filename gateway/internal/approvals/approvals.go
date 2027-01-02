// Package approvals runs the approval state machine of docs/design/08-approvals.md and implements
// core.ApprovalService.
//
// An approval holds one call until someone allowed to decide does so. The package:
//
//   - holds the call (Hold): the op input and descriptor are sealed under the workspace's data key with AAD that binds
//     workspace, approval id, connection, op and descriptor hash, so a sealed input moved to another approval doesn't
//     open; an identical pending request of the same chain root, session, taint and approver rule joins the
//     existing approval (at most the workspace's joiners_per_approval chains from other leaves); a principal holds
//     at most the workspace's pending_approvals_per_principal (core.LimitSettings); the requester gets the approval
//     without its preview;
//   - builds the approval statement when the approver is asked to sign (Statement, 06 Approval statement): the broker
//     picked now, iat now, exp at most 10 minutes later, a fresh nonce, and a single-use WebAuthn challenge
//     SHA-256("kelso-approval-v2" || st); several of the decider's own requests, none with a reason to be
//     approved alone (30 Approving in bulk), form an approval-batch of exactly those requests, at most MaxBatch;
//   - verifies and consumes the passkey evidence (Decide) with pkg/evidence against the key PasskeyKeys returns,
//     binds the evidence's decider to the credential's user and the caller, checks who may decide (08 Who may
//     decide), consumes (aid, nonce) and appends approval.decided in the same transaction as the decision;
//   - executes exactly once (Claim): approved → executing is a compare-and-set under a row lock, the sealed input is
//     deleted in the same statement, and the call is re-decided (08 rule 3): the requester's lineage is re-checked
//     through TokenService (or its web session, without a token family), the policy is evaluated as it is now,
//     and when it still asks, the recorded approvals must meet its current approver spec and quorum before the
//     approval is counted. A decided approval whose statement has expired needs one more touch of any eligible
//     user (not the whole quorum again);
//   - ends: deny, expiry, cancel and every execution result delete the sealed input; an approval whose
//     gateway ended while executing it becomes unknown and is never re-run (Recover).
//
// Claim commits approved → executing, deleting the sealed input, before it opens the input and re-decides. A
// re-decision refusal therefore shows approval.executing before failed (the result code names the refusal), and a
// crash between the commit and the send leaves an approval that sent nothing as unknown after Recover. That is
// the safe side of exactly-once: nothing is ever run twice.
//
// Who calls what: request handlers use View, List, Statement, Decide, Cancel and Wait, which check the principal;
// Get is for trusted callers only (the pipeline, the audit view) and returns the preview to anyone. The pipeline
// calls Hold, Claim, UseGrant and Finish, and Withdraw when a requester's chain is revoked or the policy no longer
// asks. The gateway runs Sweep about every minute (expiry and the deletion of sealed inputs don't wait for a reader)
// and Recover once at start, before serving; Recover assumes a single instance.
//
// Display: every text an approver reads is escaped with screen.EscapeForDisplay (DisplayLine, DisplayText), and
// Approval.Escapes names the fields where something was made visible.
//
// v1 approvals are gateway decisions (ADR-0022): brokers don't check them, and grants signed for an approval carry its
// dh and, for wire:single ops, its rh. There are no reviewer-level agents or routing hooks (ApprovalRouter): only users
// decide, with a passkey to approve.
//
// Errors are *kelso.Error with the codes of api/problem; they name ids and refusal reasons, never inputs, previews,
// evidence bytes or keys.
package approvals

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/pkg/tlog"
)

// Limits and defaults (08 State machine, Approval fatigue; 06 Approval statement).
const (
	// DefaultExpiry is the approval lifetime when the deciding rule sets none.
	DefaultExpiry = 24 * time.Hour
	// MinExpiry is the shortest lifetime a rule may set.
	MinExpiry = 5 * time.Minute
	// StatementLifetime bounds exp - iat of a statement, and the time between a decision and execution.
	StatementLifetime = 10 * time.Minute
	// MaxBatch is the number of approvals one statement may cover (the OpenAPI maxItems): one touch approves at
	// most this many listed requests (30 Approving in bulk). Every item's log entry holds the whole statement, so a
	// touch writes the square of this.
	MaxBatch = 20
	// maxBatchBytes bounds the statement of a batch, so that a decision's entry has room for it twice (a floor action's
	// two evidences) beside an ID token. One request alone may have twice as much when a single evidence holds it.
	maxBatchBytes = 18 << 10
	// The compiler refuses a negative one: what base64 leaves of an entry's content for the ID token and the other members.
	_ uint = tlog.MaxContentBytes - 2*maxBatchBytes*4/3 - 16<<10
	// MaxInputBytes bounds a held op input; a larger one is refused rather than held.
	MaxInputBytes = 1 << 20
	// MaxCommentChars bounds a decision comment in characters (code points), the OpenAPI maxLength.
	MaxCommentChars = 500
	// DefaultPoll is how often Wait re-reads an approval changed by another gateway instance.
	DefaultPoll = 500 * time.Millisecond
	// DefaultReadTimeout bounds each read of a Wait, as an access check is bounded (events.DefaultAccessTimeout).
	DefaultReadTimeout = 5 * time.Second
)

// DataKeys wraps and unwraps the DEKs of sealed inputs under the workspace's data key. *keys.Manager implements it.
type DataKeys interface {
	NewDEK(ctx context.Context, wsp core.WorkspaceID, aad []byte) ([]byte, keys.Wrapped, error)
	OpenDEK(ctx context.Context, wsp core.WorkspaceID, w keys.Wrapped, aad []byte) ([]byte, error)
}

// BrokerPicker picks the broker an approval statement names. core.BrokerRouter implements it.
type BrokerPicker interface {
	Pick(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (core.BrokerID, error)
}

// PreviewSource renders an approval's preview for the principal viewing it (a content release shows the withheld value,
// which stays sealed in withheld_items, masked by the viewer's own profile). ok is false for an approval it doesn't
// render (the stored preview is shown) and for one whose content is gone (released, denied, expired): then the stored
// preview, which carries no content, is shown.
type PreviewSource interface {
	ViewPreview(ctx context.Context, viewer core.Principal, a core.Approval) (kit.Preview, bool)
}

// InternalBroker is the broker an approval statement names for an internal op (one of Config.InternalOps): the gateway
// runs it, so no broker has to be connected for the approver to sign.
const InternalBroker core.BrokerID = "kelso-gateway"

// SessionTaint returns a work session's current taint, for the re-decision at execution (08 rule 3). Without it the
// taint recorded when the call was held is used.
type SessionTaint func(ctx context.Context, wsp core.WorkspaceID, session core.SessionID) (core.Taint, error)

// Config wires a Service.
type Config struct {
	MayChangeConnection func(context.Context, core.Principal, core.ConnectionID) error
	QuestionVisible     func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error
	ServiceRetention    time.Duration // private questions and results after termination; zero is 24 hours
	Store               *store.Store
	Keys                DataKeys
	Passkeys            core.PasskeyKeys
	Policy              core.PolicyEngine
	Tokens              core.TokenService
	// Standing says what a family may do now, and starts no session for it; nil: a service question doesn't end with its
	// requester's access.
	Standing func(context.Context, core.WorkspaceID, core.FamilyID) (core.Principal, error)
	Brokers  BrokerPicker
	Audit    core.AuditLog
	Clock    core.Clock   // default: the system clock
	Taint    SessionTaint // optional
	// Optional hooks. Taints answers the batch check with a session's current taint (nil: the taint recorded at Hold).
	// Events receives the lifecycle as system events: approval.requested, decided, expired, executed, failed and
	// cancelled; nil emits nothing.
	Taints core.TaintTracker
	Events core.EventSink
	// Previews, optional, renders at view time the preview of approvals whose content isn't stored with them: View
	// shows it to deciders instead of the stored one (List keeps the stored one).
	Previews PreviewSource
	// InternalOps names the internal ops (op@version) the gateway runs itself (pipeline InternalOps): their statements
	// name InternalBroker, and they are never approved in a batch.
	InternalOps []string
	// Poll overrides how often Wait re-reads the store (0: DefaultPoll).
	Poll time.Duration
	// ReadTimeout overrides how long one read of a Wait may take before it ends as transient (0: DefaultReadTimeout).
	ReadTimeout time.Duration
	// Optional hooks. Directory gives the evidence verifier the decider's passkey (the account passkeys, by
	// provenance); nil reads it through Passkeys. Approvers resolves who may decide (a personal connection's owner
	// only); nil checks the roles alone.
	Directory core.PasskeyDirectory
	Approvers core.ApproverResolver
	// Confirmer makes a statement's challenge and spends it at the decision; Verifier verifies a decision's evidence
	// set (the upstream method and floor actions). nil: the passkey path (confirm.go), with the challenge in
	// confirm_challenges.
	Confirmer core.Confirmer
	Verifier  core.EvidenceVerifier
	// RuleOps names the internal ops held under the two-person rule (kelso.policy.activate@1, kelso.settings.team@1):
	// their approver rule is set by the holder, not by the policy, so the re-decision at claim checks the recorded
	// approvals against that rule instead of asking the policy, and the requester's own user never decides them. Each
	// must also be in InternalOps.
	RuleOps []string
	// MemberRuleOps are the rule ops any active member may request, for themselves: the approved change runs while its
	// requester is still active, without holding a role the rule names (kelso.passkey.enrol@1, a member's first passkey
	// under floor_passkey). Each must also be in RuleOps.
	MemberRuleOps []string
	// Sessions reads the web session a family-less request came from, at execution (web sessions are identity-side
	// rows). nil: such a request's session counts as ended, and its execution is refused.
	Sessions core.WebSessions
	// Recording reports whether this gateway is still recording the end of the approval's call (pipeline Results.Recording);
	// it is asked after the approval was read.
	Recording func(core.WorkspaceID, core.ApprovalID) bool
	// Connection finds a connection as p may see it (the catalog's); a Wait says whether its caller sees the approval's.
	Connection func(ctx context.Context, p core.Principal, con string) (core.ConnectionRef, error)
	// Access follows the caller of a Wait that has to wait; nil: such a call is refused.
	Access core.AccessWatcher
	// Clients verifies a client app's signed decisions (35 Client approvals; the apps registry). nil: no app may
	// decide (client_approval_disabled).
	Clients core.ClientDecisions
	// Lease is this gateway process's (store.Lease). Required: an execution another gateway can't see the owner of is
	// taken for left over (Recover).
	Lease Lease
	// InUse gives the numbers of stops and of narrowings of the app that manages a workspace, for Sweep. nil: no app does.
	InUse core.InUse
	Log   *slog.Logger // default: slog.Default
}

// Lease shows that this gateway process runs, and which others do. *store.Lease implements it.
type Lease interface {
	// Hold renews the lease and returns the id of its holder.
	Hold(ctx context.Context) (string, error)
	// Live returns the holders of leases that haven't run out, and this one.
	Live(ctx context.Context) (map[string]bool, error)
}

// Service implements core.ApprovalService over the store. It is safe for concurrent use, and several gateway
// instances may run it against one database: every transition is a row-locked compare-and-set.
type Service struct {
	cfg Config

	expiring, cancelling, withdrawing jobs.Rows // the parts of Sweep

	mu              sync.Mutex
	waiters         map[core.ApprovalID][]chan struct{}
	serviceReleases map[serviceReleaseKey]serviceRelease
	earlyEnds       map[questionKey]earlyEnd // end notices whose question isn't held yet
}

var _ core.ApprovalService = (*Service)(nil)

// New checks cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	switch {
	case cfg.ServiceRetention < 0 || cfg.ServiceRetention > 365*24*time.Hour || cfg.ServiceRetention > 0 && cfg.ServiceRetention < time.Second:
		return nil, errors.New("approvals: service question retention must be between one second and 365 days")
	case cfg.Store == nil:
		return nil, errors.New("approvals: Store is required")
	case cfg.Keys == nil:
		return nil, errors.New("approvals: Keys is required")
	case cfg.Passkeys == nil:
		return nil, errors.New("approvals: Passkeys is required")
	case cfg.Policy == nil:
		return nil, errors.New("approvals: Policy is required")
	case cfg.Tokens == nil:
		return nil, errors.New("approvals: Tokens is required")
	case cfg.Brokers == nil:
		return nil, errors.New("approvals: Brokers is required")
	case cfg.Audit == nil:
		return nil, errors.New("approvals: Audit is required")
	case cfg.Lease == nil:
		return nil, errors.New("approvals: Lease is required")
	case cfg.Recording == nil:
		return nil, errors.New("approvals: Recording is required")
	case cfg.Connection == nil:
		return nil, errors.New("approvals: Connection is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Poll <= 0 {
		cfg.Poll = DefaultPoll
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}
	return &Service{cfg: cfg, waiters: map[core.ApprovalID][]chan struct{}{}}, nil
}

// now is the clock at the database's precision, so a time written and read back compares equal.
func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

// tx runs fn in a transaction of workspace ten. A *kelso.Error from fn is returned as is; anything else becomes
// internal, with the cause kept for logs only.
func (s *Service) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	err := s.cfg.Store.WithWorkspace(ctx, wsp, fn)
	if err == nil {
		return nil
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// internal wraps an unexpected failure; what names the step, never a value.
func internal(what string, err error) *kelso.Error {
	return kelso.Wrap(problem.Internal, fmt.Errorf("approvals: %s: %w", what, err), "")
}

// notify wakes the waiters of id in this instance.
// emit sends a lifecycle system event after its transition committed, to the subscriptions of the requester's
// root that the request reaches (record.audience): no one else's subscriptions see the approval. The data holds
// ids and codes, never content; a failure is not the caller's (the event is best-effort, the approval stands).
func (s *Service) emit(ctx context.Context, wsp core.WorkspaceID, aud core.Audience, typ string, id core.ApprovalID, data map[string]any) {
	if s.cfg.Events == nil || aud.Root == "" {
		return
	}
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	_ = s.cfg.Events.System(ctx, wsp, s.inboxAudience(ctx, wsp, id, aud), typ, string(id), data)
}

// System event types of the approval lifecycle (13 Events; api/schemas/latency-classes.json).
const (
	SystemRequested = "approval.requested"
	SystemDecided   = "approval.decided"
	SystemExpired   = "approval.expired"
	SystemExecuted  = "approval.executed"
	SystemFailed    = "approval.failed"
	// SystemCancelled: the requester's chain or a decider cancelled it, or the gateway withdrew it (the chain was
	// revoked, the policy no longer asks); 08 State machine. The data names who cancelled ("by", and "app" when an
	// app did) and no reason text, which the audit entry keeps.
	SystemCancelled = "approval.cancelled"
)

func (s *Service) notify(id core.ApprovalID) {
	s.mu.Lock()
	ws := s.waiters[id]
	delete(s.waiters, id)
	s.mu.Unlock()
	for _, w := range ws {
		close(w)
	}
}

// subscribe returns a channel closed at the next change of id in this instance, and its cancel function.
func (s *Service) subscribe(id core.ApprovalID) (<-chan struct{}, func()) {
	ch := make(chan struct{})
	s.mu.Lock()
	s.waiters[id] = append(s.waiters[id], ch)
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		ws := s.waiters[id]
		for i, w := range ws {
			if w == ch {
				s.waiters[id] = append(ws[:i], ws[i+1:]...)
				break
			}
		}
		if len(s.waiters[id]) == 0 {
			delete(s.waiters, id)
		}
	}
}
