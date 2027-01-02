package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
)

// This file holds the event, app, taint and content release ports (docs/design/36-contracts.md): events from services
// (23), registered app clients (ADR-0031), taint by provenance and content release. Each port has an in-memory fake in
// core/fakes, and every hook that calls one has a default behaviour while the port is nil. Like ports.go, these are
// contracts (docs/design/36-contracts.md, How a contract may change).

// Typed ids (re-exported from ids).
type (
	WatchID        = ids.WatchID
	SourceID       = ids.SourceID
	SubscriptionID = ids.SubscriptionID
	AppID          = ids.AppID
)

// Scopes (ADR-0031 §4; 05 Scopes). ScopeEventsRead is in types.go.
const (
	ScopeEventsWatch   = "events:watch"   // create watches
	ScopeApprovalsRead = "approvals:read" // read approvals of the chain (an app opens kelso's approval page)
	// ScopeApprovalsReadAll lets an app with signed_approval_decisions read every approval its person may decide,
	// not only its own requests: the person's approval inbox (35 Client approvals). Delegated, so bounded by the
	// person, as a delegated *.Read.All permission is bounded by its user.
	ScopeApprovalsReadAll = "approvals:read_all"
	// ScopeWorkspacesManage is the only scope of a managing app's own token, and no other token has it (37).
	ScopeWorkspacesManage = "workspaces:manage"
	ScopeAgentsMint       = "agents:mint" // token exchange for agents (act app → agent), kelso_session=child
)

// Audit events (12 What is logged; 23 Audit). Kind is the AuditKind each is logged under.
const (
	EventWatchCreated           = "watch.created"              // AuditConfig: owner chain, policy decision
	EventWatchPaused            = "watch.paused"               // AuditConfig
	EventWatchResumed           = "watch.resumed"              // AuditConfig
	EventWatchDeleted           = "watch.deleted"              // AuditConfig
	EventWatchBatch             = "watch.batch"                // AuditCall: source, epoch, batch_seq, items, receipt hash, gap; no content
	EventWatchPolls             = "watch.polls"                // AuditCall: per PollSummary, receipt range, polls, dropped
	EventWatchBatchMismatch     = "watch.batch_mismatch"       // AuditSystem: a re-sent (source, epoch, seq) with another hash
	EventSourceFailing          = "source.failing"             // AuditSystem
	EventSourceDegraded         = "source.degraded"            // AuditSystem
	EventSubscriptionCreated    = "subscription.created"       // AuditConfig
	EventSubscriptionUpdated    = "subscription.updated"       // AuditConfig: actor, the fields changed (name not logged)
	EventSubscriptionDeleted    = "subscription.deleted"       // AuditConfig: actor, owner, reason user|admin|revoked, events dropped
	EventSubscriptionAcked      = "subscription.acked"         // AuditContent: coalesced per minute
	EventSubscriptionGap        = "subscription.gap"           // AuditContent
	EventSubscriptionDeadLetter = "subscription.dead_lettered" // AuditContent; also events dropped at delivery, whose watch or consent is gone (reason policy_denied, counted, not stored)
	EventAppRegistered          = "app.registered"             // AuditAdmin: automation, mint_taint_floor, actor
	EventAppChanged             = "app.changed"                // AuditAdmin: as registered, plus step-up evidence for a widening
	EventAppKeysSeen            = "app.keys_seen"              // AuditAdmin: app, source jwks|jwks_url, jwks_url, keys [{kid, jkt, jwk}]
	EventAppConsented           = "app.consented"              // AuditAuth: user, app, scopes, connections, rules
	EventAppConsentChanged      = "app.consent_changed"        // AuditAuth: user, app, change, connection or connector, by user|rule
	EventAppRevoked             = "app.revoked"                // AuditAuth
	EventContentWithheld        = "content.withheld"           // AuditContent
	EventContentReleased        = "content.released"           // AuditContent
	EventSessionTainted         = "session.tainted"            // AuditContent: session, from, to, cause (refs, never content)
)

// Ref is an event or item reference, "evt_…" or "itm_…" (pkg/eventref), or the handle a file was downloaded with, "fh_…".
// An agent's child session is tainted by the references it is handed (kelso_taint_from).
type Ref string

// MaxTaintFrom is the most references kelso_taint_from may name.
const MaxTaintFrom = 100

// ReadTaintTTL is how long a delivered event's or a read item's taint is kept for kelso_taint_from (23 Taint).
const ReadTaintTTL = 7 * 24 * time.Hour

// ---------------------------------------------------------------------------------------------------------------
// Watches and sources (gateway/internal/events/watches)
// ---------------------------------------------------------------------------------------------------------------

// WatchService manages watches (23 Watches). Every method acts for p's chain; a watch of another chain is
// not_found, except that an admin with admin:connections sees and pauses any watch's metadata.
//
// Beyond policy, a watch stays inside what p's token may do: the connection and the kind's read op must be within
// p's token constraints (kelso_constraints: connections, ops), and for an app chain within the user's consent
// (AppRegistry.Consents: an unticked connection is consent_required). Create, Update and Resume check both;
// PauseForChain is called with PauseConsent when a consent narrows or is revoked (a revoked one's subscriptions are
// deleted next, with their watches). A watch on a personal connection
// belongs only to that connection's owner (team mode): Create checks the owner.
type WatchService interface {
	// Kinds lists the watch kinds of a connection's manifest p may watch.
	Kinds(ctx context.Context, p Principal, con string) ([]WatchKindInfo, error)
	// Create canonicalises the arguments, evaluates the kind's read op with ctx.watch for p's chain (only allow
	// creates: watch_not_allowed otherwise), ensures the source and records watch.created.
	Create(ctx context.Context, p Principal, req WatchRequest) (Watch, error)
	Get(ctx context.Context, p Principal, id WatchID) (Watch, error)
	List(ctx context.Context, p Principal, f WatchFilter) (WatchPage, error)
	// Update changes event types or the subscription; it is evaluated like a creation.
	Update(ctx context.Context, p Principal, id WatchID, patch WatchPatch) (Watch, error)
	Pause(ctx context.Context, p Principal, id WatchID) (Watch, error)
	// Resume evaluates policy again; only allow resumes.
	Resume(ctx context.Context, p Principal, id WatchID) (Watch, error)
	// Delete removes the watch; its source goes when its last watch does.
	Delete(ctx context.Context, p Principal, id WatchID) error
	// Reevaluate evaluates every active watch of the workspace against the policy version just activated and pauses
	// those that no longer get allow (watch.paused, reason policy). It returns how many it paused.
	Reevaluate(ctx context.Context, wsp WorkspaceID, policyVersion [32]byte) (int, error)
	// PauseForChain pauses every watch of a chain (root and top client): revocation, a disabled app, a removed
	// membership, or connections taken out of a consent. client "" pauses every watch of the root; cons limits it to
	// the watches on those connections, nil means every connection.
	PauseForChain(ctx context.Context, wsp WorkspaceID, root PrincipalID, client string, cons []ConnectionID, reason WatchPauseReason) (int, error)
}

// WatchKindInfo is a watch kind as the API lists it.
type WatchKindInfo struct {
	Kind     string
	Op       string // "gitlab.issue.list@1"
	Events   map[string]EventClass
	MinS     int
	MaxS     int
	Streamed bool
	Args     json.RawMessage // JSON Schema of the arguments
	// Subject is the kind's subject declaration (pkg/manifest.WatchSubject); nil without one.
	Subject *WatchKindSubject
}

// WatchKindSubject says how an app addresses a kind's item: the grammar of subject.id, the op input fields subject.args
// carries, and the ops that take them.
type WatchKindSubject struct {
	ID   string
	Args []string // sorted
	Ops  []string
}

// EventClass is an event type's latency class and effective cap in seconds (pkg/latency).
type EventClass struct {
	Class string
	CapS  int
}

// WatchRequest is a watch creation (POST /v1/watches).
type WatchRequest struct {
	Connection   string // id or label
	Kind         string
	Args         map[string]any
	Events       []string
	Subscription SubscriptionID
	// MaxLatencyS is the latency the owner accepts, looser than the events' caps (0: theirs): the watch's cap is the
	// looser of the two, so its source polls slower and takes less of the poll budget (23 Admission).
	MaxLatencyS int
	// Created, when set, runs in the creating transaction with the new watch's id: the API records the outcome of an
	// Idempotency-Key there (13 REST resources). Its error undoes the creation.
	Created func(ctx context.Context, q *store.Queries, id string) error
}

// WatchPatch changes a watch; nil fields stay.
type WatchPatch struct {
	Events       []string
	Subscription *SubscriptionID
	MaxLatencyS  *int // 0: the events' caps again
}

// WatchFilter filters List.
type WatchFilter struct {
	Subscription SubscriptionID
	Limit        int
	Cursor       string
}

// WatchStatus is a watch's state.
type WatchStatus string

// Watch states.
const (
	WatchActive WatchStatus = "active"
	WatchPaused WatchStatus = "paused"
)

// WatchPauseReason says why a watch is paused (a code, never values).
type WatchPauseReason string

// Pause reasons.
const (
	PauseUser          WatchPauseReason = "user"
	PausePolicy        WatchPauseReason = "policy"
	PauseRevoked       WatchPauseReason = "revoked"
	PauseConnection    WatchPauseReason = "connection"
	PauseMembership    WatchPauseReason = "membership"
	PauseSourceFailing WatchPauseReason = "source_failing"
	PauseStopped       WatchPauseReason = "stopped" // the workspace or its app was stopped since; only resuming takes it up again
	PauseReset         WatchPauseReason = "reset"   // made with an agent's key that its person has replaced since; only the person lets it go on
	PauseConsent       WatchPauseReason = "consent" // the app's consent narrowed (an unticked connection) or was revoked
	// PauseProviderRule: the service lets AI agents in only by another way than its API (manifest.ProviderRule), and this is an agent's.
	PauseProviderRule WatchPauseReason = "provider_rule"
	// PauseNoRoom: it had to take another source, and the connection had no room for what that needs. Each round tries again.
	PauseNoRoom WatchPauseReason = "no_room"
)

// Watch is a watch record.
type Watch struct {
	ID           WatchID
	Workspace    WorkspaceID
	Connection   ConnectionID
	Kind         string
	Args         map[string]any // canonical
	Events       []string
	Subscription SubscriptionID
	Source       SourceID
	Status       WatchStatus
	PausedReason WatchPauseReason
	SourceStatus SourceStatus
	CapS         int // the effective latency cap: the events' (pkg/latency.Effective), or MaxLatencyS when looser
	MaxLatencyS  int // the latency the owner accepts (WatchRequest.MaxLatencyS); 0 when none
	Owner        PrincipalID
	Chain        Chain
	Client       string // the top client of the chain (app id, PAT, agent): the subscription owner key
	Use          Use    // what its reads are for: the use of the app or device that has it
	CreatedAt    time.Time

	// Source details for status screens (zero when unknown). They describe an active watch's source: its cadence, the
	// latency and reason code its broker last reported, and when its last batch and last gap batch were accepted (kept
	// on the source row, so pruning batches keeps them).
	App              AppID // the registered app in the owning chain, if any
	CadenceMinS      int
	CadenceMaxS      int
	ExpectedLatencyS int
	SourceReason     string
	// BudgetSharedConnections is how many connections, the watch's included, share the poll budget its source draws
	// on (one service app's, BudgetShare); 0 when its connection has a budget of its own.
	BudgetSharedConnections int
	LastBatchAt             time.Time
	LastGapAt               time.Time
	// CoveringSince is since when each change of the watch's kind reaches it as an event or shows as a gap (23 Covering);
	// zero while that isn't so, or isn't known.
	CoveringSince time.Time
}

// WatchPage is a page of watches.
type WatchPage struct {
	Items    []Watch
	Next     string
	Complete bool
}

// SourceStatus is a source's health as the gateway sees it.
type SourceStatus string

// Source states.
const (
	SourcePending  SourceStatus = "pending" // proposed, not yet accepted by a broker
	SourceActive   SourceStatus = "active"
	SourceDegraded SourceStatus = "degraded" // polled below its cadence (budget, 429)
	SourceFailing  SourceStatus = "failing"  // polls fail; its watches pause after the grace period
)

// SourceManager keeps the sources at the brokers (23 Sources and the broker): one per (connection, kind, canonical
// arguments, root), proposed as ChangeProposal SOURCE through tunnelhub, renewed by SourceRenew, and admitted
// against the rate group's poll budget at the sources' caps (limit_exceeded naming sources or poll_budget).
type SourceManager interface {
	// Ensure returns the source for the key, proposing a new one when none exists. It runs in the caller's
	// transaction (the watch's), so a refused admission leaves no watch behind.
	Ensure(ctx context.Context, q *store.Queries, wsp WorkspaceID, req SourceRequest) (Source, error)
	// Release drops a watch's hold on a source; the source is removed (exp 0) when no watch holds it.
	Release(ctx context.Context, q *store.Queries, wsp WorkspaceID, id SourceID) error
	// Renew sends SourceRenew for the workspace's live sources (hourly; exp now + 24 h).
	Renew(ctx context.Context, wsp WorkspaceID) error
	// BrokerUp replays the sources of a broker's connections when it connects; a broker whose Hello.watch_protocol
	// is 0 gets none.
	BrokerUp(ctx context.Context, wsp WorkspaceID, brk BrokerID, watchProtocol uint32) error
	// TellsUse reports whether the broker of a connection can be told for what use a source reads; reachable is false, and tells
	// too, while none is connected.
	TellsUse(ctx context.Context, wsp WorkspaceID, con ConnectionID) (tells, reachable bool)
	// Get returns the gateway's mirror of a source.
	Get(ctx context.Context, wsp WorkspaceID, id SourceID) (Source, error)
}

// SourceRequest asks for a source.
type SourceRequest struct {
	Connection ConnectionID
	Kind       string
	Args       []byte // dCBOR of the canonical arguments
	Root       PrincipalID
	Consumer   AppID // the app whose watch it is for, "" for the workspace's own
	// WithoutAgent: the watch's reads are for a use without an AI agent (Principal.Use).
	WithoutAgent bool
	// Shared takes the key's source whatever its use, an agent's before the other. A new one counts as an agent's, and so
	// does, from then on, one that an agent's watch takes.
	Shared bool
	// Leaves is the source that goes in the same transaction because its last watch moves to this one: the poll budget of a source
	// that is there already is checked without it. Such a watch never needs a new source, since its own changes its use in place.
	Leaves     SourceID
	CapS       int
	MinS, MaxS int
}

// Source is the gateway's mirror of a source record (pkg/brokerlocal.SourceRecord) plus its status.
type Source struct {
	ID         SourceID
	Connection ConnectionID
	Kind       string
	ArgsHash   [32]byte
	Root       PrincipalID
	CapS       int
	MinS, MaxS int
	Exp        time.Time
	Status     SourceStatus
	Broker     BrokerID // the broker that accepted it, if any
}

// WatchIntake takes the watch frames of a broker session (23 Intake). tunnelhub calls it from one worker per
// session, off the tunnel's receive loop, with chunked batches already reassembled and the watchwire bounds checked.
//
// Batch first checks that the source exists and is held by brk (Source.Broker); a batch from any other broker is
// answered with a rejected ack (reason foreign_source) and logged, never processed: a broker can't feed another
// connection's or group's sources. It then dedupes on (source, epoch, seq) with the batch hash: the same hash is
// acked again without processing; another hash is processed anyway, acked, and audited as watch.batch_mismatch. It
// normalises the pages through the kind's kit.WatchKind (pages it can't normalise: a rejected ack, reason
// malformed), screens items with pipeline.ScreenItems with ScreenOpts{Intake: true} (no session is raised at
// intake), records each event's taint, enqueues into the subscriptions and returns the WatchAck to send after the
// transaction committed. A nil ack with an error sends none, and the broker re-sends (a transient failure).
// Summary applies the same broker check.
type WatchIntake interface {
	Batch(ctx context.Context, wsp WorkspaceID, brk BrokerID, b *brokerv1.WatchBatch) (*brokerv1.WatchAck, error)
	Summary(ctx context.Context, wsp WorkspaceID, brk BrokerID, s *brokerv1.PollSummary) error
	// SourceStatus records a broker's report of a source's state (frame 14: source.degraded, source.failing).
	SourceStatus(ctx context.Context, wsp WorkspaceID, brk BrokerID, s *brokerv1.SourceStatus) error
	// BudgetShare records which poll budget a connection the broker holds draws on (frame 17; 23 Admission).
	BudgetShare(ctx context.Context, wsp WorkspaceID, brk BrokerID, b *brokerv1.BudgetShare) error
}

// ---------------------------------------------------------------------------------------------------------------
// Subscriptions and the queue (gateway/internal/events/queue)
// ---------------------------------------------------------------------------------------------------------------

// ErrStreamReplaced is returned by EventStream.Next when a newer stream of the subscription replaced this one
// (the SSE stream then ends with "event: replaced").
var ErrStreamReplaced = errors.New("core: stream replaced by a newer one")

// SubscriptionStore holds subscriptions and their queues (23 Subscriptions and delivery). Every method acting for
// p answers not_found for a subscription of another chain (root and client); admins see metadata and may delete,
// never read. Cursors are "cur_…", MAC-bound to their subscription under the workspace's event-cursor key.
type SubscriptionStore interface {
	Create(ctx context.Context, p Principal, req SubscriptionRequest) (Subscription, error)
	Get(ctx context.Context, p Principal, id SubscriptionID) (Subscription, error)
	List(ctx context.Context, p Principal, limit int, cursor string) (SubscriptionPage, error)
	Update(ctx context.Context, p Principal, id SubscriptionID, patch SubscriptionPatch) (Subscription, error)
	// Delete removes the subscription and destroys its data key, so queued events are gone at once.
	Delete(ctx context.Context, p Principal, id SubscriptionID) error
	// DeleteForChain deletes every subscription of a chain (root and top client) with its key: an app's consent
	// revoked or the app disabled. client "" deletes every subscription of the root.
	DeleteForChain(ctx context.Context, wsp WorkspaceID, root PrincipalID, client string) (int, error)
	// Read returns events after the cursor (or the oldest unacked), holding up to wait for one to arrive, and
	// raises the reader session to the delivered events' taint (TaintTracker.RaiseTo) before returning them.
	Read(ctx context.Context, p Principal, id SubscriptionID, after string, limit int, wait time.Duration) (EventPage, error)
	// Ack acknowledges every event up to cursor (cumulative); acked events are deleted.
	Ack(ctx context.Context, p Principal, id SubscriptionID, cursor string) error
	// Stream opens the subscription's SSE stream, replacing an open one. lastEventID resumes after that cursor;
	// ackOnResume acks up to it first.
	Stream(ctx context.Context, p Principal, id SubscriptionID, lastEventID string, ackOnResume bool) (EventStream, error)
	DeadLetters(ctx context.Context, p Principal, id SubscriptionID, limit int, cursor string) (DeadLetterPage, error)
	// Sweep deletes expired events (subscription.gap) and expired subscriptions; it returns how many events went.
	Sweep(ctx context.Context, wsp WorkspaceID) (int, error)
}

// EventSink enqueues events. Enqueue runs in the caller's transaction (WatchIntake's), so an event is queued
// exactly when its batch is accepted.
type EventSink interface {
	Enqueue(ctx context.Context, q *store.Queries, wsp WorkspaceID, sub SubscriptionID, events []QueuedEvent) error
	// System delivers one of kelso's own events (13 Events: approval.requested, …) to the subscriptions that added
	// its type and whose owner is in aud. subject is the id it is about ("apr_…"); data holds ids and codes, never
	// content. It is best effort: emitted after the action's commit with no outbox, so a crash in between loses
	// the event (consumers reconcile through the API). It never fails the caller's action: errors are logged by the
	// implementation and returned only for tests.
	System(ctx context.Context, wsp WorkspaceID, aud Audience, typ, subject string, data map[string]any) error
}

// Audience says who may receive a system event: subscriptions whose owner's root is Root (and, when Owner is set,
// exactly that owner; with Request, only those it reaches), plus, with Admins, subscriptions of principals holding
// Scope (admin:connections, …) for events about the workspace, plus, with Reach, every subscription of the
// workspace whose owner Reach accepts (an event about a connection, for those who may see it). An empty audience
// reaches no one.
type Audience struct {
	Root    PrincipalID
	Owner   *OwnerKey
	Request *RequestAudience
	Admins  bool
	Scope   string
	// Reach decides per subscription, by its owner's chain root and its owning client (OwnerKey.Client). It must
	// be a pure function of its arguments: it runs inside the event's transaction. It can't see a reader's token
	// (scopes, connection limits): what depends on those is checked at delivery.
	Reach func(root PrincipalID, client string) bool
	// ReachScope, optional, is the visibility scope of the events Reach queues: only a reader holding it receives
	// them (approval.* for an app's approval inbox: approvals:read_all, checked again per approval at delivery).
	ReachScope string
}

// RequestAudience narrows an event about one request (approval.*) among its root's subscriptions: a subscription
// of an app receives it only when that app made the request, one of an agent only when the agent is in the
// requester's chain; the user's own (web session, kelso's clients, PATs) receive every request of the root.
type RequestAudience struct {
	Chain []PrincipalID // the requester's chain
	App   string        // the app the chain acts through (ADR-0031), if any
}

// Reaches reports whether the root's subscription owned by client (OwnerKey.Client) receives the event. A nil
// RequestAudience reaches every one.
func (a *RequestAudience) Reaches(client string) bool {
	if a == nil {
		return true
	}
	switch PrincipalID(client).Kind() {
	case ids.KindApp:
		return client == a.App
	case ids.KindAgent:
		return slices.Contains(a.Chain, PrincipalID(client))
	}
	return true
}

// QueuedEvent is one event for one subscription, before encryption.
type QueuedEvent struct {
	ID     string          // "evt_…" (pkg/eventref.EventID) or a random evt_ for a system event
	Type   string          // an event type of api/schemas/latency-classes.json
	Source SourceID        // empty for system events
	Taint  Taint           // the event's taint for this subscriber (23 Taint)
	Body   json.RawMessage // the event (api/schemas/event.v1.json), screened for this subscriber
	// Mark is the fixed word of the event's id that its changes name (manifest.WatchSpec.IDVariants), which a thin
	// event keeps; empty for most.
	Mark string
}

// SubscriptionContent is what a subscription delivers.
type SubscriptionContent string

// Contents.
const (
	ContentFull SubscriptionContent = "full"
	ContentNone SubscriptionContent = "none" // thin events; admins only
)

// SubscriptionRequest creates a subscription.
type SubscriptionRequest struct {
	Name        string
	SystemTypes []string
	Content     SubscriptionContent
	TTL         time.Duration // 0: the default (3 days); at most 7 days
	// Created, when set, runs in the creating transaction with the new subscription's id: the API records the outcome
	// of an Idempotency-Key there (13 REST resources). Its error undoes the creation.
	Created func(ctx context.Context, q *store.Queries, id string) error
}

// SubscriptionPatch changes a subscription; nil fields stay.
type SubscriptionPatch struct {
	Name        *string
	SystemTypes []string
	TTL         *time.Duration
}

// Subscription is a subscription's metadata.
type Subscription struct {
	ID            SubscriptionID
	Workspace     WorkspaceID
	Name          string
	Root          PrincipalID
	Client        string    // the top client of the creating chain
	ReaderSession SessionID // the work session deliveries raise (23 Taint)
	Content       SubscriptionContent
	SystemTypes   []string
	TTL           time.Duration
	Watches       int
	Unacked       int
	DeadLetters   int
	Streaming     bool
	CreatedAt     time.Time
	App           AppID // the registered app in the creating chain, if known
}

// SubscriptionPage is a page of subscriptions.
type SubscriptionPage struct {
	Items    []Subscription
	Next     string
	Complete bool
}

// EventPage is the answer of a pull.
type EventPage struct {
	Events []json.RawMessage
	Cursor string // after the last event; empty when there are none
	More   bool
	// HeldBack are the sources of which events wait that this reader can't have for a reason it can do something about.
	HeldBack []HeldBack
}

// HeldBack says why events of a source stay queued.
type HeldBack struct {
	Source SourceID
	Code   problem.Code
	Detail string
}

// Delivery is one event of a stream with its cursor (the SSE id).
type Delivery struct {
	Cursor string
	Event  json.RawMessage
}

// EventStream is an open SSE stream. Next blocks until an event, ctx's end, or ErrStreamReplaced.
type EventStream interface {
	Next(ctx context.Context) (Delivery, error)
	Ack(ctx context.Context, cursor string) error
	Close() error
}

// DeadLetter is an event moved out of the queue after 50 deliveries (metadata only).
type DeadLetter struct {
	Event      string
	Type       string
	Source     SourceID
	Deliveries int
	DeadAt     time.Time
}

// DeadLetterPage is a page of dead letters.
type DeadLetterPage struct {
	Items    []DeadLetter
	Next     string
	Complete bool
}

// ---------------------------------------------------------------------------------------------------------------
// Apps (gateway/internal/apps)
// ---------------------------------------------------------------------------------------------------------------

// AppAutomation is the admin's attestation about an app (ADR-0031 §1).
type AppAutomation string

// Automation values. A record without one reads as AutomationAutomated (fails closed).
const (
	AutomationInteractive AppAutomation = "interactive"
	AutomationAutomated   AppAutomation = "automated"
)

// AppRegistry holds registered apps, their client authentication and the users' consents. The token service asks it for
// clients beyond its static ones; without it (nil) only kelso's own public clients exist.
type AppRegistry interface {
	// Client returns the client registration for a client id; not_found when there is none or it is disabled.
	Client(ctx context.Context, wsp WorkspaceID, clientID string) (AppClient, error)
	// AuthenticateClient verifies a private_key_jwt client assertion (RFC 7523) whose aud is the issuer
	// identifier, with replay protection on jti; invalid_client otherwise. It returns the authenticated client.
	AuthenticateClient(ctx context.Context, wsp WorkspaceID, assertionType, assertion string) (AppClient, error)
	// Register, Change, Disable, Get and List are the admin API (admin:apps; step-up checked by the caller for
	// Register and a widening Change).
	Register(ctx context.Context, p Principal, r AppRegistration, stepUp *StepUp) (App, error)
	Change(ctx context.Context, p Principal, id AppID, patch AppPatch, ifMatch string, stepUp *StepUp) (App, error)
	Disable(ctx context.Context, p Principal, id AppID) error
	Get(ctx context.Context, p Principal, id AppID) (App, error)
	List(ctx context.Context, p Principal, limit int, cursor string) (AppPage, error)
	// Consent records a user's consent with the connections left ticked and the rules for later ones
	// (app.consented); Consents lists the caller's; Revoke ends every family of the app for the user and
	// deletes its subscriptions with the watches feeding them (app.revoked).
	Consent(ctx context.Context, q *store.Queries, wsp WorkspaceID, user UserID, app AppID, c ConsentChoice) error
	Consents(ctx context.Context, p Principal) ([]AppConsent, error)
	// ChangeConsent adds or removes one connection or one rule of the caller's consent to an app
	// (app.consent_changed), in force at once for the tokens the app holds. Adding widens: the API verifies a step-up
	// before calling it. It returns the consent as it is now; a change already made changes nothing.
	ChangeConsent(ctx context.Context, p Principal, app AppID, c ConsentChange) (AppConsent, error)
	Revoke(ctx context.Context, p Principal, app AppID) error
	// ConsentOf reads one user's consent to an active app for the gateway's own checks on an app chain (a watch's
	// connection, the connections an app lists): it takes no caller, so the caller decides who asks. not_found when
	// the user never consented, revoked it, or the app is disabled.
	ConsentOf(ctx context.Context, wsp WorkspaceID, user UserID, app AppID) (AppConsent, error)
	// Grant applies an app's ceilings and its user's consent whenever the token service issues to the app: at code
	// redemption and at every refresh of a family in an app's lineage, in q's transaction. It returns the scopes
	// the family may hold (the asked ones inside the app's ceiling and the consent) and the connections the user
	// left ticked (nil: no restriction), which the token service writes as the family's connection constraint. A
	// level above the app's ceiling, a scope outside it, a missing or revoked consent or a disabled app is
	// invalid_input (the token endpoint answers invalid_grant); anything else is internal.
	Grant(ctx context.Context, q *store.Queries, wsp WorkspaceID, r AppGrantRequest) (AppGrant, error)
	// Changed reports whether a change widens (automated → interactive, a lower floor, more scopes or grants, new
	// redirect URIs), and why, so the API asks for step-up.
	Changed(ctx context.Context, p Principal, id AppID, patch AppPatch) (Widening, error)
}

// AppGrantRequest is what the token service asks AppRegistry.Grant about.
type AppGrantRequest struct {
	App    AppID
	User   UserID
	Scopes []string // asked (code) or held (refresh)
	Level  Level
}

// AppGrant is AppRegistry.Grant's answer.
type AppGrant struct {
	Scopes      []string
	Connections []ConnectionID // nil: every connection
}

// Widening is the result of a widening check: policy.Change's shape for non-policy changes.
type Widening struct {
	Widening bool
	Reasons  []string
	// Lines name each widening item with its value (a scope added, the setting turned on), as a step-up over the
	// change shows it: only what widens, never what a change that also narrows takes away.
	Lines []string
}

// AppClient is what the token service needs of an app client.
type AppClient struct {
	App            AppID
	ClientID       string
	Name           string
	RedirectURIs   []string
	Grants         []string
	Scopes         []string // the most it may ask for
	MaxLevel       Level    // standard
	Automation     AppAutomation
	MintTaintFloor Taint
	// SignedApprovalDecisions: the app may approve and reject held calls of the person it acts for with a decision
	// signed by its registered key (35 Client approvals). Off by default; turning it on is a widening.
	SignedApprovalDecisions bool
	// ApprovalMaxAge is how old a signed decision and the step-up it reports may be (0: DefaultApprovalMaxAge).
	ApprovalMaxAge time.Duration
	// WithoutAgent: an admin stated that no AI agent or model is behind the app (05 The use of a caller). Off by default;
	// turning it on is a widening, and it needs Automation interactive.
	WithoutAgent bool
}

// AppKeySetLifetime is how long kelso uses a key set it fetched from an app's JWKS URL before fetching it again
// (ADR-0031), so how long after an app's keys change a decision may still verify with the set before. Audit retention
// keeps a replaced app.keys_seen entry that long past the cut-off (35 Audit).
const AppKeySetLifetime = time.Hour

// DefaultApprovalMaxAge is an app's approval_max_age when none is set.
const DefaultApprovalMaxAge = 5 * time.Minute

// MaxAge is the app's approval_max_age in force.
func (a AppClient) MaxAge() time.Duration {
	if a.ApprovalMaxAge <= 0 {
		return DefaultApprovalMaxAge
	}
	return a.ApprovalMaxAge
}

// AppRegistration registers an app.
type AppRegistration struct {
	Name           string
	RedirectURIs   []string
	JWKS           json.RawMessage
	JWKSURL        string
	Grants         []string
	Scopes         []string
	Level          Level
	Automation     AppAutomation // required; empty is invalid_input
	MintTaintFloor Taint         // required when Scopes include agents:mint
	// SignedApprovalDecisions and ApprovalMaxAge as on AppClient (0: the default age).
	SignedApprovalDecisions bool
	ApprovalMaxAge          time.Duration
	WithoutAgent            bool // as on AppClient
}

// AppPatch changes an app; nil fields stay.
type AppPatch struct {
	Name           *string
	RedirectURIs   []string
	JWKS           json.RawMessage
	JWKSURL        *string
	Grants         []string
	Scopes         []string
	Level          *Level
	Automation     *AppAutomation
	MintTaintFloor *Taint
	Status         *string // "active" | "disabled"
	// SignedApprovalDecisions and ApprovalMaxAge as on AppClient; an ApprovalMaxAge of 0 puts the default back.
	SignedApprovalDecisions *bool
	ApprovalMaxAge          *time.Duration
	WithoutAgent            *bool
}

// App is a registered app.
type App struct {
	AppClient
	JWKSURL   string
	Status    string
	CreatedAt time.Time
	ChangedBy PrincipalID // who set automation and mint_taint_floor last
	// WithoutAgentAt and WithoutAgentBy are when WithoutAgent was stated and by whom; nil and empty while it isn't.
	WithoutAgentAt *time.Time
	WithoutAgentBy PrincipalID
	ETag           string
}

// AppPage is a page of apps.
type AppPage struct {
	Items    []App
	Next     string
	Complete bool
}

// ConsentChoice is what a user approved on an app's consent page.
type ConsentChoice struct {
	Scopes      []string
	Connections []ConnectionID // the ones left ticked; nil (a page that showed no choice) is refused
	Rules       []string       // connectors whose connections the user adds later join; nil keeps the consent's rules
}

// ConsentChange adds (or removes) one connection or one rule of a consent; exactly one of the two is set.
type ConsentChange struct {
	Connection ConnectionID
	Rule       string // a connector id
	Remove     bool
}

// AppRef names an app.
type AppRef struct {
	App  AppID
	Name string
}

// AppConsent is a user's consent to an app.
type AppConsent struct {
	App         AppID
	Name        string
	Scopes      []string
	Connections []ConnectionID
	Rules       []string // connectors whose connections the user adds later join the consent
	ConsentedAt time.Time
}

// ChildSessions mints agent child sessions (23 Taint; 05 Work sessions): a child of the parent (the app's family
// session) whose taint is the highest of the parent's, the app's mint_taint_floor and the named references'
// (TaintTracker.TaintOf for Owner; taint_source_unknown for an unknown, foreign or expired reference). The token
// exchange calls it only for a subject that is not an agent (agents can't use child) and, for an app subject, only
// when the subject holds agents:mint.
type ChildSessions interface {
	// Mint creates the child in q's transaction (the token exchange's), so the session and the family commit
	// together.
	Mint(ctx context.Context, q *store.Queries, wsp WorkspaceID, r ChildRequest) (WorkSession, error)
}

// ChildRequest is a child session request.
type ChildRequest struct {
	// Existing and Floor are selected by the gateway for the work of a managed workspace, never by a token request.
	Existing  SessionID
	Floor     Taint
	Parent    SessionID
	Owner     OwnerKey // the subject's owner key: whose read taints the references are looked up under
	Subject   Chain    // the minting subject's chain (root first), the new agent not included
	App       AppID    // the app in the subject's lineage, if any (its mint_taint_floor applies)
	TaintFrom []Ref
}

// ---------------------------------------------------------------------------------------------------------------
// Content: data rules, withheld values, taint
// ---------------------------------------------------------------------------------------------------------------

// FilterConfig returns a connection's content-filter configuration from the policy document's masking sections. The
// pipeline uses pipeline.DefaultFilterConnection when there is no FilterConfig, or when For returns ErrNoFilterRules;
// any other error fails the call (and the intake, without an ack), so a configuration that fails to load never lets
// content out under the default filter.
type FilterConfig interface {
	For(ctx context.Context, wsp WorkspaceID, con ConnectionRef) (screen.Connection, error)
}

// ErrNoFilterRules is FilterConfig's answer for a connection with no data rules or locks.
var ErrNoFilterRules = errors.New("core: no filter rules for the connection")

// WithheldStore seals withheld values for later release (08 Withheld-content release and detokenisation). Put runs in
// the caller's transaction; Release returns a value to the owner it was withheld for and records content.released.
type WithheldStore interface {
	// Put keeps values that came by origin, which is of the owner's connection.
	Put(ctx context.Context, q *store.Queries, wsp WorkspaceID, owner WithheldOwner, origin Origin, values []screen.WithheldValue) error
	// Release checks that owner matches the value's (the same session for a call; the same subscription, read by
	// its owner, for an event).
	Release(ctx context.Context, q *store.Queries, wsp WorkspaceID, owner WithheldOwner, id WithheldID) (json.RawMessage, error)
}

// WithheldOwner is what a withheld value was withheld from: a call (Session and Call) or an event delivered to a
// subscription (Subscription and Event; intake has no session and raises none).
type WithheldOwner struct {
	Session      SessionID
	Call         CallID
	Subscription SubscriptionID
	Event        string // "evt_…"
	// Connection is the connection the value was read from: the seal binds it, and the data rule that withheld the
	// value (its ttl) is looked up on it. Put refuses an owner without it.
	Connection ConnectionID
	// Way is how the value was read, manifest.WayAPI or WayTool; "" counts as the API. It says who may get the value
	// (09 A provider's rule), not whose it is: Release doesn't compare it.
	Way string
}

// TaintTracker tracks taint by provenance (23 Taint). Without it only the stored work session taint counts.
type TaintTracker interface {
	// Observe takes a read's screening for p and the session it ran under, raises the right session (an interactive
	// app's own-token reads raise its family's reader session, not the user-action session) and returns the taint
	// the read carries.
	Observe(ctx context.Context, p Principal, session SessionID, sc *screen.Screening) (Taint, error)
	// Classify returns the taint a screening carries without raising anything: intake records it per event, and
	// delivery taints the reader (23 Taint: intake records, delivery taints).
	Classify(ctx context.Context, wsp WorkspaceID, sc *screen.Screening) (Taint, error)
	// RaiseTo raises a session's taint to at least t (deliveries, child sessions); never lowers it.
	RaiseTo(ctx context.Context, wsp WorkspaceID, session SessionID, t Taint) error
	// RaiseRead raises the session that p's own reads raise, as Observe does, to at least t: for content that isn't a
	// call's result, such as a file's. Without a session it raises nothing.
	RaiseRead(ctx context.Context, p Principal, session SessionID, t Taint) error
	// Current is a session's taint now.
	Current(ctx context.Context, wsp WorkspaceID, session SessionID) (Taint, error)
	// ReaderSession returns (creating it on first use) the reader session of a token family.
	ReaderSession(ctx context.Context, wsp WorkspaceID, family FamilyID) (SessionID, error)
	// Record keeps the taint of references delivered to or read by an owner (OwnerOf the reader) for ReadTaintTTL,
	// keyed by owner.Hash() (read_taints.chain_hash). Within its TTL a reference's taint only ever rises (the
	// highest recorded wins; a later, cleaner read never lowers it), and a new record extends the TTL. Two items
	// that share a reference (an item identity that isn't unique; see manifest.ItemIdentity.Scope) err towards
	// over-tainting, never under.
	Record(ctx context.Context, q *store.Queries, wsp WorkspaceID, owner OwnerKey, refs []Ref, t Taint) error
	// TaintOf returns the highest taint of the references for the owner; taint_source_unknown when any is unknown,
	// foreign or expired.
	TaintOf(ctx context.Context, wsp WorkspaceID, owner OwnerKey, refs []Ref) (Taint, error)
}

// InternalOpPrefix is the op-id prefix of ops kelso executes itself ("kelso.content.release@1").
const InternalOpPrefix = "kelso."

// InternalOp is an op an approval executes inside the gateway instead of at a broker. Execute runs in the approval
// execution's transaction (but see OwnTxOp); its result reaches the requester once, through the wait result.
type InternalOp interface {
	Execute(ctx context.Context, q *store.Queries, a Approval) (result []byte, err error)
}

// OwnTxOp is an InternalOp that opens its own transactions: Execute gets a nil q and runs with none open. It is for
// an op that asks the identity side, or runs a service whose refusals are recorded after its transaction rolled back.
type OwnTxOp interface {
	InternalOp
	OwnTransactions()
}

// ExecuteInternal runs an approved internal op, in a transaction of tx unless the op opens its own (OwnTxOp).
func ExecuteInternal(ctx context.Context, tx func(context.Context, WorkspaceID, func(*store.Queries) error) error, wsp WorkspaceID,
	op InternalOp, a Approval) (out []byte, err error) {
	if own, ok := op.(OwnTxOp); ok {
		return own.Execute(ctx, nil, a)
	}
	err = tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		out, err = op.Execute(ctx, q, a)
		return err
	})
	return out, err
}

// InternalOps maps "kelso.<name>@<major>" to its implementation. A missing op fails the approval closed.
type InternalOps map[string]InternalOp

// ChainOwner returns the owner key of a subscription or a watch (23 Who owns a subscription): the chain root and
// the client at the top of the chain. An agent is its own client, so agents an app minted don't share the app's
// subscriptions; an app's chain is keyed by the app; anything else by its OAuth client id, falling back to the leaf.
// A PAT's family carries the PAT's own id ("pat_…") as its client id when PATs are issued, so a PAT sees only what
// it created, never the user's web session's subscriptions. Owner checks compare both parts.
func ChainOwner(p Principal) (root PrincipalID, client string) {
	root = p.Root()
	switch {
	case p.Kind == ids.KindAgent:
		return root, string(p.ID)
	case p.App != "":
		return root, p.App
	case p.ClientID != "":
		return root, p.ClientID
	default:
		return root, string(p.ID)
	}
}

// OwnerKey is ChainOwner's result as a value: the key of subscriptions, watches and read taints.
type OwnerKey struct {
	Root   PrincipalID
	Client string
}

// OwnerOf returns p's owner key.
func OwnerOf(p Principal) OwnerKey {
	r, c := ChainOwner(p)
	return OwnerKey{Root: r, Client: c}
}

// Hash is SHA-256 over the length-prefixed root and client: read_taints.chain_hash.
func (k OwnerKey) Hash() [32]byte {
	h := sha256.New()
	for _, s := range []string{string(k.Root), k.Client} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	return [32]byte(h.Sum(nil))
}

// ClientDecisions verifies a registered app's signed approval decisions (35 Client approvals). The apps registry
// implements it; the approval service uses it.
type ClientDecisions interface {
	// DecisionClient returns the app when it is active with signed_approval_decisions on, and
	// client_approval_disabled otherwise. q, when set, is the caller's transaction (the re-decision at execution
	// reads the app in it rather than holding a second connection); nil reads in a transaction of its own.
	DecisionClient(ctx context.Context, q *store.Queries, wsp WorkspaceID, app AppID) (AppClient, error)
	// VerifyDecision checks a compact decision JWS of app: the setting (as DecisionClient), the signature with one of
	// the app's registered keys, and the claims against want and the app's approval_max_age. A failure is
	// client_decision_invalid with the failing check as detail (signature, claims, expired, step_up_stale). It
	// spends nothing: the caller spends the jti in the transaction that records the decision.
	VerifyDecision(ctx context.Context, wsp WorkspaceID, app AppID, compact string, want ClientDecisionWant) (ClientDecision, error)
	// InboxClients returns the client ids of the active apps with signed_approval_decisions on whose scopes hold
	// approvals:read_all: the apps an approval's events may reach as the person's approval inbox.
	InboxClients(ctx context.Context, wsp WorkspaceID) ([]string, error)
}

// ClientDecisionSnapshotter reads global client settings before a workspace transaction. A snapshot performs only
// workspace-side reads, so execution never opens an identity transaction while it holds a workspace connection.
type ClientDecisionSnapshotter interface {
	Snapshot(ctx context.Context, wsp WorkspaceID) (ClientDecisions, error)
}

// ClientDecisionWant is what a decision must name.
type ClientDecisionWant struct {
	User     UserID     // sub: the person the caller's token acts for
	Approval ApprovalID // aid: the approval the request names
}

// ClientDecision is a verified signed decision.
type ClientDecision struct {
	// Spend, when set, durably spends a managing app's global replay record before the workspace transaction. A failed
	// last transaction leaves it spent: the product reads the approval and signs anew if it is still pending (35).
	Spend         func(context.Context) error
	App           AppID
	JWS           string    // the compact JWS as received
	Decision      string    // approve | answer | reject
	StatementHash []byte    // SHA-256 of the statement bytes; nil for a reject that names no statement
	AMR           []string  // step-up methods
	AuthTime      time.Time // zero for a step-up of none
	JTIHash       []byte    // the replay key
	Expiry        time.Time // keep the jti until then
	KeyID         string    // the header's kid ("" for a one-key set)
	KeyThumbprint string    // RFC 7638 thumbprint of the key that verified it
	// KeyJWK is the public JWK of the key that verified it, as approval.decided records it for offline checks.
	KeyJWK map[string]string
}

// ClientApprovalService is the approval service's part for client approvals (35 Client approvals): an app's own
// token for a person builds kelso's statement for one approval and sends the app's signed decision over it.
type ClientApprovalService interface {
	// ClientStatement builds and stores the statement of approval id for p's app to have signed.
	ClientStatement(ctx context.Context, p Principal, id ApprovalID) (ClientStatement, error)
	// ClientDecide verifies the app's signed decision (compact JWS) and records it as the person's approve or
	// reject, through the app.
	ClientDecide(ctx context.Context, p Principal, id ApprovalID, decision string) (Approval, error)
	// ClientRefused records err, a refusal of p's app's decision on approval id that came before ClientDecide (a
	// body the route doesn't take), as ClientDecide records its own refusals.
	ClientRefused(ctx context.Context, p Principal, id ApprovalID, err error)
}

// ClientStatement is a statement built for a client's signed decision.
type ClientStatement struct {
	Approval  ApprovalID
	Statement []byte   // the dCBOR statement bytes
	Hash      [32]byte // SHA-256 of Statement: the decision's st_hash
	Broker    BrokerID
	ExpiresAt time.Time
}

// AccessWatcher follows the access of a principal for an answer that outlives its request: an open stream or a long-poll.
type AccessWatcher interface {
	// WatchAccess starts to follow p, the principal the request was admitted with. The caller closes it.
	WatchAccess(p Principal) (AccessWatch, error)
}

// AccessWatch is one principal's access as it goes on. It is for one goroutine at a time.
type AccessWatch interface {
	// Check answers the principal as its access stands now, or the refusal a request would get once it ended or the token
	// expired. It answers within a few seconds: transient when the check itself gets no answer.
	Check(ctx context.Context) (Principal, error)
	// Stale reports whether the last Check may no longer hold: an end was signalled, the token expired, or it is too old.
	Stale() bool
	// Wait blocks until ch fires (nil: never), Stale turns true, or most is over. It fails only when ctx ends.
	Wait(ctx context.Context, ch <-chan struct{}, most time.Duration) error
	Close()
}
