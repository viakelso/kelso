// Package events implements events from services in the gateway (docs/design/23-events-and-watches.md).
//
// The files queue*.go, deliver*.go, sse*.go, sweep*.go and system*.go hold subscriptions and their queues: Queue
// implements core.SubscriptionStore and core.EventSink over Postgres.
//
//   - A subscription belongs to the chain that created it (core.OwnerOf: the chain root and the client at its top).
//     Every method acting for a principal answers not_found for a subscription of another chain, so ids can't be
//     probed; an admin (admin:connections) sees metadata and may delete, never read, ack or stream.
//   - Queued events are encrypted under a per-subscription data key (AES-256-GCM), wrapped by the workspace's
//     event-queue key with AAD that binds workspace and subscription; each event's AAD binds workspace, subscription and
//     event id. Deleting a subscription deletes its wrapped key with its rows, so queued content is gone at once.
//   - What is shredded, precisely (23 Subscriptions and delivery: one data key per subscription; deleted at ack or
//     expiry; "deleting a subscription destroys its key"): acked and expired events are deleted, not shredded.
//     Their ciphertext can survive in dead tuples until vacuum, in WAL and in backups, and stays decryptable there
//     while the subscription's key exists, i.e. for the subscription's life. Only deleting the subscription (by
//     its owner, an admin, or revocation) or the workspace destroys a key. Keys per time period would not change this
//     on their own: a period key's wrapped row sits in the same WAL and backups as its ciphertext, under the same
//     workspace key; they help only together with retiring and destroying event-queue key versions, which needs the
//     re-wrap job to cover subscriptions.key_wdek (not done: a disabled old version makes Enqueue for that
//     subscription fail). So the sweeper deleting an expired row is not crypto-shredding.
//   - Cursors are "cur_" + base64url(subscription ‖ position ‖ epoch ‖ tag), the tag an HMAC under a key derived
//     per subscription from the workspace's event-cursor key; epoch is the SSE stream's that handed the cursor out
//     (0 for a pull). A cursor of another subscription, a changed one, or one beyond the last position delivered is
//     cursor_invalid; one of a replaced stream can't ack (conflict stream_replaced).
//   - Delivery: a read (pull, long-poll or the SSE stream) returns events after a cursor, or the oldest unacked;
//     each event is checked against the subscriber's policy at delivery time (DeliveryPolicy), counted, moved to
//     the dead letters after MaxDeliveries, and the reading token's reader session (its own work session, or an
//     interactive app's reader session of its family) is raised to the delivered events' taint
//     (core.TaintTracker.RaiseTo) before anything is returned. Acks are cumulative and delete.
//   - Waiting holds no database connection: Run listens on the kelso_events channel (store.Listen, one connection
//     per process), which the triggers on event_queue and subscriptions notify after the commit of an
//     enqueue, a stream change or a deletion, and those on token families, users and web sessions when access ends;
//     waiters re-check on a notification, and every Recheck interval in case
//     one was lost.
//   - Limits (23 The queue) answer limit_exceeded naming the limit; a subscription's overflow and expiry drop
//     events with one subscription.gap event naming the sources and time ranges lost. The per-subscription caps
//     hold at every enqueue; the workspace's queue storage (WorkspaceQueueBytes) is enforced by Sweep, about every
//     minute, so a workspace can exceed it in between by what its subscriptions take in a minute (each still capped).
//     A page or stream batch holds about MaxPageBytes of plaintext. Long-poll and stream limits are per instance:
//     with n instances behind a balancer a principal can hold n times as many.
//   - Deliveries are counted per event handed out, not per position: parallel long-polls of one subscription that each get the
//     same event count one delivery each, so MaxDeliveries is reached sooner by a consumer that polls in parallel.
//   - DeleteForChain with an empty client deletes every subscription of the root (user revocation only). It
//     deletes by owner key, so an agent's subscriptions (owner agt_…) go with the agent's chain, not the app's.
//
// Errors are *kelso.Error with the codes of api/problem; they name ids and limits, never event content, keys or
// cursors' MACs. Logs carry ids only.
package events

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/latency"
)

// Defaults of the queue (23 The queue, Limits across subscriptions). QueueLimits overrides each. The subscriptions
// per principal and per workspace are workspace settings (core.LimitSettings); these are their defaults. The
// long-polls and streams bound connections the gateway holds open, so they stay the gateway's own.
const (
	DefaultTTL                = 72 * time.Hour // how long an unacked event is kept
	MinTTL                    = time.Hour      // the shortest TTL a subscription may set (the schema's bound)
	MaxTTL                    = 7 * 24 * time.Hour
	SubscriptionsPerOwner     = core.DefaultSubscriptionsPerPrincipal // per principal (owner key: chain root and client)
	SubscriptionsPerWorkspace = core.DefaultSubscriptionsPerWorkspace //
	MaxEventsPerSub           = 10000                                 // unacked events per subscription
	MaxBytesPerSub            = 50 << 20                              // plaintext bytes per subscription
	WorkspaceQueueBytes       = 2 << 30                               // plaintext bytes per workspace
	LongPollsPerOwner         = 20                                    // concurrent long-polls per principal
	LongPollsPerWorkspace     = 1000                                  //
	StreamsPerOwner           = 10                                    // open SSE streams per principal
	MaxDeliveries             = 50                                    // deliveries before an event is dead-lettered
	MaxEventBytes             = 4 << 20                               // one event's plaintext
	MaxReadLimit              = 500                                   // events per pull
	MaxPageBytes              = 8 << 20                               // plaintext bytes per pull or stream batch (at least one event)
	DefaultReadLimit          = 100                                   //
	MaxWait                   = 60 * time.Second                      // the longest long-poll
	DefaultRecheck            = 15 * time.Second                      // how often a waiter re-checks without a notification
	DefaultAccessTimeout      = 5 * time.Second                       // how long a waiter's access check may take
	MaxNameChars              = 200                                   // a subscription's name, in characters
	MaxSystemTypes            = 32                                    // system types per subscription
	NotifyChannel             = "kelso_events"                        // the channel of the queue's triggers
)

// QueueKeys gives the workspace's current key of a purpose. *keys.Manager implements it.
type QueueKeys interface {
	Current(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose) (keys.Key, error)
}

// Verdict is what becomes of an event at delivery.
type Verdict int

// Verdicts. The zero value gives nothing out and loses nothing.
const (
	Hold   Verdict = iota // the policy says no for now: it stays queued, and goes to a reader that may have it later
	Allow                 // it goes to the reader
	Refuse                // no watch of the subscription is left on its source, or the consent for it is gone: it is dropped
	// Withhold: whoever it came for may no longer use the connection's credential. It is dropped, and a gap says so and
	// why: the error that comes with the verdict (consents.Withheld).
	Withhold
)

// DeliveryPolicy answers, at delivery time, whether a principal may receive a subscription's events of a source: whether the
// subscription's watches on it may run, and the principal may run the source's read op on the source's connection with its
// target (23 Who sees what). It is provided with the watches, which build the read op's descriptor; it may cache per policy
// version. An error fails the read (nothing is delivered and nothing is dropped), but for two: with Withhold it says why the event
// is dropped, and with provider_rule the event is held, and the page says why (core.EventPage.HeldBack).
type DeliveryPolicy interface {
	Deliverable(ctx context.Context, p core.Principal, sub core.SubscriptionID, src core.SourceID) (Verdict, error)
}

// QueueLimits overrides the defaults above; zero fields keep them. SubscriptionsPerOwner and SubscriptionsPerWorkspace
// apply where the workspace doesn't set subscriptions_per_principal or subscriptions_per_workspace.
type QueueLimits struct {
	SubscriptionsPerOwner, SubscriptionsPerWorkspace int
	MaxEventsPerSub                                  int
	MaxBytesPerSub, WorkspaceQueueBytes              int64
	MaxPageBytes                                     int64
	LongPollsPerOwner, LongPollsPerWorkspace         int
	StreamsPerOwner                                  int
	MaxDeliveries                                    int
}

// QueueConfig wires a Queue.
type QueueConfig struct {
	Store   *store.Store
	Keys    QueueKeys          // the event-queue and event-cursor keys' current versions
	Wrapper keywrap.KeyWrapper // wraps subscription keys and derives cursor keys; the records decide the version
	Audit   core.AuditLog
	// Delivery checks source events at delivery time. Without it no source event is delivered: they stay queued
	// until it is wired or they expire (fails closed), and reads skip them, so system events behind them still
	// come. A cumulative ack past such events deletes them undelivered (they were never deliverable here).
	Delivery DeliveryPolicy
	// Taints, optional: delivery raises the reader session (RaiseTo) and records the delivered event ids (Record) for
	// kelso_taint_from; creation asks it for an interactive app's reader session. Without it nothing is raised.
	Taints core.TaintTracker
	// Apps, optional: tells an interactive app from an automated one at creation (core.AppClient.Automation). Without
	// it, or when the lookup fails, an app counts as automated (fails closed: its own session is the reader).
	Apps core.AppRegistry
	// Sources, optional: deleting a subscription releases the sources of the watches it deletes (a *Sources, which
	// also syncs them with the brokers after the commit). Without it the sources stay held until their next release.
	Sources core.SourceManager
	// Approvals, optional: at delivery, whether an app reader still sees an approval whose event reached its
	// approval inbox (visibility scope approvals:read_all; 35 Client approvals). Without it those events are dropped.
	Approvals ApprovalVisibility
	// Queued, optional: told the workspace of events once they are queued. The workspace may hold too many now, which only
	// Sweep looks after. It must not block.
	Queued func(core.WorkspaceID)
	// Reader, optional: told the workspace when another access than before read a subscription. A watch may wait for it
	// (Watches.Round). It must not block.
	Reader func(core.WorkspaceID)
	// Access answers a reader as its credentials stand now, or refuses it once they ended: an open stream and a waiting
	// long-poll ask it again (reader.go), and so does whoever uses WatchAccess. Without it no stream opens and no poll waits.
	Access func(ctx context.Context, p core.Principal) (core.Principal, error)
	// Used is told of a stream when it opens and at each check (accessuse.Routes). Optional.
	Used func(ctx context.Context, p core.Principal)
	// AccessTimeout bounds one such check; without an answer by then the stream or poll ends. 0: DefaultAccessTimeout.
	AccessTimeout time.Duration
	Limits        QueueLimits
	Recheck       time.Duration // 0: DefaultRecheck
	Clock         core.Clock    // default: the system clock
	Log           *slog.Logger  // default: discard
}

// Queue implements core.SubscriptionStore and core.EventSink. It is safe for concurrent use; several gateway
// instances may share one database (every change of a subscription runs under its row lock), but the long-poll and
// stream limits are counted per instance.
type Queue struct {
	cfg QueueConfig
	lim QueueLimits
	hub *waitHub

	expiring jobs.Rows // the subscriptions whose events expire
	ended    jobs.Rows // the roots whose subscriptions end
	page     int32     // subscriptions that it reads at once

	mu        sync.Mutex
	polls     map[core.OwnerKey]int // open long-polls per owner
	pollsWsp  map[core.WorkspaceID]int
	streams   map[core.OwnerKey]int
	ackAudits map[core.SubscriptionID]ackAudit // subscription.acked, coalesced per minute
	notes     limitNotes                       // when a refusal at a limit was last audited
}

type ackAudit struct {
	wsp  core.WorkspaceID
	last time.Time
	n    int    // acks since the last entry
	pos  uint64 // the position of the latest of them
}

// takeAck removes a subscription's coalescing state and returns its acks not yet audited (0 when none).
func (s *Queue) takeAck(id core.SubscriptionID) ackAudit {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.ackAudits[id]
	delete(s.ackAudits, id)
	return a
}

// appendAcked appends subscription.acked for n acks up to pos.
func (s *Queue) appendAcked(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.SubscriptionID, n int,
	pos uint64, now time.Time) error {
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
		Event: core.EventSubscriptionAcked, Time: now, Fields: map[string]any{
			"subscription": string(id), "acks": n, "position": pos,
		}})
}

// AcksDue returns how long until Sweep has acks of the workspace to write that coalescing held back, 0 when it has none.
func (s *Queue) AcksDue(wsp core.WorkspaceID) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	due, now := time.Duration(0), s.now()
	for _, a := range s.ackAudits {
		if a.wsp != wsp {
			continue
		}
		if in := max(a.last.Add(time.Minute).Sub(now), time.Millisecond); due == 0 || in < due {
			due = in
		}
	}
	return due
}

// flushAcks writes the pending ack counts of the workspace's subscriptions whose last entry is a minute old, and
// forgets subscriptions with no acks for longer (Sweep runs it, so a quiet subscription's last acks are audited).
func (s *Queue) flushAcks(ctx context.Context, wsp core.WorkspaceID, now time.Time) error {
	type due struct {
		id core.SubscriptionID
		a  ackAudit
	}
	var out []due
	s.mu.Lock()
	for id, a := range s.ackAudits {
		switch {
		case a.wsp != wsp || now.Sub(a.last) < time.Minute:
		case a.n > 0:
			out = append(out, due{id, a})
			s.ackAudits[id] = ackAudit{wsp: wsp, last: now}
		default:
			delete(s.ackAudits, id)
		}
	}
	s.mu.Unlock()
	if len(out) == 0 {
		return nil
	}
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		for _, d := range out {
			if err := s.appendAcked(ctx, q, wsp, d.id, d.a.n, d.a.pos, now); err != nil {
				return err
			}
		}
		return nil
	})
}

var (
	_ core.SubscriptionStore = (*Queue)(nil)
	_ core.EventSink         = (*Queue)(nil)
)

// NewQueue checks cfg and returns a Queue. Run must run for long-polls and streams to wake promptly.
func NewQueue(cfg QueueConfig) (*Queue, error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("events: Store is required")
	case cfg.Keys == nil || cfg.Wrapper == nil:
		return nil, errors.New("events: Keys and Wrapper are required")
	case cfg.Audit == nil:
		return nil, errors.New("events: Audit is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Recheck <= 0 {
		cfg.Recheck = DefaultRecheck
	}
	if cfg.AccessTimeout <= 0 {
		cfg.AccessTimeout = DefaultAccessTimeout
	}
	l := cfg.Limits
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.SubscriptionsPerOwner, SubscriptionsPerOwner)
	def(&l.SubscriptionsPerWorkspace, SubscriptionsPerWorkspace)
	def(&l.MaxEventsPerSub, MaxEventsPerSub)
	def(&l.LongPollsPerOwner, LongPollsPerOwner)
	def(&l.LongPollsPerWorkspace, LongPollsPerWorkspace)
	def(&l.StreamsPerOwner, StreamsPerOwner)
	def(&l.MaxDeliveries, MaxDeliveries)
	if l.MaxBytesPerSub <= 0 {
		l.MaxBytesPerSub = MaxBytesPerSub
	}
	if l.WorkspaceQueueBytes <= 0 {
		l.WorkspaceQueueBytes = WorkspaceQueueBytes
	}
	if l.MaxPageBytes <= 0 {
		l.MaxPageBytes = MaxPageBytes
	}
	return &Queue{cfg: cfg, lim: l, page: sweepBatch, hub: newWaitHub(), polls: map[core.OwnerKey]int{},
		pollsWsp: map[core.WorkspaceID]int{}, streams: map[core.OwnerKey]int{},
		ackAudits: map[core.SubscriptionID]ackAudit{}}, nil
}

// ApprovalVisibility tells whether a reader sees an approval (the approval service: its GET rule).
type ApprovalVisibility interface {
	// InboxVisible reads in q, the delivery's transaction (the same workspace), so a delivery holds one connection.
	InboxVisible(ctx context.Context, q *store.Queries, p core.Principal, id core.ApprovalID) (bool, error)
}

// SetApprovals sets QueueConfig.Approvals where the approval service is built after the queue (it sends the queue its
// events). Call it before the queue is used.
func (s *Queue) SetApprovals(a ApprovalVisibility) { s.cfg.Approvals = a }

// SetAccess sets QueueConfig.Access where tokens and web sessions are built after the queue. Call it before the queue is
// used.
func (s *Queue) SetAccess(f func(ctx context.Context, p core.Principal) (core.Principal, error)) {
	s.cfg.Access = f
}

// SetUsed sets QueueConfig.Used, as SetAccess does.
func (s *Queue) SetUsed(f func(ctx context.Context, p core.Principal)) {
	s.cfg.Used = f
}

// SetWatches sets the delivery policy and the source manager (QueueConfig.Delivery and Sources) where the watches
// are built after the queue (they send it watch.paused and watch.resumed). Call it before the queue is used.
func (s *Queue) SetWatches(d DeliveryPolicy, sources core.SourceManager) {
	s.cfg.Delivery, s.cfg.Sources = d, sources
}

// Run listens for queue notifications until ctx ends and wakes the waiters they name. Run it once per process.
func (s *Queue) Run(ctx context.Context) error {
	if s.cfg.Delivery == nil {
		s.cfg.Log.Warn("events: no delivery policy; source events stay queued, undelivered, until it is wired or they expire")
	}
	return s.cfg.Store.Listen(ctx, NotifyChannel, func(payload string) {
		if payload == "" {
			s.hub.wakeAll() // (re)connected: anything may have happened meanwhile
			return
		}
		wsp, sub, ok := strings.Cut(payload, ":")
		if !ok {
			return
		}
		s.hub.wake(core.WorkspaceID(wsp), core.SubscriptionID(sub))
	})
}

// now is the clock at the database's precision.
func (s *Queue) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

// tx runs fn in a transaction of workspace ten. A *kelso.Error from fn is returned as is; anything else becomes
// internal, with the cause kept for logs only.
func (s *Queue) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	err := s.cfg.Store.WithWorkspace(ctx, wsp, fn)
	if err == nil {
		return nil
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	if errors.Is(err, core.ErrStreamReplaced) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// queueInternal wraps an unexpected failure; what names the step, never a value.
func queueInternal(what string, err error) *kelso.Error {
	return kelso.Wrap(problem.Internal, fmt.Errorf("events: %s: %w", what, err), "")
}

func subNotFound() error { return kelso.New(problem.NotFound, "") }

func subOwned(p core.Principal, r store.Subscription) bool {
	o := core.OwnerOf(p)
	return p.Workspace != "" && string(o.Root) == r.RootPrincipalID && o.Client == r.Client && o.Root != ""
}

func subAdmin(p core.Principal) bool { return p.HasScope(core.ScopeAdminConnections) }

// ---------------------------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------------------------

// subKeyAAD binds a subscription's wrapped data key to its workspace and subscription.
func subKeyAAD(wsp core.WorkspaceID, sub core.SubscriptionID) []byte {
	return aead.AAD(keywrap.PurposeEventQueue, string(wsp), "subscriptions", string(sub), "key", 1)
}

// eventAAD binds a queued event's ciphertext to its workspace, subscription and event id (23 The queue).
func eventAAD(wsp core.WorkspaceID, sub core.SubscriptionID, eventID string) []byte {
	return aead.Frame(string(keywrap.PurposeEventQueue), string(wsp), "event_queue", string(sub), eventID, "body_enc")
}

// newSubKey creates a subscription's data key and wraps it under the workspace's active event-queue key.
func (s *Queue) newSubKey(ctx context.Context, wsp core.WorkspaceID, sub core.SubscriptionID) (dek []byte, wdek []byte, kref string, err error) {
	k, err := s.cfg.Keys.Current(ctx, wsp, keywrap.PurposeEventQueue)
	if err != nil {
		return nil, nil, "", queueInternal("event-queue key", err)
	}
	dek = make([]byte, aead.KeySize)
	_, _ = rand.Read(dek) // crypto/rand.Read never fails (Go 1.24+)
	wk, err := s.cfg.Wrapper.Wrap(ctx, k.Ref, dek, subKeyAAD(wsp, sub))
	if err != nil {
		clear(dek)
		return nil, nil, "", queueInternal("wrap subscription key", err)
	}
	if wk.Ref != k.Ref {
		clear(dek)
		return nil, nil, "", queueInternal("wrap subscription key", keys.ErrBackend)
	}
	return dek, wk.Ciphertext, keys.FormatRef(k.Ref), nil
}

// usableRef checks, in q's transaction, that a stored key reference names this workspace and purpose and a version
// the workspace's records still allow (active or retiring), so a disabled or shredded key stops working at once.
func usableRef(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, p keywrap.Purpose, kref string) (keywrap.KeyRef, error) {
	ref, err := keys.ParseRef(kref)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != p || ref.Version == 0 || ref.Version > 1<<30 {
		return keywrap.KeyRef{}, keys.ErrForeignRef
	}
	row, err := q.GetWorkspaceKeyVersion(ctx, string(wsp), string(p), int32(ref.Version))
	if store.IsNotFound(err) {
		return keywrap.KeyRef{}, keys.ErrKeyUnusable
	}
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if st := keys.Status(row.Status); (st != keys.StatusActive && st != keys.StatusRetiring) || row.KeyRef != kref {
		return keywrap.KeyRef{}, keys.ErrKeyUnusable
	}
	return ref, nil
}

// openSubKey unwraps a subscription's data key in q's transaction. The caller zeroes it after use.
func (s *Queue) openSubKey(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r store.Subscription) ([]byte, error) {
	ref, err := usableRef(ctx, q, wsp, keywrap.PurposeEventQueue, r.KeyKref)
	if err != nil {
		return nil, queueInternal("subscription key", err)
	}
	dek, err := s.cfg.Wrapper.Unwrap(store.Join(ctx, q), keywrap.WrappedKey{Ref: ref, Ciphertext: r.KeyWdek},
		subKeyAAD(wsp, core.SubscriptionID(r.ID)))
	if err != nil {
		return nil, queueInternal("unwrap subscription key", err)
	}
	if len(dek) != aead.KeySize {
		clear(dek)
		return nil, queueInternal("unwrap subscription key", keys.ErrBackend)
	}
	return dek, nil
}

// ---------------------------------------------------------------------------------------------------------------
// Subscriptions
// ---------------------------------------------------------------------------------------------------------------

// checkSystemTypes validates and normalises a list of system event types (sorted, without duplicates).
func checkSystemTypes(ts []string) ([]string, error) {
	if len(ts) > MaxSystemTypes {
		return nil, kelso.New(problem.InvalidInput, "system_types: too many")
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		if !latency.IsSystemType(t) {
			return nil, kelso.New(problem.InvalidInput, "system_types: unknown type")
		}
		out = append(out, t)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func checkName(n string) error {
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > MaxNameChars || strings.ContainsFunc(n, isControl) {
		return kelso.New(problem.InvalidInput, "name")
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

func checkTTL(d time.Duration) (time.Duration, error) {
	if d == 0 {
		return DefaultTTL, nil
	}
	if d < MinTTL || d > MaxTTL || d%time.Second != 0 {
		return 0, kelso.New(problem.InvalidInput, "ttl_s")
	}
	return d, nil
}

// readerSession picks the work session p reads under (23 Taint: reader session). An agent, a PAT, an automated app
// or a user's client reads under its own family's session; an interactive app gets its family's separate reader
// session, which no token writes under. Create stores the creator's (reader_session_id, shown on the subscription);
// deliveries raise the reading principal's, resolved per read (deliverySession).
func (s *Queue) readerSession(ctx context.Context, p core.Principal) (*string, error) {
	if p.App != "" && p.Family != "" && s.cfg.Apps != nil && s.cfg.Taints != nil {
		c, err := s.cfg.Apps.Client(ctx, p.Workspace, p.ClientID)
		if err == nil && c.App == core.AppID(p.App) && c.Automation == core.AutomationInteractive {
			rs, err := s.cfg.Taints.ReaderSession(ctx, p.Workspace, p.Family)
			if err != nil {
				return nil, queueInternal("reader session", err)
			}
			v := string(rs)
			return &v, nil
		}
	}
	if p.Session == "" {
		return nil, nil
	}
	v := string(p.Session)
	return &v, nil
}

// deliverySession is the session a read by p raises: the reading principal's reader session, never the one stored
// at creation, so a token that reads under a newer session (re-minted agent, re-authorised app, a new session
// after the old one expired) can't write untainted after reading untrusted events. A user at the web console has no
// work session and writes under none, so nothing is raised; nor for the user's own CLI, a device login (chain user →
// device, no app) without a work session: its op reads raise no session either (05 Work sessions: "a device login
// normally has none"), so it reads its own subscriptions' events as it reads ops. Any other principal without a session
// (an agent, a PAT, an app) is refused with insufficient_scope (403, detail session): re-authenticating wouldn't help,
// a token with a session would. Without a TaintTracker nothing is raised.
func (s *Queue) deliverySession(ctx context.Context, p core.Principal) (core.SessionID, error) {
	if s.cfg.Taints == nil {
		return "", nil
	}
	rs, err := s.readerSession(ctx, p)
	if err != nil {
		return "", err
	}
	switch {
	case rs != nil:
		return core.SessionID(*rs), nil
	case p.WebSession != "", userDevice(p):
		return "", nil
	default:
		return "", kelso.New(problem.InsufficientScope, "session")
	}
}

// userDevice reports whether p is the user's own CLI: a device token whose chain is the user and the device, with no
// app. Its reads raise no work session (it normally has none), in ops as in event deliveries.
func userDevice(p core.Principal) bool {
	return p.ID.Kind() == ids.KindDevice && p.Chain.Leaf() == p.ID && p.Root().Kind() == ids.KindUser &&
		len(p.Chain.IDs) == 2 && p.App == ""
}

// Create implements core.SubscriptionStore. content none is for admins only.
func (s *Queue) Create(ctx context.Context, p core.Principal, req core.SubscriptionRequest) (core.Subscription, error) {
	owner := core.OwnerOf(p)
	if owner.Root == "" || p.Workspace == "" {
		return core.Subscription{}, kelso.New(problem.Unauthenticated, "")
	}
	switch req.Content {
	case "":
		req.Content = core.ContentFull
	case core.ContentFull:
	case core.ContentNone:
		if !subAdmin(p) {
			return core.Subscription{}, kelso.New(problem.InsufficientScope, core.ScopeAdminConnections)
		}
	default:
		return core.Subscription{}, kelso.New(problem.InvalidInput, "content")
	}
	if err := checkName(req.Name); err != nil {
		return core.Subscription{}, err
	}
	types, err := checkSystemTypes(req.SystemTypes)
	if err != nil {
		return core.Subscription{}, err
	}
	ttl, err := checkTTL(req.TTL)
	if err != nil {
		return core.Subscription{}, err
	}
	reader, err := s.readerSession(ctx, p)
	if err != nil {
		return core.Subscription{}, err
	}
	wsp := p.Workspace
	id := core.SubscriptionID(ids.New(ids.PrefixSubscription))
	dek, wdek, kref, err := s.newSubKey(ctx, wsp, id)
	if err != nil {
		return core.Subscription{}, err
	}
	clear(dek) // the key is only unwrapped when events are sealed or opened
	now := s.now()
	var out core.Subscription
	var hit *limitHit
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		hit = nil
		if err := q.SubLockWorkspace(ctx, string(wsp)); err != nil {
			return err
		}
		h, err := s.checkLimits(ctx, q, wsp, owner, now)
		hit = h
		if err != nil {
			return err
		}
		bytes, err := q.EventWorkspaceBytes(ctx, string(wsp))
		if err != nil {
			return err
		}
		if bytes >= s.lim.WorkspaceQueueBytes {
			return kelso.New(problem.LimitExceeded, problem.LimitQueueStorage)
		}
		if err := q.SubInsert(ctx, store.SubInsertParams{WorkspaceID: string(wsp), ID: string(id), Name: req.Name,
			RootPrincipalID: string(owner.Root), Client: owner.Client, ReaderSessionID: reader,
			Content: string(req.Content), SystemTypes: types, TtlS: int32(ttl / time.Second), KeyWdek: wdek, //nolint:gosec // TTL checked to 1h..7d
			KeyKref: kref, Now: now, App: string(appOf(p.App, owner.Client))}); err != nil {
			return err
		}
		if req.Created != nil {
			if err := req.Created(ctx, q, string(id)); err != nil {
				return err
			}
		}
		if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig,
			Event: core.EventSubscriptionCreated, Time: now, Fields: map[string]any{
				"subscription": string(id), "chain": chainIDs(p.Chain), "client": owner.Client,
				"content": string(req.Content), "system_types": types, "ttl_s": int(ttl / time.Second),
			}}); err != nil {
			return err
		}
		rows, err := q.SubGet(ctx, string(wsp), string(id))
		if err != nil || len(rows) != 1 {
			return errors.Join(err, errors.New("events: created subscription not found"))
		}
		out = subView(rows[0].Subscription, rows[0].Watches, rows[0].Unacked, rows[0].DeadLetters)
		return nil
	})
	if hit != nil {
		s.limitReached(ctx, wsp, *hit, now)
	}
	if err != nil {
		return core.Subscription{}, err
	}
	return out, nil
}

// checkLimits checks the subscriptions per workspace and per principal before a create, against the workspace's
// settings (core.LimitSettings) or else the queue's limits. A refusal names the setting and returns what it hit, for
// limitReached once the transaction is over; a create that brings a count to four fifths of its limit is audited
// (subscription.limit_near) in the transaction, so the entry stands only if the subscription does.
func (s *Queue) checkLimits(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, o core.OwnerKey, now time.Time) (*limitHit, error) {
	set, err := core.ReadLimitSettings(ctx, q, wsp)
	if err != nil {
		return nil, err
	}
	set = set.Or(core.LimitSettings{SubscriptionsPerPrincipal: s.lim.SubscriptionsPerOwner,
		SubscriptionsPerWorkspace: s.lim.SubscriptionsPerWorkspace})
	all, err := q.SubCountWorkspace(ctx, string(wsp))
	if err != nil {
		return nil, err
	}
	mine, err := q.SubCountOwner(ctx, string(wsp), string(o.Root), o.Client)
	if err != nil {
		return nil, err
	}
	hits := []limitHit{
		{setting: core.SettingSubscriptionsPerWorkspace, limit: set.SubscriptionsPerWorkspace, count: int(all), owner: o},
		{setting: core.SettingSubscriptionsPerPrincipal, limit: set.SubscriptionsPerPrincipal, count: int(mine), owner: o},
	}
	for _, h := range hits {
		if h.count >= h.limit {
			return &h, limitExceeded(problem.LimitSubscriptions, h.setting, h.limit)
		}
	}
	for _, h := range hits {
		if h.near() {
			if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig,
				Event: EventSubscriptionLimitNear, Time: now, Fields: h.fields()}); err != nil {
				return nil, err
			}
		}
	}
	return nil, nil
}

// limitReached audits a refusal at a subscription limit (subscription.limit_reached), at most once an hour for the
// same principal and setting, in a transaction of its own (the refused one rolled back), also when the caller has gone.
// Best effort: a failure is logged.
func (s *Queue) limitReached(ctx context.Context, wsp core.WorkspaceID, h limitHit, now time.Time) {
	due, suppressed := s.notes.due(wsp, h, now)
	if !due {
		return
	}
	fields := h.fields()
	fields["suppressed"] = suppressed
	if err := audit.Refused(ctx, wsp, core.AuditConfig, func(ctx context.Context) error {
		return s.tx(ctx, wsp, func(q *store.Queries) error {
			return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig,
				Event: EventSubscriptionLimitReached, Time: now, Fields: fields})
		})
	}); err != nil {
		s.notes.forget(wsp, h, suppressed)
		s.cfg.Log.WarnContext(ctx, "subscription limit audit", "setting", h.setting, "err", err.Error())
	}
}

func chainIDs(c core.Chain) []string {
	out := make([]string, len(c.IDs))
	for i, id := range c.IDs {
		out[i] = string(id)
	}
	return out
}

func subView(r store.Subscription, watches, unacked, dead int32) core.Subscription {
	out := core.Subscription{ID: core.SubscriptionID(r.ID), Workspace: core.WorkspaceID(r.WorkspaceID), Name: r.Name,
		Root: core.PrincipalID(r.RootPrincipalID), Client: r.Client, Content: core.SubscriptionContent(r.Content),
		SystemTypes: slices.Clone(r.SystemTypes), TTL: time.Duration(r.TtlS) * time.Second, Watches: int(watches),
		Unacked: int(unacked), DeadLetters: int(dead), CreatedAt: r.CreatedAt, App: core.AppID(r.App)}
	if out.SystemTypes == nil {
		out.SystemTypes = []string{}
	}
	if r.ReaderSessionID != nil {
		out.ReaderSession = core.SessionID(*r.ReaderSessionID)
	}
	return out
}

// Get implements core.SubscriptionStore: the owner, or an admin (metadata).
func (s *Queue) Get(ctx context.Context, p core.Principal, id core.SubscriptionID) (core.Subscription, error) {
	var out core.Subscription
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.SubGet(ctx, string(p.Workspace), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0].Subscription) && !subAdmin(p) {
			return subNotFound()
		}
		r := rows[0]
		out = subView(r.Subscription, r.Watches, r.Unacked, r.DeadLetters)
		return nil
	})
	if err != nil {
		return core.Subscription{}, err
	}
	out.Streaming = s.hub.streaming(p.Workspace, id)
	return out, nil
}

// List implements core.SubscriptionStore: the caller's own subscriptions, or every one of the workspace for an admin.
// cursor is the last id of the previous page.
func (s *Queue) List(ctx context.Context, p core.Principal, limit int, cursor string) (core.SubscriptionPage, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if cursor != "" && ids.Check(ids.PrefixSubscription, cursor) != nil {
		return core.SubscriptionPage{}, kelso.New(problem.CursorInvalid, "")
	}
	owner := core.OwnerOf(p)
	out := core.SubscriptionPage{Items: []core.Subscription{}}
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		type row struct {
			s                      store.Subscription
			watches, unacked, dead int32
		}
		var rows []row
		if subAdmin(p) {
			rs, err := q.SubListWorkspace(ctx, string(p.Workspace), cursor, int32(limit+1)) //nolint:gosec // limit ≤ 200
			if err != nil {
				return err
			}
			for _, r := range rs {
				rows = append(rows, row{r.Subscription, r.Watches, r.Unacked, r.DeadLetters})
			}
		} else {
			rs, err := q.SubListOwner(ctx, store.SubListOwnerParams{WorkspaceID: string(p.Workspace),
				RootPrincipalID: string(owner.Root), Client: owner.Client, After: cursor, Lim: int32(limit + 1)}) //nolint:gosec // limit ≤ 200
			if err != nil {
				return err
			}
			for _, r := range rs {
				rows = append(rows, row{r.Subscription, r.Watches, r.Unacked, r.DeadLetters})
			}
		}
		out.Complete = len(rows) <= limit
		if !out.Complete {
			rows = rows[:limit]
			out.Next = rows[limit-1].s.ID
		}
		for _, r := range rows {
			v := subView(r.s, r.watches, r.unacked, r.dead)
			out.Items = append(out.Items, v)
		}
		return nil
	})
	if err != nil {
		return core.SubscriptionPage{}, err
	}
	for i := range out.Items {
		out.Items[i].Streaming = s.hub.streaming(p.Workspace, out.Items[i].ID)
	}
	return out, nil
}

// Update implements core.SubscriptionStore (the owner only).
func (s *Queue) Update(ctx context.Context, p core.Principal, id core.SubscriptionID, patch core.SubscriptionPatch) (core.Subscription, error) {
	arg := store.SubUpdateParams{WorkspaceID: string(p.Workspace), ID: string(id)}
	if patch.Name != nil {
		if err := checkName(*patch.Name); err != nil {
			return core.Subscription{}, err
		}
		arg.Name = patch.Name
	}
	if patch.SystemTypes != nil {
		types, err := checkSystemTypes(patch.SystemTypes)
		if err != nil {
			return core.Subscription{}, err
		}
		arg.SystemTypes = types
	}
	if patch.TTL != nil {
		ttl, err := checkTTL(*patch.TTL)
		if err != nil {
			return core.Subscription{}, err
		}
		v := int32(ttl / time.Second) //nolint:gosec // TTL checked to 1h..7d
		arg.TtlS = &v
	}
	changed := false
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.SubGetForUpdate(ctx, string(p.Workspace), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0]) {
			return subNotFound()
		}
		was := rows[0]
		changed = arg.Name != nil && *arg.Name != was.Name || arg.TtlS != nil && *arg.TtlS != was.TtlS ||
			arg.SystemTypes != nil && !slices.Equal(arg.SystemTypes, was.SystemTypes)
		if _, err = q.SubUpdate(ctx, arg); err != nil {
			return err
		}
		f := map[string]any{"subscription": string(id), "actor": string(p.ID), "chain": chainIDs(p.Chain)}
		if arg.Name != nil {
			f["name_changed"] = true // the name is the user's text: not logged
		}
		if arg.SystemTypes != nil {
			f["system_types"], f["system_types_before"] = arg.SystemTypes, rows[0].SystemTypes
		}
		if arg.TtlS != nil {
			f["ttl_s"], f["ttl_s_before"] = int(*arg.TtlS), int(rows[0].TtlS)
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: p.Workspace, Kind: core.AuditConfig,
			Event: core.EventSubscriptionUpdated, Time: s.now(), Fields: f})
	})
	if err != nil {
		return core.Subscription{}, err
	}
	if changed {
		accessuse.Count(ctx)
	}
	return s.Get(ctx, p, id)
}

// Delete implements core.SubscriptionStore: the owner or an admin. The watches feeding it are deleted with it,
// and its wrapped key goes with the row, so its queued events are unreadable at once.
func (s *Queue) Delete(ctx context.Context, p core.Principal, id core.SubscriptionID) error {
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.SubGetForUpdate(ctx, string(p.Workspace), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0]) && !subAdmin(p) {
			return subNotFound()
		}
		reason := "user"
		if !subOwned(p, rows[0]) {
			reason = "admin" // another member's subscription
		}
		return s.deleteIDs(ctx, q, p.Workspace, rows, reason, &p)
	})
	if err != nil {
		return err
	}
	s.hub.wake(p.Workspace, id)
	s.kickSources(p.Workspace)
	return nil
}

// deleteIDs deletes the locked subscriptions rows with their watches, auditing each deletion (subscription.deleted with
// reason, the actor when there is one, and the events dropped with it).
//
// The watches feeding each go first, in the same transaction, with their sources released (deleteWatchesOf). After the
// commit the caller kicks the source sync.
func (s *Queue) deleteIDs(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, rows []store.Subscription,
	reason string, actor *core.Principal) error {
	now := s.now()
	var by core.PrincipalID
	if actor != nil {
		by = actor.ID
	}
	subs := make([]string, len(rows))
	for i, r := range rows {
		subs[i] = r.ID
		if a := s.takeAck(core.SubscriptionID(r.ID)); a.n > 0 { // the acks still unaudited
			if err := s.appendAcked(ctx, q, wsp, core.SubscriptionID(r.ID), a.n, a.pos, now); err != nil {
				return err
			}
		}
		st, err := q.EventStats(ctx, string(wsp), r.ID)
		if err != nil {
			return err
		}
		f := map[string]any{"subscription": r.ID, "owner": r.RootPrincipalID, "client": r.Client, "reason": reason,
			"events_dropped": int(st.N)}
		if actor != nil {
			f["actor"], f["chain"] = string(actor.ID), chainIDs(actor.Chain)
		}
		if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig,
			Event: core.EventSubscriptionDeleted, Time: now, Fields: f}); err != nil {
			return err
		}
	}
	for _, id := range subs {
		if err := deleteWatchesOf(ctx, q, wsp, core.SubscriptionID(id), s.cfg.Sources, s.cfg.Audit, by, now); err != nil {
			return err
		}
	}
	_, err := q.SubDeleteIDs(ctx, string(wsp), subs)
	return err
}

// kickSources asks the source manager to sync the workspace's sources with the brokers after a commit that released
// some (a *Sources does it in the background; other managers sync on their own schedule).
func (s *Queue) kickSources(wsp core.WorkspaceID) {
	if k, ok := s.cfg.Sources.(interface{ Kick(core.WorkspaceID) }); ok {
		k.Kick(wsp)
	}
}

// DeleteForChain implements core.SubscriptionStore: revocation of an app's consent or a disabled app. Watches
// feeding the subscriptions are deleted with them.
func (s *Queue) DeleteForChain(ctx context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string) (int, error) {
	if root == "" {
		return 0, kelso.New(problem.InvalidInput, "root")
	}
	var subs []string
	n := 0
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n = 0
		if subs, err = q.SubIDsForChain(ctx, string(wsp), string(root), client); err != nil || len(subs) == 0 {
			return err
		}
		rows := make([]store.Subscription, 0, len(subs))
		for _, id := range subs { // in id order, like every other path that locks several subscriptions
			r, err := q.SubGetForUpdate(ctx, string(wsp), id)
			if err != nil {
				return err
			}
			rows = append(rows, r...) // none when it was deleted meanwhile
		}
		n = len(rows)
		return s.deleteIDs(ctx, q, wsp, rows, "revoked", nil)
	})
	if err != nil {
		return 0, err
	}
	for _, id := range subs {
		s.hub.wake(wsp, core.SubscriptionID(id))
	}
	if n > 0 {
		s.kickSources(wsp)
	}
	return n, nil
}

// DeadLetters implements core.SubscriptionStore (the owner only): metadata of events moved out after
// MaxDeliveries. cursor is the last event id of the previous page.
func (s *Queue) DeadLetters(ctx context.Context, p core.Principal, id core.SubscriptionID, limit int, cursor string) (core.DeadLetterPage, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if cursor != "" && ids.Check(ids.PrefixEvent, cursor) != nil {
		return core.DeadLetterPage{}, kelso.New(problem.CursorInvalid, "")
	}
	out := core.DeadLetterPage{Items: []core.DeadLetter{}}
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.SubGet(ctx, string(p.Workspace), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0].Subscription) {
			return subNotFound()
		}
		ds, err := q.DeadLetterList(ctx, store.DeadLetterListParams{WorkspaceID: string(p.Workspace), SubscriptionID: string(id), After: cursor,
			Now: s.now(), Lim: int32(limit + 1)}) //nolint:gosec // limit ≤ 200
		if err != nil {
			return err
		}
		out.Complete = len(ds) <= limit
		if !out.Complete {
			ds = ds[:limit]
			out.Next = ds[limit-1].EventID
		}
		for _, d := range ds {
			dl := core.DeadLetter{Event: d.EventID, Type: d.Type, Deliveries: int(d.Deliveries), DeadAt: d.DeadAt}
			if d.SourceID != nil {
				dl.Source = core.SourceID(*d.SourceID)
			}
			out.Items = append(out.Items, dl)
		}
		return nil
	})
	return out, err
}

// jsonObject decodes a JSON object without losing number precision.
func jsonObject(b []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return nil, errors.New("events: not a JSON object")
	}
	return m, nil
}
