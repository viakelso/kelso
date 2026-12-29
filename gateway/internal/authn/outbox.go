package authn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// The audit outbox (29 Account events in workspace logs). A change on the identity side (a passkey
// registered, a recovery, a sign-in, a passkey removed) is audited in the logs of the workspaces it reaches, which
// are behind another login, so no transaction spans both. The change writes its entries to audit_outbox in its own
// identity transaction (enqueue); after the commit they are appended to each workspace's log (deliver), and pending
// ones again at start and every OutboxRetry (RunOutbox). A change that rolls back leaves no entry, and one that
// commits reaches every log it names. Delivery is idempotent: the entry's append and the workspace's
// audit_outbox_delivered row share a transaction, so an entry delivered twice (a retry racing the first delivery, or
// a crash before the outbox row was deleted) is appended once. The marker's key is the outbox id, which relies on
// the identity side's sequence never rewinding (it would if the identity side alone were restored from an older
// backup); both sides live in one database.
//
// A passkey doesn't reach a workspace while its passkey.registered for it waits in the outbox
// (PasskeyRegistrationPending): an approval it decided would precede its registration in the log, and
// tlog.VerifyApprovalBundle would refuse that approval for good. The gate needs no order between entries: each
// passkey.registered gates its own passkey only.
//
// Order. A RunOutbox pass delivers a workspace's entries oldest first and stops at its first failure, so its log
// receives them in order, except passkey.registered, which goes past a failed earlier entry: a stuck entry must not
// keep every passkey registered after it out of the workspace. The delivery right after a change's commit
// (itxAudited) doesn't wait for older stuck entries either. So an entry can land after later ones; its "time" is
// still its change's.
//
// A stuck entry (older than outboxStuckAfter, with at least one failed delivery) is logged at error level, with its
// workspace and event,
// and fails the gateway's readiness check audit_outbox for its workspace (OutboxHealth). `kelso-gateway admin
// audit-outbox` lists the pending entries, and --drop removes one that can never be delivered (the runbook in
// docs/design/16-operations.md, Audit outbox).

// DefaultOutboxRetry is how often pending audit entries are delivered again (Config.OutboxRetry).
const DefaultOutboxRetry = 30 * time.Second

const (
	// inlineDeliveryTimeout bounds the delivery that follows a change's commit, so a hung workspace database
	// doesn't hold the request open; RunOutbox delivers what it didn't.
	inlineDeliveryTimeout = 10 * time.Second
	// outboxPage is how many pending entries one read of the outbox loads (a page, not a cap: DeliverAudit reads on).
	outboxPage = 500
	// outboxStuckAfter is how old an entry whose delivery failed is when it counts as stuck. An age, not a count of
	// attempts: inline deliveries, every gateway's pass and admin audit-outbox --deliver each add one.
	outboxStuckAfter = 5 * time.Minute
	// markerRetention is how long a delivery marker is kept at least once its entry left the outbox. An entry still
	// committing when the oldest pending id was read can be below it; it is delivered within this time.
	markerRetention = 24 * time.Hour
)

// outboxEntry is an entry written to the outbox, as stored.
type outboxEntry struct {
	id    int64
	wsp   core.WorkspaceID
	entry json.RawMessage
}

// outbox collects what one identity transaction enqueues, for delivery after it commits.
type outbox struct{ entries []outboxEntry }

// enqueue writes entries to the outbox in q's transaction. An admin change's via (core.AdminViaFrom) is recorded
// now, as the audit log would at append time: delivery runs without the request's context.
func (s *Service) enqueue(ctx context.Context, q *identitydb.Queries, ob *outbox, entries ...core.AuditEntry) error {
	for _, e := range entries {
		if via, ok := core.AdminViaFrom(ctx); ok {
			if _, set := e.Fields["via"]; !set {
				e.Fields = maps.Clone(e.Fields)
				if e.Fields == nil {
					e.Fields = map[string]any{}
				}
				e.Fields["via"] = via
			}
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return internal("encode audit "+e.Event, err)
		}
		var passkey *string
		if p, ok := e.Fields["passkey"].(string); ok && e.Event == EventPasskeyRegistered {
			passkey = &p
		}
		id, err := q.EnqueueAuditEntry(ctx, string(e.Workspace), raw, passkey, s.now())
		if err != nil {
			return internal("enqueue audit "+e.Event, err)
		}
		ob.entries = append(ob.entries, outboxEntry{id: id, wsp: e.Workspace, entry: raw})
	}
	return nil
}

// itxAudited runs fn in an identity transaction with an outbox for its audit entries, and delivers them once it has
// committed, without waiting for older entries of the same workspace that are stuck (Order, above). A failed
// delivery is logged and left for RunOutbox: the change has happened.
func (s *Service) itxAudited(ctx context.Context, fn func(q *identitydb.Queries, ob *outbox) error) error {
	var ob outbox
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		ob = outbox{}
		return fn(q, &ob)
	}); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), inlineDeliveryTimeout)
	defer cancel()
	for _, e := range ob.entries {
		if err := s.deliver(dctx, e); err != nil {
			s.cfg.Log.Warn("audit outbox: delivery failed; retried later", "outbox_id", e.id,
				"workspace", string(e.wsp), "err", err)
		}
	}
	return nil
}

// deliver appends one outbox entry to its workspace's log, once, and then deletes it from the outbox; a failure is
// recorded on the entry.
func (s *Service) deliver(ctx context.Context, e outboxEntry) error {
	err := s.cfg.Store.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		n, err := q.MarkAuditOutboxDelivered(ctx, string(e.wsp), e.id, s.now())
		if err != nil || n == 0 {
			return err
		}
		entry, err := decodeEntry(e.entry)
		if err != nil {
			return err
		}
		if entry.Workspace != e.wsp {
			return fmt.Errorf("entry for %s in the outbox of %s", entry.Workspace, e.wsp)
		}
		return s.cfg.Audit.Append(ctx, q, entry)
	})
	if err != nil {
		msg := err.Error()
		if ferr := s.itx(ctx, func(q *identitydb.Queries) error {
			return q.RecordAuditOutboxFailure(ctx, &msg, e.id)
		}); ferr != nil {
			return errors.Join(err, ferr)
		}
		return err
	}
	return s.itx(ctx, func(q *identitydb.Queries) error { return q.DeleteAuditOutbox(ctx, e.id) })
}

// decodeEntry reads an entry as enqueue stored it. Numbers stay json.Number, so the log hashes the fields as it
// would have the originals (audit.encodeField).
func decodeEntry(raw []byte) (core.AuditEntry, error) {
	var e core.AuditEntry
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&e); err != nil {
		return core.AuditEntry{}, fmt.Errorf("decode outbox entry: %w", err)
	}
	return e, nil
}

// DeliverAudit delivers every pending outbox entry, oldest first, logs and returns the failures. A workspace whose
// entry fails gets no later one in this pass but its passkey.registered entries (Order, above). It then prunes the
// gateway workspace's delivery markers that no outbox row can need again.
func (s *Service) DeliverAudit(ctx context.Context) error {
	var errs []error
	failed := map[string]bool{}
	for after := int64(0); ; {
		var rows []identitydb.ListAuditOutboxRow
		if err := s.itx(ctx, func(q *identitydb.Queries) error {
			var err error
			rows, err = q.ListAuditOutbox(ctx, after, outboxPage)
			return err
		}); err != nil {
			err = fmt.Errorf("authn: list audit outbox: %w", err)
			if ctx.Err() == nil {
				s.cfg.Log.Warn("audit outbox: can't read it; retried later", "err", err)
			}
			return errors.Join(append(errs, err)...)
		}
		for _, r := range rows {
			after = r.ID
			if failed[r.WorkspaceID] && r.Event != EventPasskeyRegistered {
				continue
			}
			if err := s.deliver(ctx, outboxEntry{id: r.ID, wsp: core.WorkspaceID(r.WorkspaceID), entry: r.Entry}); err != nil {
				failed[r.WorkspaceID] = true
				errs = append(errs, fmt.Errorf("authn: audit outbox entry %d for %s: %w", r.ID, r.WorkspaceID, err))
				if ctx.Err() == nil {
					s.logFailure(r, err)
				}
			}
		}
		if len(rows) < outboxPage {
			break
		}
	}
	if err := s.pruneMarkers(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// stuck reports whether an entry created at created with attempts failed deliveries is stuck at now.
func stuck(attempts int, created, now time.Time) bool {
	return attempts >= 1 && created.Before(now.Add(-outboxStuckAfter))
}

// stuckLog remembers when this process last logged each stuck entry at error level.
type stuckLog struct {
	mu   sync.Mutex
	last map[int64]time.Time
}

// due reports whether entry id's failure is to be logged at error level at now: the first time it is stuck, then
// once per outboxStuckAfter. Entries no longer failing are forgotten after twice that.
func (l *stuckLog) due(id int64, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = map[int64]time.Time{}
	}
	for k, t := range l.last {
		if now.Sub(t) > 2*outboxStuckAfter {
			delete(l.last, k)
		}
	}
	if t, ok := l.last[id]; ok && now.Sub(t) < outboxStuckAfter {
		return false
	}
	l.last[id] = now
	return true
}

// logFailure logs a failed delivery of r: a warning until the entry is stuck, then an error the first time and
// once per outboxStuckAfter after (debug in between), so a stuck entry stays visible without a line every pass.
func (s *Service) logFailure(r identitydb.ListAuditOutboxRow, err error) {
	attempts, now := int(r.Attempts)+1, s.now()
	args := []any{"outbox_id", r.ID, "workspace", r.WorkspaceID, "event", r.Event, "attempts", attempts, "err", err}
	switch {
	case !stuck(attempts, r.CreatedAt, now):
		s.cfg.Log.Warn("audit outbox: delivery failed; retried later", args...)
	case s.stuckLog.due(r.ID, now):
		s.cfg.Log.Error("audit outbox: entry stuck; see kelso-gateway admin audit-outbox", args...)
	default:
		s.cfg.Log.Debug("audit outbox: delivery failed again", args...)
	}
}

// OutboxHealth is the readiness check audit_outbox: an error when an entry for the gateway's workspace is stuck
// (stuck). The error is a fixed text with the count. Only the gateway's own workspace counts: one per instance.
func (s *Service) OutboxHealth(ctx context.Context) error {
	var n int64
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		n, err = q.CountStuckAuditOutbox(ctx, s.wsp(), s.now().Add(-outboxStuckAfter))
		return err
	}); err != nil {
		return errors.New("audit outbox unreadable")
	}
	if n > 0 {
		return fmt.Errorf("%d audit outbox entries stuck", n)
	}
	return nil
}

// OutboxEntry is a pending audit outbox entry, as `kelso-gateway admin audit-outbox` shows it.
type OutboxEntry struct {
	ID        int64            `json:"id"`
	Workspace core.WorkspaceID `json:"workspace"`
	Event     string           `json:"event"`
	Attempts  int              `json:"attempts"`
	CreatedAt time.Time        `json:"created_at"`
	LastError string           `json:"last_error,omitempty"`
	Stuck     bool             `json:"stuck"`
}

func (s *Service) outboxEntryOf(id int64, wsp, event string, attempts int32, created time.Time, lastErr *string) OutboxEntry {
	e := OutboxEntry{ID: id, Workspace: core.WorkspaceID(wsp), Event: event, Attempts: int(attempts), CreatedAt: created,
		Stuck: stuck(int(attempts), created, s.now())}
	if lastErr != nil {
		e.LastError = *lastErr
	}
	return e
}

// PendingOutbox lists the oldest pending outbox entries of every workspace (one page, outboxPage) and how many wait
// in all.
func (s *Service) PendingOutbox(ctx context.Context) (entries []OutboxEntry, total int64, err error) {
	var rows []identitydb.ListAuditOutboxStatusRow
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		if rows, err = q.ListAuditOutboxStatus(ctx, outboxPage); err != nil {
			return err
		}
		total, err = q.CountAuditOutbox(ctx)
		return err
	}); err != nil {
		return nil, 0, internal("list audit outbox", err)
	}
	out := make([]OutboxEntry, len(rows))
	for i, r := range rows {
		out[i] = s.outboxEntryOf(r.ID, r.WorkspaceID, r.Event, r.Attempts, r.CreatedAt, r.LastError)
	}
	return out, total, nil
}

// EventOutboxDropped records, in the gateway's workspace log, an outbox entry the operator dropped.
const EventOutboxDropped = "audit_outbox.dropped"

// DropOutbox removes a pending entry that can't be delivered (the operator's remedy). The drop is itself audited:
// audit_outbox.dropped, for the gateway's workspace, goes to the outbox in the same transaction, with by (who
// dropped it) and the dropped entry: as stored, in one string member (encodable even when its own fields are why it
// couldn't be appended; the log may truncate a long one), its SHA-256, which survives truncation, and its user, passkey
// and session members, so a drop can't hide what was dropped. The record names the entry's workspace, which is the
// gateway's; a record for another workspace's entry must not name it. A dropped passkey.registered lets its passkey
// reach the workspace without its registration in the log, so approvals it decides there can't be verified offline:
// remove that passkey rather than its entry. not_found when no such entry is pending.
func (s *Service) DropOutbox(ctx context.Context, id int64, by string) (OutboxEntry, error) {
	var e OutboxEntry
	err := s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		r, err := q.DropAuditOutbox(ctx, id)
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "audit outbox entry")
		}
		if err != nil {
			return internal("drop audit outbox entry", err)
		}
		e = s.outboxEntryOf(r.ID, r.WorkspaceID, r.Event, r.Attempts, r.CreatedAt, r.LastError)
		sum := sha256.Sum256([]byte(r.Entry))
		fields := map[string]any{"outbox_id": e.ID, "by": by, "entry_workspace": string(e.Workspace),
			"entry_event": e.Event, "attempts": e.Attempts, "last_error": e.LastError, "entry": r.Entry,
			"entry_sha256": hex.EncodeToString(sum[:])}
		var stored struct {
			Fields map[string]any `json:"fields"`
		}
		if json.Unmarshal([]byte(r.Entry), &stored) == nil {
			for _, k := range []string{"user", "passkey", "session"} {
				if v, ok := stored.Fields[k].(string); ok {
					fields["entry_"+k] = v
				}
			}
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAdmin,
			Event: EventOutboxDropped, Time: s.now(), Fields: fields})
	})
	return e, err
}

// pruneMarkers deletes the gateway workspace's delivery markers whose entries left the outbox (below the oldest pending
// id) more than markerRetention ago. One workspace per instance: the others' markers are pruned by their gateways.
func (s *Service) pruneMarkers(ctx context.Context) error {
	var below int64
	if err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		below, err = q.OldestAuditOutbox(ctx)
		return err
	}); err != nil {
		return fmt.Errorf("authn: oldest audit outbox entry: %w", err)
	}
	before := s.now().Add(-markerRetention)
	if err := s.tx(ctx, func(q *store.Queries) error {
		_, err := q.PruneAuditOutboxDelivered(ctx, s.wsp(), below, before)
		return err
	}); err != nil {
		return fmt.Errorf("authn: prune audit outbox markers: %w", err)
	}
	return nil
}

// RunOutbox delivers pending audit entries now and every OutboxRetry until ctx ends; DeliverAudit logs failures.
func (s *Service) RunOutbox(ctx context.Context) {
	t := time.NewTicker(s.cfg.OutboxRetry)
	defer t.Stop()
	for {
		_ = s.DeliverAudit(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
