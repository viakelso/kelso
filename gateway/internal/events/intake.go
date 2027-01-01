package events

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/watchwire"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/markers"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/grant"
)

// Reasons of a rejected WatchAck (tunnel.proto).
const (
	RejectForeignSource = "foreign_source"
	RejectMalformed     = "malformed"
	RejectTooLarge      = "too_large"
)

// Audit events of the intake, next to those of core/ports_events.go.
const (
	EventSourceRecovered = "source.recovered" // AuditSystem: a degraded or failing source is back within its cap
	// EventWatchBatchRejected (AuditCall): a batch the gateway rejected, with its receipt's hash. The broker commits
	// past a rejected batch and never re-sends it, so this entry is what accounts for its poll at reconcile
	// (pkg/tlog.EventWatchBatchRejected).
	EventWatchBatchRejected = "watch.batch_rejected"
)

// BatchRetention is how long the dedupe record of an accepted batch is kept: far longer than a broker re-sends
// (it re-sends until acked, and a source lapses after a day without renewal).
const BatchRetention = 7 * 24 * time.Hour

// RemovedSourceWindow is how long after its removal a source's broker may still log PollSummaries of it: the broker
// flushes its last summary at the removal, and may hold it through a tunnel outage; a day covers that, and past it
// the summary is refused.
const RemovedSourceWindow = 24 * time.Hour

// unauditedLogEvery bounds the log lines about rejections that get no audit entry (see Intake.Rejected).
const unauditedLogEvery = time.Minute

// statusAuditEvery bounds the source state entries of one source in the audit log, so a flapping source can't
// flood it.
const statusAuditEvery = time.Minute

// Screener screens an op output for a principal (pipeline.Pipeline.ScreenItems).
type Screener interface {
	ScreenItems(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef, items json.RawMessage,
		opts pipeline.ScreenOpts) (pipeline.Screened, error)
}

// IntakeConfig wires Intake. Tx, Kinds, Catalog, Screen, Audit and InUse are required. Without Sink no batch can be
// queued, so batches are refused without an ack (the broker keeps its cursor and re-sends).
type IntakeConfig struct {
	Tx      TxFunc
	Kinds   *WatchKinds
	Catalog WatchCatalog
	Screen  Screener
	Sink    core.EventSink
	// Withheld seals values the filter withheld from an event, for release by approval; nil drops them.
	Withheld core.WithheldStore
	Audit    core.AuditLog
	Clock    core.Clock
	Log      *slog.Logger
	// InUse says whether a batch may be queued, and for which watches.
	InUse core.InUse

	// Writes (optional) finds kelso's own writes for actor.via and sweeps them with the batch records; *attribution.Log
	// implements it. Without it no event carries actor.via.
	Writes WriteMarks
}

// Intake implements core.WatchIntake (23 In the gateway).
type Intake struct {
	cfg IntakeConfig

	mu          sync.Mutex
	statusAudit map[string]time.Time // source → time of its last state audit entry
	unaudited   uint64               // rejections with no audit entry (not of a source the broker holds or held)
	unauditedAt time.Time            // when the last log line about them was written
	unauditedN  uint64               // unaudited at that line
}

var _ core.WatchIntake = (*Intake)(nil)

// NewIntake returns the intake.
func NewIntake(cfg IntakeConfig) (*Intake, error) {
	if cfg.Tx == nil || cfg.Kinds == nil || cfg.Catalog == nil || cfg.Screen == nil || cfg.Audit == nil || cfg.InUse == nil {
		return nil, errors.New("events: Intake needs Tx, Kinds, Catalog, Screen, Audit and InUse")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Intake{cfg: cfg, statusAudit: map[string]time.Time{}}, nil
}

// errNoSink is the intake's answer while no subscription store is wired.
var errNoSink = errors.New("events: no event sink: batches are not accepted")

func rejected(b *brokerv1.WatchBatch, reason string) *brokerv1.WatchAck {
	return &brokerv1.WatchAck{SourceId: trim(b.GetSourceId(), 64), Epoch: b.GetEpoch(), Seq: b.GetSeq(), Rejected: true,
		Reason: reason}
}

// Rejected audits a batch the gateway rejects (watch.batch_rejected: source, connection, broker, epoch, seq, reason
// and the receipt's hash; no content) and returns its rejected ack. The ack goes out only once the entry is
// committed: without it the broker's poll would show as unlogged at reconcile, so an audit failure returns an error
// and no ack, and the broker re-sends. The tunnel hub calls it for batches it rejects before the intake (chunking,
// size).
//
// Only a batch of a source this broker holds, or held until its removal (within RemovedSourceWindow), is audited:
// its polls are the gateway's to account for. Any other rejection (an unknown or malformed source id, another
// broker's source) is counted and logged at most once a minute, so a broker can't grow the audit log with made-up
// sources (UnauditedRejections).
func (in *Intake) Rejected(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch, reason string) (*brokerv1.WatchAck, error) {
	return in.reject(ctx, wsp, brk, b, reason)
}

// UnauditedRejections returns how many rejected batches got no audit entry since the intake started.
func (in *Intake) UnauditedRejections() uint64 {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.unaudited
}

func (in *Intake) reject(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch, reason string) (*brokerv1.WatchAck, error) {
	now := in.cfg.Clock.Now()
	held := false
	if err := in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		h, ok, err := holder(ctx, q, wsp, brk, b.GetSourceId(), true, now)
		if err != nil || !ok {
			return err
		}
		held = true
		rh := sha256.Sum256(b.GetReceipt())
		return in.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditCall,
			Event: EventWatchBatchRejected, Time: now, Fields: map[string]any{"source": h.src.ID,
				"connection": h.src.ConnectionID, "watch_kind": h.src.Kind, "broker": string(brk), "epoch": b.GetEpoch(),
				"batch_seq": b.GetSeq(), "reason": reason, "receipt": hex.EncodeToString(rh[:])}})
	}); err != nil {
		return nil, err
	}
	if !held {
		in.countUnaudited(ctx, brk, reason, now)
	}
	return rejected(b, reason), nil
}

// countUnaudited counts a rejection without an audit entry and logs the count at most once a minute.
func (in *Intake) countUnaudited(ctx context.Context, brk core.BrokerID, reason string, now time.Time) {
	in.mu.Lock()
	in.unaudited++
	n, since := in.unaudited, in.unaudited-in.unauditedN
	logIt := now.Sub(in.unauditedAt) >= unauditedLogEvery
	if logIt {
		in.unauditedAt, in.unauditedN = now, n
	}
	in.mu.Unlock()
	if logIt {
		in.cfg.Log.WarnContext(ctx, "watch batches rejected for sources the broker doesn't hold (not audited)",
			"broker", trim(string(brk), 64), "reason", reason, "count", since, "total", n)
	}
}

// logID is a broker-sent source id as logs and errors may show it: the id if it is a well-formed source id, else
// "invalid" (a malformed id is untrusted text and could carry anything).
func logID(s string) string {
	if ids.Check(ids.PrefixSource, s) != nil {
		return "invalid"
	}
	return s
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// held is a source with what the intake checks it against.
type held struct {
	src   store.Source
	conn  store.WatchConnectionRow
	began core.Begun // when the batch came (admission)
}

// holder loads a source and checks that brk holds it: the broker that accepted it, or, before any broker did, the
// broker holding the connection's record. Anything else (an unknown source, another broker) is foreign. A removed
// source is foreign unless removedOK: then only the broker that held it is taken, within RemovedSourceWindow of
// the removal (its last PollSummary, sent after the removal, and the audit of its rejected batches); a source
// removed before any broker accepted it has no polls to account for.
func holder(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, srcID string, removedOK bool, now time.Time) (held, bool, error) {
	return holderOf(ctx, q, q.SourceGet, wsp, brk, srcID, removedOK, now)
}

// holderLocked is holder with the source's row locked first, for a report that changes the row: the source can't go to
// another broker between the check and the change. A removed source is foreign.
func holderLocked(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, srcID string) (held, bool, error) {
	return holderOf(ctx, q, q.SourceGetForUpdate, wsp, brk, srcID, false, time.Time{})
}

func holderOf(ctx context.Context, q *store.Queries, get func(ctx context.Context, wsp, id string) ([]store.Source, error),
	wsp core.WorkspaceID, brk core.BrokerID, srcID string, removedOK bool, now time.Time) (held, bool, error) {
	if ids.Check(ids.PrefixSource, srcID) != nil {
		return held{}, false, nil
	}
	rows, err := get(ctx, string(wsp), srcID)
	if err != nil || len(rows) == 0 {
		return held{}, false, err
	}
	src := rows[0]
	if src.Status == "removed" {
		// updated_at is the removal's sync: nothing updates a removed source after it.
		if !removedOK || src.BrokerID == nil || *src.BrokerID != string(brk) || now.Sub(src.UpdatedAt) > RemovedSourceWindow {
			return held{}, false, nil
		}
	}
	conns, err := q.WatchConnection(ctx, string(wsp), src.ConnectionID)
	if err != nil || len(conns) == 0 {
		return held{}, false, err
	}
	h := held{src: src, conn: conns[0]}
	switch {
	case h.src.BrokerID != nil:
		return h, *h.src.BrokerID == string(brk), nil
	case h.conn.BrokerID != nil:
		return h, *h.conn.BrokerID == string(brk), nil
	}
	return h, false, nil
}

// subscriber is one subscription fed by the batch's source: its owner, the watches of it on the source and what
// they ask for.
type subscriber struct {
	sub     core.SubscriptionID
	thin    bool
	owner   core.Principal
	watches []store.Watch
}

// wants returns the watch of the subscriber that asked for an event type (the oldest), if any.
func (s *subscriber) wants(typ string) (core.WatchID, bool) {
	for _, w := range s.watches {
		if slices.Contains(w.Events, typ) {
			return core.WatchID(w.ID), true
		}
	}
	return "", false
}

// Batch implements core.WatchIntake.
func (in *Intake) Batch(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.WatchBatch) (*brokerv1.WatchAck, error) {
	if b == nil {
		return nil, errors.New("events: nil batch")
	}
	if in.cfg.Sink == nil {
		return nil, errNoSink
	}
	if watchwire.CheckBatch(b.GetCursorAfter(), b.GetPages()) != nil {
		return in.reject(ctx, wsp, brk, b, RejectTooLarge)
	}
	hash, err := watchwire.BatchHash(b.GetCursorAfter(), b.GetPages(), b.GetGap())
	if err != nil {
		return in.reject(ctx, wsp, brk, b, RejectTooLarge)
	}
	if !watchwire.Equal(b.GetBatchHash(), hash) {
		in.cfg.Log.WarnContext(ctx, "watch batch hash differs from its content", "broker", string(brk),
			"source", logID(b.GetSourceId()))
		return in.reject(ctx, wsp, brk, b, RejectMalformed)
	}
	epoch, seq, err := u63(b.GetEpoch(), b.GetSeq())
	if err != nil {
		return in.reject(ctx, wsp, brk, b, RejectMalformed)
	}
	// In a workspace that may not be used the batch is taken from the broker and queued for nobody; without an answer the
	// broker keeps it and sends it again.
	began, err := in.admits(ctx, wsp)
	if err != nil {
		return nil, err
	}
	var h held
	var known []store.WatchBatch
	var subs []*subscriber
	foreign := false
	if err := in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var ok bool
		var err error
		if h, ok, err = holder(ctx, q, wsp, brk, b.GetSourceId(), false, time.Time{}); err != nil || !ok {
			foreign = err == nil
			return err
		}
		h.began = began.Begun
		if known, err = q.WatchBatchGet(ctx, string(wsp), h.src.ID, epoch, seq); err != nil {
			return err
		}
		ws, err := q.WatchesOfSource(ctx, string(wsp), h.src.ID)
		if err != nil {
			return err
		}
		ws = began.fed(ws)
		rows, err := q.WatchSubscriptionOwners(ctx, string(wsp), subscriptionsOf(ws))
		if err != nil {
			return err
		}
		owners := make([]store.WatchSubscriptionsLockRow, len(rows))
		for i, r := range rows {
			owners[i] = store.WatchSubscriptionsLockRow(r)
		}
		subs = in.subscribers(ctx, ws, owners)
		return nil
	}); err != nil {
		return nil, err
	}
	if foreign {
		in.cfg.Log.WarnContext(ctx, "watch batch for a source the broker doesn't hold", "broker", string(brk),
			"source", logID(b.GetSourceId()))
		return in.reject(ctx, wsp, brk, b, RejectForeignSource)
	}
	if len(known) > 0 && watchwire.Equal(known[0].BatchHash, hash) {
		return &brokerv1.WatchAck{SourceId: h.src.ID, Epoch: b.GetEpoch(), Seq: b.GetSeq()}, nil
	}
	k, err := in.cfg.Kinds.Kind(h.conn.Connector, int(h.conn.ConnectorMajor), h.src.Kind)
	if err != nil {
		return in.reject(ctx, wsp, brk, b, RejectMalformed)
	}
	args, err := brokerlocal.DecodeArgs(h.src.Args)
	if err != nil {
		in.cfg.Log.WarnContext(ctx, "watch source arguments not decodable", "source", h.src.ID)
		return in.reject(ctx, wsp, brk, b, RejectMalformed)
	}
	// The normaliser sees the connection's pinned account (kit.Connection.Account), as canonicalisation does: a kind
	// may tell its own account's items from others' (jira's left_involvement). It sees the connection's config too,
	// as op code does: the settings that size an item (Google's) or type an event (mail's sent folder).
	// AccountName is the probe's label of that account (a mention watch matches Mattermost's username).
	account, label, config, err := in.connectionAccount(ctx, wsp, h)
	if err != nil {
		return nil, err
	}
	// One record of the file references the normaliser builds (pkg/issued), shared with the screening below: only
	// those keep their arguments the download's input.
	ctx = issued.WithMinted(ctx)
	evs, dropped, err := normalizePages(ctx, k, kit.Connection{ID: h.src.ConnectionID, Connector: h.conn.Connector,
		Account: account, AccountName: label, Config: config}, args, b.GetPages(), b.GetStreamedPages())
	if err != nil {
		in.cfg.Log.WarnContext(ctx, "watch batch not normalised", "broker", string(brk), "source", h.src.ID, "err", err.Error())
		return in.reject(ctx, wsp, brk, b, RejectMalformed)
	}
	// An event the checks refused is lost to every subscriber as a change the broker missed is: they are told with a gap,
	// and the batch is still accepted, since sending it again would end the same way.
	gap := b.GetGap() || dropped > 0
	now := in.cfg.Clock.Now()
	att, err := in.attribute(ctx, wsp, h, k, args, account, evs, subs, now)
	if err != nil {
		return nil, err
	}
	queued, withheld, err := in.screen(ctx, wsp, h, k, evs, subs, now, att)
	if err != nil {
		return nil, err
	}
	// Screening takes time, and a stop holds from the next check on. What was screened before one isn't delivered after it, also
	// when the same watch was resumed meanwhile: that began new work. The same goes for a narrower ceiling, under which its
	// look-ups were refused. The subscription is told of a gap.
	admits, err := in.admits(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if admits != began {
		subs, gap = nil, true
	}
	err = in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// The same batch may have been accepted since the first look, by another call or another gateway.
		if err := q.WatchBatchLock(ctx, h.src.ID, string(wsp)); err != nil {
			return err
		}
		known, err := q.WatchBatchGet(ctx, string(wsp), h.src.ID, epoch, seq)
		if err != nil {
			return err
		}
		if len(known) > 0 && watchwire.Equal(known[0].BatchHash, hash) {
			return nil
		}
		mismatch := len(known) > 0 // only a broker fault re-uses (source, epoch, seq): processed anyway, the queue dedupes
		locked, err := in.lockSubscriptions(ctx, q, wsp, h.src.ID, gap)
		if err != nil {
			return err
		}
		// The watches may have changed while the batch was screened or waited for a lock: queue only for subscriptions
		// still fed.
		ws, err := q.WatchesOfSource(ctx, string(wsp), h.src.ID)
		if err != nil {
			return err
		}
		cur := in.subscribers(ctx, admits.fed(ws), locked)
		live := map[core.SubscriptionID]bool{}
		for _, s := range cur {
			live[s.sub] = true
		}
		events := map[core.SubscriptionID][]core.QueuedEvent{}
		for _, s := range subs {
			if !live[s.sub] {
				continue
			}
			if qe := queued[s.sub]; len(qe) > 0 {
				events[s.sub] = slices.Clone(qe)
			}
			if w := withheld[s.sub]; len(w) > 0 && in.cfg.Withheld != nil {
				for ev, vals := range w {
					if err := in.cfg.Withheld.Put(ctx, q, wsp, core.WithheldOwner{Subscription: s.sub, Event: ev, Connection: core.ConnectionID(h.src.ConnectionID)},
						originOf(h.src.ConnectionID, h.src.Consumer, k), vals); err != nil {
						return err
					}
				}
			}
		}
		if gap {
			ev, err := in.gapEvent(ctx, q, wsp, h.src, epoch, seq, mismatch, now)
			if err != nil {
				return err
			}
			for _, sub := range gapSubscriptions(cur, locked) {
				events[sub] = append(events[sub], ev)
			}
		}
		for _, sub := range slices.Sorted(maps.Keys(events)) {
			if err := in.cfg.Sink.Enqueue(ctx, q, wsp, sub, events[sub]); err != nil {
				return err
			}
		}
		if err := q.WatchBatchInsert(ctx, store.WatchBatchInsertParams{WorkspaceID: string(wsp), SourceID: h.src.ID,
			Epoch: epoch, Seq: seq, BatchHash: hash[:], Items: int32(len(evs)), Gap: gap, Now: now}); err != nil { //nolint:gosec // <= MaxEventsPerBatch
			return err
		}
		if err := q.SourceSetEpoch(ctx, store.SourceSetEpochParams{Epoch: epoch, Now: now, Gap: gap,
			WorkspaceID: string(wsp), ID: h.src.ID}); err != nil {
			return err
		}
		rh := sha256.Sum256(b.GetReceipt())
		f := map[string]any{"source": h.src.ID, "connection": h.src.ConnectionID, "watch_kind": h.src.Kind,
			"broker": string(brk), "epoch": b.GetEpoch(), "batch_seq": b.GetSeq(), "items": len(evs), "dropped": dropped,
			"subscriptions": len(live), "receipt": hex.EncodeToString(rh[:]), "batch_hash": hex.EncodeToString(hash[:]),
			"gap": gap}
		if err := in.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditCall,
			Event: core.EventWatchBatch, Time: now, Fields: f}); err != nil {
			return err
		}
		if !mismatch {
			return nil
		}
		return in.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem,
			Event: core.EventWatchBatchMismatch, Time: now, Fields: map[string]any{"source": h.src.ID,
				"broker": string(brk), "epoch": b.GetEpoch(), "batch_seq": b.GetSeq(),
				"stored_hash": hex.EncodeToString(known[0].BatchHash), "batch_hash": hex.EncodeToString(hash[:])}})
	})
	if err != nil {
		return nil, err
	}
	return &brokerv1.WatchAck{SourceId: h.src.ID, Epoch: b.GetEpoch(), Seq: b.GetSeq()}, nil
}

// u63 checks that epoch and seq fit the store's bigint columns.
func u63(epoch, seq uint64) (int64, int64, error) {
	const top = 1<<63 - 1
	if epoch > top || seq > top {
		return 0, 0, errors.New("events: epoch or seq out of range")
	}
	return int64(epoch), int64(seq), nil
}

// subscriptionsOf returns the ids of the subscriptions the watches feed.
func subscriptionsOf(ws []store.Watch) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.SubscriptionID
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// lockSubscriptions locks every subscription a batch of the source may be queued for, and returns them: those its active
// watches feed and, with a gap, those of the same owners that added the gap's type.
func (in *Intake) lockSubscriptions(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, src string, gap bool) ([]store.WatchSubscriptionsLockRow, error) {
	ws, err := q.WatchesOfSource(ctx, string(wsp), src)
	if err != nil {
		return nil, err
	}
	lock := subscriptionsOf(ws)
	if gap {
		asked, err := q.SubsForSystemType(ctx, string(wsp), TypeGap)
		if err != nil {
			return nil, err
		}
		for _, r := range asked {
			if slices.ContainsFunc(ws, func(w store.Watch) bool { return w.RootPrincipalID == r.RootPrincipalID && w.Client == r.Client }) {
				lock = append(lock, r.ID)
			}
		}
	}
	return q.WatchSubscriptionsLock(ctx, string(wsp), lock)
}

// gapSubscriptions are the subscriptions a gap of the source goes to: every one it feeds (cur), whether or not it asked
// for the type, since a loss nobody hears of is the worse surprise, and the others locked for it (lockSubscriptions)
// whose owner the source still feeds.
func gapSubscriptions(cur []*subscriber, locked []store.WatchSubscriptionsLockRow) []core.SubscriptionID {
	owners := map[core.OwnerKey]bool{}
	for _, s := range cur {
		owners[ownerOf(s.owner)] = true
	}
	var out []core.SubscriptionID
	for _, r := range locked {
		if owners[core.OwnerKey{Root: core.PrincipalID(r.RootPrincipalID), Client: r.Client}] {
			out = append(out, core.SubscriptionID(r.ID))
		}
	}
	return out
}

// admission is the live check's answer for a batch: whether the workspace may be used, and the numbers it is screened under.
type admission struct {
	core.Begun
	may bool
}

func (in *Intake) admits(ctx context.Context, wsp core.WorkspaceID) (admission, error) {
	now, may, err := in.cfg.InUse.Now(ctx, wsp)
	return admission{now, may}, err
}

// fed picks the watches that may get events: those made or resumed since the last stop, and none while the workspace may not
// be used.
func (a admission) fed(ws []store.Watch) []store.Watch {
	return slices.DeleteFunc(ws, func(w store.Watch) bool { return !a.may || w.ManagedEpoch != a.Stops })
}

// subscribers returns the subscriptions among rows that a source's active watches ws feed, with their owners.
func (in *Intake) subscribers(ctx context.Context, ws []store.Watch, rows []store.WatchSubscriptionsLockRow) []*subscriber {
	of := map[string]store.WatchSubscriptionsLockRow{}
	for _, r := range rows {
		of[r.ID] = r
	}
	by := map[core.SubscriptionID]*subscriber{}
	var out []*subscriber
	for _, w := range ws {
		sub := core.SubscriptionID(w.SubscriptionID)
		if s, ok := by[sub]; ok {
			s.watches = append(s.watches, w)
			continue
		}
		p, err := ownerPrincipal(w)
		if err != nil {
			in.cfg.Log.WarnContext(ctx, "watch without an owner principal", "watch", w.ID)
			continue
		}
		r, ok := of[w.SubscriptionID]
		if !ok || r.RootPrincipalID != w.RootPrincipalID || r.Client != w.Client {
			continue // not the watch's chain's: never fed
		}
		s := &subscriber{sub: sub, thin: r.Content == string(core.ContentNone), owner: p, watches: []store.Watch{w}}
		by[sub] = s
		out = append(out, s)
	}
	return out
}

// screened is one event screened for one masking profile.
type screened struct {
	item     json.RawMessage
	sc       *screen.Screening
	taint    core.Taint
	withheld []screen.WithheldValue
	surface  surface // the subject's title and URL and the actor id that survived screening
	argsKept bool    // the event's subject.args survived screening (batchAttribution.argsSurvive)
}

// profile is what screening reads of a subscriber beyond the event: the principal kind, level, roles and app
// (screen.Op and the filter configuration) and the op it resolved (its field map). Subscribers with one profile
// share a screened item within a batch.
//
// Invariant: a pipeline.Config.Filters hook that varies a connection's rules by anything else of the principal
// (its id, constraints) must be reflected here, or one subscriber could receive another's screening.
func profile(p core.Principal, def core.OpDef) string {
	roles := slices.Clone(p.Roles)
	slices.Sort(roles)
	return strings.Join([]string{string(p.Kind), string(p.Level), strings.Join(roles, ","), p.App, string(def.Connection.ID),
		def.Op.ID, strconv.Itoa(def.Op.Version)}, "\x00")
}

// screen screens every event each subscriber asked for, for that subscriber (23 The content pipeline): the read
// op's field map, the connection's data rules, the detectors and the taint classification, through
// pipeline.ScreenItems with no session (intake records, delivery taints). Results are shared within the batch
// between subscribers of one masking profile. A subscriber that may no longer resolve the op gets nothing (its
// watch is paused at the next run); an internal failure fails the batch, which is then re-sent.
func (in *Intake) screen(ctx context.Context, wsp core.WorkspaceID, h held, k *Kind, evs []normalized, subs []*subscriber,
	now time.Time, att *batchAttribution) (map[core.SubscriptionID][]core.QueuedEvent, map[core.SubscriptionID]map[string][]screen.WithheldValue, error) {
	queued := map[core.SubscriptionID][]core.QueuedEvent{}
	withheld := map[core.SubscriptionID]map[string][]screen.WithheldValue{}
	cache := map[string]screened{}
	con := core.ConnectionID(h.src.ConnectionID)
	// The content filter's author permission lookups (10 Source trust) run for the source, not for a subscriber:
	// the answer is the same for every subscriber, so sharing a screening between them (profile) stays sound.
	src := core.IntakeSource{ID: core.SourceID(h.src.ID), Root: core.PrincipalID(h.src.RootPrincipalID),
		Consumer: cmp.Or(h.src.Consumer, grant.ConsumerPrograms), WithoutAgent: h.src.WithoutAgent, Begun: h.began}
	if h.src.BrokerID != nil {
		src.Broker = core.BrokerID(*h.src.BrokerID)
	}
	ctx = core.WithIntakeSource(ctx, src)
	for _, s := range subs {
		// Thin subscribers too: one that can no longer see the connection or the op gets nothing, not even ids.
		def, _, err := in.cfg.Catalog.Resolve(ctx, s.owner, h.src.ConnectionID, k.OpID, k.OpVersion)
		if err != nil {
			if internalOnly(err) != nil {
				return nil, nil, err
			}
			in.cfg.Log.DebugContext(ctx, "watch owner can't read the kind's op", "subscription", string(s.sub))
			continue
		}
		prof := profile(s.owner, def)
		for _, n := range evs {
			wid, ok := s.wants(n.ev.Type)
			if !ok {
				continue
			}
			var body []byte
			var err error
			taint := core.TaintNone
			if s.thin {
				body, err = eventBody(n, conRef(con, def), k.Name, wid, now, true, nil, nil, taint, surface{}, eventAttribution{})
			} else {
				key := prof + "\x00" + n.id
				r, ok := cache[key]
				if !ok {
					if r, err = in.screenOne(ctx, s.owner, def, k, n); err != nil {
						return nil, nil, err
					}
					r.argsKept = att.argsSurvive(k, n.id, r.item)
					cache[key] = r
				}
				taint = r.taint
				// Withheld ids are per subscriber: each one's values are stored for its own subscription, so a
				// subscriber after the first that shares this screening gets fresh ids in its own body.
				vals, swap := r.withheld, map[string]string(nil)
				if ok && len(vals) > 0 {
					if vals, swap, err = reissue(vals); err != nil {
						return nil, nil, kelso.Wrap(problem.Internal, err, "withheld ids")
					}
				}
				if len(vals) > 0 {
					if withheld[s.sub] == nil {
						withheld[s.sub] = map[string][]screen.WithheldValue{}
					}
					withheld[s.sub][n.id] = vals
				}
				body, err = eventBody(n, conRef(con, def), k.Name, wid, now, false, r.item, r.sc, taint, r.surface,
					att.forSubscriber(n.id, s.owner, r.argsKept))
				body = renameIDs(body, swap)
			}
			if err != nil {
				return nil, nil, kelso.Wrap(problem.Internal, err, "event")
			}
			queued[s.sub] = append(queued[s.sub], core.QueuedEvent{ID: n.id, Type: n.ev.Type, Source: core.SourceID(h.src.ID),
				Taint: taint, Body: body, Mark: n.mark})
		}
	}
	return queued, withheld, nil
}

// conRef is the source's connection as the subscriber resolved it: its id, and its account kind for source.as.
func conRef(con core.ConnectionID, def core.OpDef) core.ConnectionRef {
	c := def.Connection
	c.ID = con
	return c
}

// screenOne screens one event's item for one principal: the item wrapped in the read op's output shape, so the
// op's field map applies to it as to one item of a call result.
func (in *Intake) screenOne(ctx context.Context, p core.Principal, def core.OpDef, k *Kind, n normalized) (screened, error) {
	if len(n.ev.Item) == 0 {
		return screened{taint: core.TaintNone}, nil
	}
	doc, err := wrapItem(k.List, n.ev.Item)
	if err != nil {
		return screened{}, kelso.Wrap(problem.Internal, err, "item")
	}
	out, err := in.cfg.Screen.ScreenItems(ctx, p, core.SessionRef{}, def, doc, pipeline.ScreenOpts{Intake: true})
	if err != nil {
		return screened{}, err
	}
	item, err := unwrapItem(k.List, out.Output)
	if err != nil {
		return screened{}, kelso.Wrap(problem.Internal, err, "screened item")
	}
	sc := out.Screening
	taint := out.Taint
	if taint == "" {
		taint = core.TaintNone
	}
	return screened{item: item, sc: &sc, taint: taint, withheld: out.Withheld, surface: survived(n.ev, item)}, nil
}

// gapEvent is the event that tells of missed changes of a source (an expired sync token, an overflow, an event the
// checks refused). It is queued in the transaction that accepts the batch, so neither is stored without the other.
//
// Its from is when the source's previous batch was accepted (where the missed changes may start), its to when this one
// was; dropped counts queued events kelso dropped, which a source gap has none of (the broker can't count what it
// missed).
func (in *Intake) gapEvent(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, src store.Source, epoch, seq int64,
	mismatch bool, now time.Time) (core.QueuedEvent, error) {
	from := src.CreatedAt
	last, err := q.WatchBatchLastAccepted(ctx, string(wsp), src.ID, now)
	if err != nil {
		return core.QueuedEvent{}, err
	}
	if len(last) > 0 {
		from = last[0]
	}
	id := ids.New(ids.PrefixEvent) // of a second batch under one number: a gap of its own, whatever the first had
	if !mismatch {
		if id, err = gapID(src.ID, epoch, seq); err != nil {
			return core.QueuedEvent{}, err
		}
	}
	return systemEventWithID(id, TypeGap, src.ID, map[string]any{"sources": []map[string]any{{"source": src.ID, "kind": src.Kind,
		"from": rfc3339(from), "to": rfc3339(now)}}, "dropped": 0}, now)
}

// gapID is the id of a batch's gap event, the same whenever the batch is processed, so a queue keeps one copy. It is made
// from the batch's number, never its hash: what an event leaves out must not show in its id.
func gapID(src string, epoch, seq int64) (string, error) {
	pre, err := eventref.Preimage("kelso-gap-v1", src, strconv.FormatInt(epoch, 10), strconv.FormatInt(seq, 10))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(pre)
	return string(ids.PrefixEvent) + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])), nil
}

// wellFormed reports whether a summary names its receipts as reconcile reads them (tlog.ReconcilePolls): a range from
// position 1 and a hash when it counts polls, neither when it only counts dropped stream messages (a source read
// from a stream alone has no polls and so no receipts).
func wellFormed(s *brokerv1.PollSummary) bool {
	if s.GetPolls() == 0 {
		return s.GetStreamDropped() > 0 && s.GetFirstReceipt() == 0 && s.GetLastReceipt() == 0 && len(s.GetReceiptsHash()) == 0
	}
	return s.GetFirstReceipt() > 0 && s.GetFirstReceipt() <= s.GetLastReceipt() && len(s.GetReceiptsHash()) == sha256.Size
}

// Summary implements core.WatchIntake: a PollSummary of a source the broker holds becomes one watch.polls entry
// (receipt range, poll count, stream messages dropped, receipts hash), which reconcile matches with the broker's
// receipt log.
func (in *Intake) Summary(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, s *brokerv1.PollSummary) error {
	if s == nil {
		return errors.New("events: nil summary")
	}
	if !wellFormed(s) {
		return fmt.Errorf("events: malformed poll summary from %s", trim(string(brk), 64))
	}
	return in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		h, ok, err := holder(ctx, q, wsp, brk, s.GetSourceId(), true, in.cfg.Clock.Now())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("events: poll summary for a source the broker doesn't hold (%s)", logID(s.GetSourceId()))
		}
		return in.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditCall, Event: core.EventWatchPolls,
			Time: in.cfg.Clock.Now(), Fields: map[string]any{"source": h.src.ID, "connection": h.src.ConnectionID,
				"watch_kind": h.src.Kind, "broker": string(brk), "first_receipt": s.GetFirstReceipt(),
				"last_receipt": s.GetLastReceipt(), "polls": s.GetPolls(), "stream_dropped": s.GetStreamDropped(),
				"receipts_hash": hex.EncodeToString(s.GetReceiptsHash())}})
	})
}

// SourceState is a broker's report of a source's state (the SourceStatus frame: source_id, state, reason,
// expected_latency_s), sent on every change of the source's scheduler state.
type SourceState struct {
	SourceID string
	State    string // StateOK, StateDegraded, StateFailing, StateLapsed
	Reason   string // a short code ("retry_after", "http_401"); never content
	// ExpectedLatencyS is the latency the source currently meets, in seconds (degraded: beyond its cap).
	ExpectedLatencyS uint32
	// Covering says whether the source finds every change of its kind from now on (23 Covering); nil: no news.
	Covering *bool
}

// Source states a broker reports.
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateFailing  = "failing"
	StateLapsed   = "lapsed"
)

// Status takes a broker's report of a source's state (23 Cadence, budgets and backoff: a missed cap is visible,
// never silent). The source must be held by the reporting broker. The state is recorded on the source (the watch
// API shows it as source_status); entering degraded or failing is audited as source.degraded or source.failing,
// coming back as source.recovered, at most one entry per source a minute; a lapsed source (its exp passed at the
// broker) is proposed again, and so is one that leaves failing (a refused proposal is asked again).
func (in *Intake) Status(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, st SourceState) error {
	var status core.SourceStatus
	repropose := false
	switch st.State {
	case StateOK:
		status = core.SourceActive
	case StateDegraded:
		status = core.SourceDegraded
	case StateFailing:
		status = core.SourceFailing
	case StateLapsed:
		status, repropose = core.SourcePending, true
	default:
		return fmt.Errorf("events: unknown source state from %s", trim(string(brk), 64))
	}
	reason := trimCode(st.Reason)
	if st.Reason == "" {
		reason = ""
	}
	lat := min(st.ExpectedLatencyS, 7*24*3600)
	return in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		h, ok, err := holderLocked(ctx, q, wsp, brk, st.SourceID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("events: source state for a source the broker doesn't hold (%s)", logID(st.SourceID))
		}
		now := in.cfg.Clock.Now() // with the row locked: a gap stored while this waited is not after it
		prev := core.SourceStatus(h.src.Status)
		if st.Covering != nil && st.State != StateLapsed {
			if err := setCovering(ctx, q, wsp, brk, h.src, *st.Covering, now); err != nil {
				return err
			}
			if prev == core.SourcePending && status == core.SourceActive && h.src.BrokerID == nil {
				// The first poll was faster than the broker's answer to the proposal, which makes the source active:
				// a changed row would have it proposed again (SourceSynced).
				return nil
			}
		}
		if prev == status && h.src.StateReason == reason && h.src.ExpectedLatencyS == int32(lat) { //nolint:gosec // capped above
			return nil
		}
		if prev == core.SourceFailing && status != core.SourceFailing {
			// A failing source may be one whose latest proposal the broker refused (SourceRefused) while it still
			// polls the source as it had it: its report that the polls are fine doesn't make the refused proposal
			// applied. The source is proposed again, so a refusal is asked again and stays visible, and a poll
			// failure the broker got over costs one proposal the broker applies unchanged. A broker reports every
			// source's state at the start of each session, so without this a reconnect would clear the refusal
			// and nothing would retry it (SourcesRetryFailing takes failing sources only).
			repropose = true
		}
		if err := q.SourceSetState(ctx, store.SourceSetStateParams{Status: string(status), Reason: reason,
			ExpectedLatencyS: int32(lat), Repropose: repropose, Now: now, WorkspaceID: string(wsp), ID: h.src.ID}); err != nil { //nolint:gosec // capped above
			return err
		}
		event := ""
		switch {
		case status == core.SourceDegraded && prev != core.SourceDegraded:
			event = core.EventSourceDegraded
		case status == core.SourceFailing && prev != core.SourceFailing:
			event = core.EventSourceFailing
		case status == core.SourceActive && (prev == core.SourceDegraded || prev == core.SourceFailing):
			event = EventSourceRecovered
		}
		if event == "" || !in.mayAudit(h.src.ID, now) {
			return nil
		}
		return in.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: event, Time: now,
			Fields: map[string]any{"source": h.src.ID, "connection": h.src.ConnectionID, "watch_kind": h.src.Kind,
				"broker": string(brk), "state": st.State, "reason": reason, "expected_latency_s": lat,
				"cap_s": h.src.CapS}})
	})
}

// setCovering stores brk's word on whether src, whose row is locked, finds every change. The first yes since the last no
// counts; one that another broker said doesn't.
func setCovering(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, src store.Source, covering bool, now time.Time) error {
	if covering {
		if src.CoveringSince != nil && src.CoveringBy != nil && *src.CoveringBy == string(brk) {
			return nil
		}
		return q.SourceSetCovering(ctx, &now, new(string(brk)), string(wsp), src.ID)
	}
	if src.CoveringSince == nil {
		return nil
	}
	return q.SourceSetCovering(ctx, nil, nil, string(wsp), src.ID)
}

// SourceStatus implements core.WatchIntake: the SourceStatus frame, as Status takes it.
func (in *Intake) SourceStatus(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, s *brokerv1.SourceStatus) error {
	return in.Status(ctx, wsp, brk, SourceState{SourceID: s.GetSourceId(), State: s.GetState(), Reason: s.GetReason(),
		ExpectedLatencyS: s.GetExpectedLatencyS(), Covering: s.Covering})
}

// BudgetShare implements core.WatchIntake: a broker's report that a connection it holds draws on a shared poll
// budget (share, an opaque 64-hex key), or on its own again (""). Admission then counts the sources of every
// connection with the same share (Sources.admit), and the health and watch views say how many share it. A report
// for a connection another broker holds changes nothing and is an error (logged by the hub).
func (in *Intake) BudgetShare(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, b *brokerv1.BudgetShare) error {
	share := b.GetShare()
	if share != "" && !validShare(share) {
		return fmt.Errorf("events: budget share from %s is not a 64-hex key", trim(string(brk), 64))
	}
	con := b.GetConnectionId()
	now := in.cfg.Clock.Now()
	return in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var n int64
		var err error
		if share == "" {
			n, err = q.ConnectionBudgetShareClear(ctx, string(wsp), con, string(brk))
			if err == nil && n == 0 {
				return nil // nothing shared, or another broker's: nothing to clear
			}
		} else {
			n, err = q.ConnectionBudgetShareSet(ctx, store.ConnectionBudgetShareSetParams{Share: share,
				BrokerID: string(brk), Now: now, WorkspaceID: string(wsp), ConnectionID: con})
			if err == nil && n == 0 {
				return fmt.Errorf("events: budget share for a connection the broker doesn't hold (%s)", logID(con))
			}
		}
		return err
	})
}

// validShare reports whether s is a BudgetShare key: 64 lowercase hex digits.
func validShare(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// mayAudit rate-limits state entries per source.
func (in *Intake) mayAudit(src string, now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if last, ok := in.statusAudit[src]; ok && now.Sub(last) < statusAuditEvery {
		return false
	}
	if len(in.statusAudit) > 10000 {
		for k, t := range in.statusAudit {
			if now.Sub(t) >= statusAuditEvery {
				delete(in.statusAudit, k)
			}
		}
	}
	in.statusAudit[src] = now
	return true
}

// Prune deletes the dedupe records of batches accepted before BatchRetention.
func (in *Intake) Prune(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	err := in.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		n, err = q.WatchBatchPrune(ctx, string(wsp), in.cfg.Clock.Now().Add(-BatchRetention))
		if err != nil || in.cfg.Writes == nil {
			return err
		}
		_, err = in.cfg.Writes.Sweep(ctx, q, wsp)
		return err
	})
	return n, err
}

// reissue copies withheld values under fresh ids and returns the renaming (old id to new).
func reissue(vals []screen.WithheldValue) ([]screen.WithheldValue, map[string]string, error) {
	out := make([]screen.WithheldValue, len(vals))
	swap := make(map[string]string, len(vals))
	for i, v := range vals {
		id, err := markers.NewWithheldID(nil)
		if err != nil {
			return nil, nil, err
		}
		swap[v.ID], v.ID = id, id
		out[i] = v
	}
	return out, swap, nil
}

// renameIDs replaces each withheld id of swap in a rendered body (its markers and its screening block). Ids are
// random and of one length, so a replacement neither collides with source text nor shifts the JSON.
func renameIDs(body []byte, swap map[string]string) []byte {
	for old, id := range swap {
		body = bytes.ReplaceAll(body, []byte(old), []byte(id))
	}
	return body
}
