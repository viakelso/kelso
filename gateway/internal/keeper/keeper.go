// Package keeper keeps alive the items kelso made that a service would otherwise end by itself (pseudo-drafts, Slack
// messages scheduled far ahead; 09 Items kelso keeps alive; pkg/manifest keep.go). The pipeline records such an item
// when the call that made it succeeds (kept_items); each pass of the keeper (Sweep, from the gateway's minute loop)
// renews the items whose renew time has come by running their renew op through the pipeline (pipeline.Renew), under the
// ordinary grants and audit. A renewal replaces the item with the renewed one; one that finds the item gone drops it;
// one that fails is retried, ever later up to an hour apart, and never given up while the item is kept, and its owner
// is notified at the first failure and at most daily after (the creator's chain root while that is an active user, else
// the connection's owner or the workspace's owners and admins). A renewal that releases the item (keep.released) ends it,
// and the owner is told once. An item whose connection ends is ended at the service instead (end.go).
//
// A tentative item (pipeline.TentativeItem: the outbox record of a call that asked the service to make an item and
// whose success kelso never recorded) is renewed like any: a renewal that finds the item keeps it. One found absent
// is looked for again pipeline.TentativeWait later, nobody told (the call may still be running, or have failed);
// absent the second time running, it is dropped: the service never made it. Any other failure is retried and
// notified as a renewal's.
//
// Who renews: the requester who made the item while its token family's lineage still holds and still reaches the
// renew op on the connection, else the keeper principal, chained under the creator's chain root (the connection's
// owner for a personal one, as the broker requires). The keeper principal does nothing but renew the items kept
// here: pipeline.Renew runs only an op whose manifest keep renews through itself, on the input recorded with the
// item, decided by pipeline.KeeperRule.
package keeper

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// PrincipalID is the keeper principal, the leaf of the chain a renewal runs under when its creator's lineage is
// gone. It is a service principal no token is ever issued for.
const PrincipalID = core.PrincipalID("svc_kelsokeeperaaaaaaaaaaaaaa")

// The keeper's pacing. DefaultBatch bounds one pass (the next pass, a minute later, goes on); lease is how long a
// claimed item is left to the gateway that claimed it (longer than a renewal's run); a failed renewal is retried
// after retryMin, doubling up to retryMax, so a service that is down isn't asked every minute; the user is told
// again at most every notifyEvery.
const (
	DefaultBatch = 100
	lease        = 5 * time.Minute
	retryMin     = time.Minute
	retryMax     = time.Hour
	notifyEvery  = 24 * time.Hour
	// renewWithin bounds one renewal's run: half the lease, so the broker's deadline for its last request (the
	// runtime's per-request timeout, 30 s by default) has passed before another gateway may claim the item and
	// renew it again; two renewals of one item never overlap.
	renewWithin = lease / 2
)

// Items is the keeper's side of kept_items. *Store implements it.
type Items interface {
	// Due returns at most lim items to renew by now, the earliest first: none that is to be ended.
	Due(ctx context.Context, wsp core.WorkspaceID, now time.Time, lim int32) ([]store.KeptItem, error)
	// Claim moves a due item's next try to until, if no one moved it since it was read; false: another took it.
	Claim(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, until time.Time) (bool, error)
	// Failed counts a failure with its code and next try, and the notification time when one was sent: nothing when the item
	// was marked as one to end since it was read as one to renew.
	Failed(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, next time.Time, notified *time.Time) error
	// Drop drops an item (a tentative one found absent twice running).
	Drop(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) error
	// Recipients are who hears about an item with that chain root: the root while it is an active user, else the owner of
	// a personal connection while active, else the workspace's active owners and admins.
	Recipients(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, root core.PrincipalID) ([]core.UserID, error)
	// End marks these connections as ending and their items as ones to end: Due no longer returns them. One a renewal may
	// have in its hands, whose claim ends by lease, keeps that claim.
	End(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID, now, lease time.Time) error
	// EndWaits starts the time to end a connection's items anew: its broker is away, or the workspace may not be used.
	EndWaits(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, now time.Time) error
	// EndRefused is EndWaits for a refusal of the live check that it met: the item also gets the code and its next try, in the
	// same write, so that the refusal is never counted as a try.
	EndRefused(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, now, next time.Time) error
	// Ending are the connections that end and still have items: to end, marked or not, or given up and to be told of.
	Ending(ctx context.Context, wsp core.WorkspaceID) ([]core.ConnectionID, error)
	// Owed are the connections at these brokers that the gateway stopped by before and whose brokers haven't confirmed it,
	// without those whose items are still to be ended: at most lim, in the order of their ids, from the one after after on.
	Owed(ctx context.Context, wsp core.WorkspaceID, before time.Time, brokers []core.BrokerID, after core.ConnectionID, lim int32) ([]Owing, error)
	// Leave gives items up, in one transaction with record: from then on they are only to be told of, from tell on. won are those it gave up; the others were moved since they were read. An error gives up none.
	Leave(ctx context.Context, wsp core.WorkspaceID, given []Given, tell time.Time, record func(ctx context.Context, q *store.Queries, won []Given) error) error
	// Told notes who has been told of a given-up item while others could not be, who are tried again at next.
	Told(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, users []string, next time.Time) error
	// Done drops a given-up item: it was told of.
	Done(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) error
	// Of returns every item of these connections, the first to act by itself first.
	Of(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID) ([]store.KeptItem, error)
}

// Owing is a connection whose broker hasn't confirmed the gateway's stop.
type Owing struct {
	Connection core.ConnectionID
	Broker     core.BrokerID
}

// Given is an item whose ending is given up, with what people are told of it.
type Given struct {
	Item store.KeptItem
	Left core.KeptLeft
}

// Renewer runs a renewal, or the ending of an item (end.go). *pipeline.Pipeline implements it.
type Renewer interface {
	Renew(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error)
	End(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error)
}

// Lineage re-validates a stored requester (core.TokenService.CheckLineage).
type Lineage interface {
	CheckLineage(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID, d core.Descriptor) (core.Principal, error)
}

// Notifier tells a user that an item can't be renewed, or was released. *notify.Service implements it.
type Notifier interface {
	Keep(ctx context.Context, wsp core.WorkspaceID, u core.UserID, n core.KeepNotice) error
}

// Config wires a Keeper.
type Config struct {
	Items    Items
	Renewer  Renewer
	Lineage  Lineage
	Notifier Notifier     // optional: failures are then only logged and audited
	Clock    core.Clock   // default: the system clock
	Log      *slog.Logger // optional
	Batch    int          // items a pass takes at most; 0: DefaultBatch
	// InUse says whether people may be told. Brokers are told of stops whatever it says.
	InUse core.InUse
	// MayEnd says whether items may be ended at their services, and the stops and narrowings that begins under. It holds longer than
	// InUse: once a workspace's deletion is final, it loses its credentials after it.
	MayEnd core.EndCheck
	// MayKeep says whether items are renewed. It holds longer than InUse: a draft that is no longer moved on posts by itself.
	MayKeep core.MayUse
	// Reachable, optional, says whether the broker holding a connection is there to end its items.
	Reachable func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) Reach
	// Audit, optional, appends an entry (EventEnded) in q's transaction.
	Audit func(ctx context.Context, q *store.Queries, e core.AuditEntry) error
	// TellBroker, optional, tells a connection's broker that the gateway has stopped it (Items.Owed), and reports whether
	// the broker confirmed it. The sweeps ask again until it has.
	TellBroker func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool
	// Connected are the workspace's brokers connected to this gateway: the ones TellBroker can reach.
	Connected func(wsp core.WorkspaceID) []core.BrokerID
	// ReconcilePolicies removes unpublished abandoned accounts from the policy. Failure leaves durable cleanup work.
	ReconcilePolicies func(context.Context, core.WorkspaceID) error
}

// Keeper renews kept items.
type Keeper struct {
	cfg    Config
	mu     sync.Mutex
	owed   map[owedTo]owedNext // the brokers that didn't confirm a stop when asked last
	places map[core.WorkspaceID]place
}

// New checks cfg and returns a Keeper.
func New(cfg Config) (*Keeper, error) {
	if cfg.Items == nil || cfg.Renewer == nil || cfg.Lineage == nil || cfg.InUse == nil || cfg.MayEnd == nil || cfg.MayKeep == nil {
		return nil, errors.New("keeper: Items, Renewer, Lineage, InUse, MayEnd and MayKeep are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Batch <= 0 {
		cfg.Batch = DefaultBatch
	}
	return &Keeper{cfg: cfg, owed: map[owedTo]owedNext{}, places: map[core.WorkspaceID]place{}}, nil
}

// Sweep runs one pass over the items to end (end.go) and those due in wsp, and returns how many it renewed.
func (k *Keeper) Sweep(ctx context.Context, wsp core.WorkspaceID) (renewed int, err error) {
	if k.cfg.ReconcilePolicies != nil {
		defer func() { err = errors.Join(err, k.cfg.ReconcilePolicies(ctx, wsp)) }()
	}
	if err := k.sweepEndings(ctx, wsp); err != nil {
		return 0, err
	}
	if keep, err := k.cfg.MayKeep.Allows(ctx, wsp); !keep {
		return 0, err
	}
	_, inUse, err := k.cfg.InUse.Now(ctx, wsp)
	if err != nil {
		return 0, err
	}
	due, err := k.cfg.Items.Due(ctx, wsp, k.cfg.Clock.Now(), int32(k.cfg.Batch)) //nolint:gosec // G115: a small batch
	if err != nil {
		return 0, err
	}
	renewed = 0
	for _, it := range due {
		if ctx.Err() != nil {
			return renewed, ctx.Err()
		}
		ok, err := k.cfg.Items.Claim(ctx, wsp, it, k.cfg.Clock.Now().Add(lease))
		if err != nil {
			return renewed, err
		}
		if !ok {
			continue
		}
		if k.renew(ctx, wsp, it, inUse) {
			renewed++
		}
	}
	return renewed, nil
}

// renew runs one renewal and records its outcome; true when it renewed the item. In a workspace that isn't in use nobody is
// told of a failure or a release, and nobody there could act on it: the host's log says when the item acts.
func (k *Keeper) renew(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, inUse bool) bool {
	rn := pipeline.Renewal{Principal: k.principal(ctx, wsp, it), Connection: core.ConnectionID(it.ConnectionID),
		Op: it.Op, Item: it.Item, Input: it.Input, Chain: it.Chain, Family: it.FamilyID, Consumer: it.Consumer}
	rctx, cancel := context.WithTimeout(ctx, renewWithin)
	defer cancel()
	res, err := k.cfg.Renewer.Renew(rctx, rn)
	notice := core.KeepNotice{Connection: core.ConnectionID(it.ConnectionID), Op: it.Op, Item: it.Item, Since: it.RenewAt}
	if it.ActsAt != nil {
		notice.ActsAt = it.ActsAt.UTC()
	}
	if kelso.CodeOf(err) == problem.UseNotPermitted {
		now, tried, done := k.endWithdrawn(rctx, wsp, it)
		if done {
			return false
		}
		if tried {
			it, res, err, notice.Withdrawn = now.it, now.res, now.err, true
			if pipeline.IsTentative(it.Item) {
				notice.Item = "" // kelso's own key means nothing at the service
			}
		}
	}
	actsAt := "unknown"
	if it.ActsAt != nil {
		actsAt = it.ActsAt.UTC().Format(time.RFC3339)
	}
	switch {
	case err == nil && res.Released != "":
		// The service says it is no longer kelso's to keep (a draft rescheduled to post sooner): the pipeline
		// dropped it; its owner is told once, as it now ends by itself at its own time.
		if !inUse {
			// acts_at is what kelso recorded: it was moved to an earlier time.
			k.cfg.Log.Warn("keeper: kept item released, and nobody was told", "workspace", string(wsp), "in_use", inUse,
				"connection", it.ConnectionID, "op", it.Op, "item", it.Item, "acts_at", actsAt)
		} else {
			k.cfg.Log.Info("keeper: kept item released", "connection", it.ConnectionID, "op", it.Op, "item", it.Item)
			notice.Released, notice.ActsAt = true, time.Time{} // it was moved to an earlier time than the record's
			k.notify(ctx, wsp, it, notice)
		}
		if notice.Withdrawn { // after an ending the record is the keeper's to drop
			if err := k.cfg.Items.Drop(ctx, wsp, it); err != nil {
				k.cfg.Log.Error("keeper: dropping a released item", "item", it.Item, "err", err.Error())
			}
		}
		return false
	case err == nil && notice.Withdrawn:
		k.cfg.Log.Warn("keeper: kept item ended, since the connection may not be used for it any more", "workspace", string(wsp),
			"in_use", inUse, "connection", it.ConnectionID, "op", it.Op, "item", it.Item, "gone_already", res.Gone)
		if inUse {
			notice.Ended, notice.Gone = true, res.Gone
			k.notify(ctx, wsp, it, notice)
		}
		return false
	case err == nil:
		return true
	case res.Executed && pipeline.Gone(err) && pipeline.IsTentative(it.Item):
		k.absent(ctx, wsp, it)
		return false
	case res.Executed && pipeline.Gone(err):
		// The item is gone (sent or deleted in the service): the pipeline dropped it with the refusal.
		k.cfg.Log.Info("keeper: kept item gone", "connection", it.ConnectionID, "op", it.Op, "item", it.Item)
		return false
	}
	now := k.cfg.Clock.Now()
	code := string(kelso.CodeOf(err))
	wait := backoff(int(it.Attempts))
	var notified *time.Time
	if inUse && k.cfg.Notifier != nil && (it.NotifiedAt == nil || !now.Before(it.NotifiedAt.Add(notifyEvery))) {
		notified = &now
		notice.Code, notice.Attempts = code, int(it.Attempts)+1
		k.notify(ctx, wsp, it, notice)
	}
	level := slog.LevelWarn
	if !inUse {
		level = slog.LevelError
	}
	k.cfg.Log.Log(ctx, level, "keeper: renewal failed; retrying", "workspace", string(wsp), "in_use", inUse, "connection", it.ConnectionID,
		"op", it.Op, "item", it.Item, "ending", notice.Withdrawn, "code", code, "attempts", it.Attempts+1, "next", now.Add(wait), "acts_at", actsAt)
	if ferr := k.cfg.Items.Failed(ctx, wsp, it, code, now.Add(wait), notified); ferr != nil {
		k.cfg.Log.Error("keeper: recording a failed renewal", "item", it.Item, "err", ferr.Error())
	}
	return false
}

// ending is what endWithdrawn did: the item as it was recorded then, and the end op's outcome.
type ending struct {
	it  store.KeptItem
	res pipeline.RenewResult
	err error
}

// endWithdrawn ends an item whose renewal was refused because the connection may not be used for it any more (40 Where it is
// decided): kept any longer it would outlast the withdrawal, and left alone it would act by itself. The next pass asks for the
// renewal first again, so an item that couldn't be ended is kept once somebody consents. Tried is false where the workspace lets
// nothing be ended now; done says that nothing is left to do, since the item is gone or its connection ends (End has it).
func (k *Keeper) endWithdrawn(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) (e ending, tried, done bool) {
	began, resting, err := k.cfg.MayEnd(ctx, wsp)
	if err != nil || resting != nil {
		return e, false, false
	}
	// The renewal may have recorded a copy it was about to make, which goes with the item.
	rows, err := k.cfg.Items.Of(ctx, wsp, []core.ConnectionID{core.ConnectionID(it.ConnectionID)})
	if err != nil {
		k.cfg.Log.Error("keeper: reading an item to end", "item", it.Item, "err", err.Error())
		return e, false, false
	}
	i := slices.IndexFunc(rows, func(r store.KeptItem) bool { return rowKey(r) == rowKey(it) })
	if i < 0 || rows[i].EndingSince != nil {
		return e, false, true
	}
	it = rows[i]
	by := keeperPrincipal(wsp, it)
	by.ManagedEpoch, by.ManagedNarrowings = began.Stops, began.Narrowings
	e.it = it
	e.res, e.err = k.endOne(ctx, pipeline.Renewal{Principal: by, Connection: core.ConnectionID(it.ConnectionID), Op: it.Op,
		Item: it.Item, Input: it.Input, Chain: it.Chain, Family: it.FamilyID, Consumer: it.Consumer})
	return e, true, false
}

// backoff is how long to wait after so many failures before the last one.
func backoff(failures int) time.Duration {
	wait := retryMin
	for i := 0; i < failures && wait < retryMax; i++ {
		wait *= 2
	}
	return min(wait, retryMax)
}

// absentCode is the last error of a tentative item found absent once.
const absentCode = "absent"

// absent records a tentative item's renewal that found no item: dropped when the last look found none either, else
// looked for again pipeline.TentativeWait later.
func (k *Keeper) absent(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) {
	if it.LastError != nil && *it.LastError == absentCode {
		k.cfg.Log.Info("keeper: tentative item never made; dropped", "connection", it.ConnectionID, "op", it.Op, "item", it.Item)
		if err := k.cfg.Items.Drop(ctx, wsp, it); err != nil {
			k.cfg.Log.Error("keeper: dropping a tentative item", "item", it.Item, "err", err.Error())
		}
		return
	}
	if err := k.cfg.Items.Failed(ctx, wsp, it, absentCode, k.cfg.Clock.Now().Add(pipeline.TentativeWait), nil); err != nil {
		k.cfg.Log.Error("keeper: recording an absent tentative item", "item", it.Item, "err", err.Error())
	}
}

// notify tells whoever can act on the item (Items.Recipients).
func (k *Keeper) notify(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, n core.KeepNotice) {
	if k.cfg.Notifier == nil {
		return
	}
	to, err := k.cfg.Items.Recipients(ctx, wsp, n.Connection, core.PrincipalID(it.Chain[0]))
	if err != nil {
		k.cfg.Log.Warn("keeper: finding who to tell", "connection", it.ConnectionID, "err", err.Error())
		return
	}
	for _, u := range to {
		k.send(ctx, wsp, u, n)
	}
}

func (k *Keeper) send(ctx context.Context, wsp core.WorkspaceID, u core.UserID, n core.KeepNotice) bool {
	err := k.cfg.Notifier.Keep(ctx, wsp, u, n)
	if err != nil {
		k.cfg.Log.Warn("keeper: the notification was not delivered", "user", string(u), "err", err.Error())
	}
	return err == nil
}

// principal is who renews it: its creator while the lineage holds and reaches the renew op, else the keeper.
func (k *Keeper) principal(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) core.Principal {
	root := core.PrincipalID(it.Chain[0])
	if it.FamilyID != nil {
		d := core.Descriptor{Workspace: wsp, Tier: core.TierOp, Connection: core.ConnectionRef{ID: core.ConnectionID(it.ConnectionID)},
			Op: &core.OpRef{ID: it.Op}}
		p, err := k.cfg.Lineage.CheckLineage(ctx, wsp, core.FamilyID(*it.FamilyID), d)
		if err == nil && p.Root() == root {
			return p
		}
	}
	return keeperPrincipal(wsp, it)
}

// keeperPrincipal is the keeper, chained under the root of the item's creator: the owner of a personal connection, as
// the broker requires. Its grants name the creator's consumer.
func keeperPrincipal(wsp core.WorkspaceID, it store.KeptItem) core.Principal {
	root := core.PrincipalID(it.Chain[0])
	chain := core.Chain{IDs: []core.PrincipalID{root, PrincipalID}}
	if h, err := grant.ChainHash(string(root), string(PrincipalID)); err == nil {
		chain.Hash = [32]byte(h)
	}
	return core.Principal{Workspace: wsp, ID: PrincipalID, Kind: ids.KindService, Chain: chain, ActsFor: it.Consumer}
}

// Store is kept_items in the gateway's database: the keeper's Items and the pipeline's KeepStore.
type Store struct {
	Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
}

// Keep implements pipeline.KeepStore.
func (Store) Keep(ctx context.Context, q *store.Queries, it store.KeptPutParams) error {
	return q.KeptPut(ctx, it)
}

// Renewed implements pipeline.KeepStore.
func (Store) Renewed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, call core.CallID) error {
	return q.KeptRenewed(ctx, store.KeptRenewedParams{CallID: string(call), WorkspaceID: string(wsp), ConnectionID: string(con), Op: op, Item: item})
}

// Unkeep implements pipeline.KeepStore.
func (Store) Unkeep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error {
	return keptDelete(ctx, q, wsp, string(con), op, item, match)
}

// Taken implements pipeline.KeepStore.
func (Store) Taken(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error {
	if len(match) == 0 {
		match = json.RawMessage(`{}`)
	}
	_, err := q.KeptTaken(ctx, store.KeptTakenParams{WorkspaceID: string(wsp), ConnectionID: string(con), Op: op, Item: item, Match: match})
	return err
}

// keptDelete drops an item whose recorded input holds match (nil: any).
func keptDelete(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con, op, item string, match json.RawMessage) error {
	if len(match) == 0 {
		match = json.RawMessage(`{}`)
	}
	_, err := q.KeptDelete(ctx, store.KeptDeleteParams{WorkspaceID: string(wsp), ConnectionID: con, Op: op, Item: item,
		Match: match})
	return err
}

// Tentative implements pipeline.KeepStore: committed at once, in its own transaction.
func (s Store) Tentative(ctx context.Context, wsp core.WorkspaceID, it store.KeptPutParams) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		// The connection ended while the call was under way: refused before the service makes something nobody would end.
		if on, err := q.ConnectionKeeps(ctx, string(wsp), it.ConnectionID); err != nil || len(on) != 1 {
			if err == nil {
				err = kelso.New(problem.SourceForbidden, "connection disabled")
			}
			return err
		}
		return q.KeptPut(ctx, it)
	})
}

// Pend implements pipeline.KeepStore: committed at once, in its own transaction.
func (s Store) Pend(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op, item string, was, fields json.RawMessage) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.KeptPend(ctx, store.KeptPendParams{Fields: fields, WorkspaceID: string(wsp), ConnectionID: string(con),
			Op: op, Item: item, Was: was})
		if err == nil && n != 1 {
			err = kelso.New(problem.Conflict, "the kept item changed meanwhile: no longer kept, to be ended, or another renewal ran")
		}
		return err
	})
}

// Retract implements pipeline.KeepStore: committed at once, in its own transaction.
func (s Store) Retract(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op, item string) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return keptDelete(ctx, q, wsp, string(con), op, item, nil)
	})
}

// Drop implements Items.
func (s Store) Drop(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return keptDelete(ctx, q, wsp, it.ConnectionID, it.Op, it.Item, nil)
	})
}

// Due implements Items.
func (s Store) Due(ctx context.Context, wsp core.WorkspaceID, now time.Time, lim int32) (out []store.KeptItem, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		out, err = q.KeptDue(ctx, string(wsp), now, lim)
		return err
	})
	return out, err
}

// Claim implements Items.
func (s Store) Claim(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, until time.Time) (bool, error) {
	var n int64
	err := s.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		n, err = q.KeptClaim(ctx, store.KeptClaimParams{Until: until, WorkspaceID: string(wsp),
			ConnectionID: it.ConnectionID, Op: it.Op, Item: it.Item, Was: it.NextTry})
		return err
	})
	return n == 1, err
}

// Failed implements Items.
func (s Store) Failed(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, next time.Time, notified *time.Time) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeptFailed(ctx, store.KeptFailedParams{LastError: &code, NextTry: next, NotifiedAt: notified,
			WorkspaceID: string(wsp), ConnectionID: it.ConnectionID, Op: it.Op, Item: it.Item, Ending: it.EndingSince != nil})
	})
}

// Recipients implements Items.
func (s Store) Recipients(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, root core.PrincipalID) (out []core.UserID, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		ids, err := q.KeptRecipients(ctx, string(wsp), string(root), string(con))
		out = nil
		for _, id := range ids {
			out = append(out, core.UserID(id))
		}
		return err
	})
	return out, err
}

// MarkEnding marks these connections as ending, and their items as ones to end, in the transaction that stops the
// connections for good. From then on no renewal is due, whatever a renewal under way still records is to be ended too, and
// their brokers are not told to disable them before Keeper.End is through (KeptHoldsStop).
func MarkEnding(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons []string, now time.Time) error {
	if err := q.ConnectionsEnding(ctx, string(wsp), cons); err != nil {
		return err
	}
	return q.KeptEnd(ctx, now, now.Add(lease), string(wsp), cons)
}

// End implements Items.
func (s Store) End(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID, now, lease time.Time) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.ConnectionsEnding(ctx, string(wsp), stringIDs(cons)); err != nil {
			return err
		}
		return q.KeptEnd(ctx, now, lease, string(wsp), stringIDs(cons))
	})
}

// EndWaits implements Items.
func (s Store) EndWaits(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, now time.Time) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error { return q.KeptEndWaits(ctx, now, string(wsp), string(con)) })
}

// EndRefused implements Items.
func (s Store) EndRefused(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, now, next time.Time) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeptEndRefused(ctx, store.KeptEndRefusedParams{Now: now, Op: it.Op, Item: it.Item, Code: code, NextTry: next,
			WorkspaceID: string(wsp), ConnectionID: it.ConnectionID})
	})
}

// Ending implements Items.
func (s Store) Ending(ctx context.Context, wsp core.WorkspaceID) ([]core.ConnectionID, error) {
	return s.connections(ctx, wsp, func(q *store.Queries) ([]string, error) { return q.KeptEnding(ctx, string(wsp)) })
}

// Owed implements Items.
func (s Store) Owed(ctx context.Context, wsp core.WorkspaceID, before time.Time, brokers []core.BrokerID, after core.ConnectionID, lim int32) (out []Owing, err error) {
	at := make([]string, len(brokers))
	for i, b := range brokers {
		at[i] = string(b)
	}
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionsOwed(ctx, store.ConnectionsOwedParams{WorkspaceID: string(wsp), Before: before, Brokers: at, After: string(after), Lim: lim})
		out = nil
		for _, r := range rows {
			out = append(out, Owing{Connection: core.ConnectionID(r.ID), Broker: core.BrokerID(r.BrokerID)})
		}
		return err
	})
	return out, err
}

func (s Store) connections(ctx context.Context, wsp core.WorkspaceID, read func(q *store.Queries) ([]string, error)) (out []core.ConnectionID, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		cons, err := read(q)
		out = nil
		for _, c := range cons {
			out = append(out, core.ConnectionID(c))
		}
		return err
	})
	return out, err
}

// Leave implements Items.
func (s Store) Leave(ctx context.Context, wsp core.WorkspaceID, given []Given, until time.Time, record func(ctx context.Context, q *store.Queries, won []Given) error) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		var won []Given
		for _, g := range given {
			var acts *time.Time
			if !g.Left.ActsAt.IsZero() {
				acts = &g.Left.ActsAt
			}
			n, err := q.KeptLeave(ctx, store.KeptLeaveParams{Code: g.Left.Code, ActsAt: acts, Until: until, WorkspaceID: string(wsp),
				ConnectionID: g.Item.ConnectionID, Op: g.Item.Op, Item: g.Item.Item, Was: g.Item.NextTry})
			if err != nil {
				return err
			}
			if n == 1 {
				won = append(won, g)
			}
		}
		return record(ctx, q, won)
	})
}

// Told implements Items.
func (s Store) Told(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, users []string, next time.Time) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeptTold(ctx, store.KeptToldParams{Told: users, NextTry: next, WorkspaceID: string(wsp),
			ConnectionID: it.ConnectionID, Op: it.Op, Item: it.Item})
	})
}

// Done implements Items.
func (s Store) Done(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeptDone(ctx, string(wsp), it.ConnectionID, it.Op, it.Item)
	})
}

// Of implements Items.
func (s Store) Of(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID) (out []store.KeptItem, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		out, err = q.KeptOf(ctx, string(wsp), stringIDs(cons))
		return err
	})
	return out, err
}

func stringIDs(cons []core.ConnectionID) []string {
	out := make([]string, len(cons))
	for i, c := range cons {
		out[i] = string(c)
	}
	return out
}

func inputField(input json.RawMessage, field string) string {
	var in map[string]any
	if json.Unmarshal(input, &in) != nil {
		return ""
	}
	v, _ := in[field].(string)
	return v
}
