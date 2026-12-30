// Package keeper keeps alive the items kelso made that a service would otherwise end by itself (pseudo-drafts, Slack
// messages scheduled far ahead; 09 Items kelso keeps alive; pkg/manifest keep.go). The pipeline records such an item
// when the call that made it succeeds (kept_items); each pass of the keeper (Sweep, from the gateway's minute loop)
// renews the items whose renew time has come by running their renew op through the pipeline (pipeline.Renew), under the
// ordinary grants and audit. A renewal replaces the item with the renewed one; one that finds the item gone drops it;
// one that fails is retried, ever later up to an hour apart, and never given up while the item is kept, and its owner
// is notified at the first failure and at most daily after (the creator's chain root when that is a user, else the
// connection's owner or the workspace's owners). A renewal that releases the item (keep.released) ends it, and the
// owner is told once.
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
	// Due returns at most lim items due by now on connections not removed, the earliest first.
	Due(ctx context.Context, wsp core.WorkspaceID, now time.Time, lim int32) ([]store.KeptItem, error)
	// Claim moves a due item's next try to until, if no one moved it since it was read; false: another took it.
	Claim(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, until time.Time) (bool, error)
	// Failed counts a failure with its code and next try, and the notification time when one was sent.
	Failed(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, code string, next time.Time, notified *time.Time) error
	// Drop drops an item (a tentative one found absent twice running).
	Drop(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) error
	// DropRemoved drops the items of removed connections.
	DropRemoved(ctx context.Context, wsp core.WorkspaceID) (int64, error)
	// Recipients are who hears about an item whose chain root is no user (an app or a service): the connection's
	// owner for a personal connection, else the workspace's active owners.
	Recipients(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) ([]core.UserID, error)
}

// Renewer runs a renewal. *pipeline.Pipeline implements it.
type Renewer interface {
	Renew(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error)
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
	MayUse   core.MayUse  // whether items may be renewed; those of removed connections are dropped whatever it says
}

// Keeper renews kept items.
type Keeper struct{ cfg Config }

// New checks cfg and returns a Keeper.
func New(cfg Config) (*Keeper, error) {
	if cfg.Items == nil || cfg.Renewer == nil || cfg.Lineage == nil || cfg.MayUse == nil {
		return nil, errors.New("keeper: Items, Renewer, Lineage and MayUse are required")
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
	return &Keeper{cfg: cfg}, nil
}

// Sweep runs one pass over the items due in wsp and returns how many it renewed.
func (k *Keeper) Sweep(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	if n, err := k.cfg.Items.DropRemoved(ctx, wsp); err != nil {
		return 0, err
	} else if n > 0 {
		k.cfg.Log.Info("keeper: items of removed connections dropped", "count", n)
	}
	if may, err := k.cfg.MayUse.Allows(ctx, wsp); !may {
		return 0, err
	}
	due, err := k.cfg.Items.Due(ctx, wsp, k.cfg.Clock.Now(), int32(k.cfg.Batch)) //nolint:gosec // G115: a small batch
	if err != nil {
		return 0, err
	}
	renewed := 0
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
		if k.renew(ctx, wsp, it) {
			renewed++
		}
	}
	return renewed, nil
}

// renew runs one renewal and records its outcome; true when it renewed the item.
func (k *Keeper) renew(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem) bool {
	rn := pipeline.Renewal{Principal: k.principal(ctx, wsp, it), Connection: core.ConnectionID(it.ConnectionID),
		Op: it.Op, Item: it.Item, Input: it.Input, Chain: it.Chain, Family: it.FamilyID}
	rctx, cancel := context.WithTimeout(ctx, renewWithin)
	res, err := k.cfg.Renewer.Renew(rctx, rn)
	cancel()
	switch {
	case err == nil && res.Released != "":
		// The service says it is no longer kelso's to keep (a draft rescheduled to post sooner): the pipeline
		// dropped it; its owner is told once, as it now ends by itself at its own time.
		k.cfg.Log.Info("keeper: kept item released", "connection", it.ConnectionID, "op", it.Op, "item", it.Item)
		k.notify(ctx, wsp, it, core.KeepNotice{Connection: core.ConnectionID(it.ConnectionID), Op: it.Op, Item: it.Item,
			Since: it.RenewAt, Released: true})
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
	wait := retryMin
	for i := int32(0); i < it.Attempts && wait < retryMax; i++ {
		wait *= 2
	}
	wait = min(wait, retryMax)
	var notified *time.Time
	if k.cfg.Notifier != nil && (it.NotifiedAt == nil || !now.Before(it.NotifiedAt.Add(notifyEvery))) {
		notified = &now
		k.notify(ctx, wsp, it, core.KeepNotice{Connection: core.ConnectionID(it.ConnectionID), Op: it.Op, Item: it.Item,
			Since: it.RenewAt, Code: code, Attempts: int(it.Attempts) + 1})
	}
	k.cfg.Log.Warn("keeper: renewal failed; retrying", "connection", it.ConnectionID, "op", it.Op, "item", it.Item,
		"code", code, "attempts", it.Attempts+1, "next", now.Add(wait))
	if ferr := k.cfg.Items.Failed(ctx, wsp, it, code, now.Add(wait), notified); ferr != nil {
		k.cfg.Log.Error("keeper: recording a failed renewal", "item", it.Item, "err", ferr.Error())
	}
	return false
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

// notify tells the item's owner: the creator's chain root when it is a user, else (an app or a service) the
// connection's owner, or the workspace's owners for a shared connection (Recipients).
func (k *Keeper) notify(ctx context.Context, wsp core.WorkspaceID, it store.KeptItem, n core.KeepNotice) {
	if k.cfg.Notifier == nil {
		return
	}
	var to []core.UserID
	if root := core.PrincipalID(it.Chain[0]); root.Kind() == ids.KindUser {
		to = []core.UserID{core.UserID(root)}
	} else {
		var err error
		if to, err = k.cfg.Items.Recipients(ctx, wsp, n.Connection); err != nil {
			k.cfg.Log.Warn("keeper: finding who to tell", "connection", it.ConnectionID, "err", err.Error())
			return
		}
	}
	for _, u := range to {
		if err := k.cfg.Notifier.Keep(ctx, wsp, u, n); err != nil {
			k.cfg.Log.Warn("keeper: the notification was not delivered", "user", string(u), "err", err.Error())
		}
	}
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
	chain := core.Chain{IDs: []core.PrincipalID{root, PrincipalID}}
	if h, err := grant.ChainHash(string(root), string(PrincipalID)); err == nil {
		chain.Hash = [32]byte(h)
	}
	return core.Principal{Workspace: wsp, ID: PrincipalID, Kind: ids.KindService, Chain: chain}
}

// Store is kept_items in the gateway's database: the keeper's Items and the pipeline's KeepStore.
type Store struct {
	Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
}

// Keep implements pipeline.KeepStore.
func (Store) Keep(ctx context.Context, q *store.Queries, it store.KeptPutParams) error {
	return q.KeptPut(ctx, it)
}

// Unkeep implements pipeline.KeepStore.
func (Store) Unkeep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, op, item string, match json.RawMessage) error {
	return keptDelete(ctx, q, wsp, string(con), op, item, match)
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
	return s.Tx(ctx, wsp, func(q *store.Queries) error { return q.KeptPut(ctx, it) })
}

// Pend implements pipeline.KeepStore: committed at once, in its own transaction.
func (s Store) Pend(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op, item string, was, fields json.RawMessage) error {
	return s.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err := q.KeptPend(ctx, store.KeptPendParams{Fields: fields, WorkspaceID: string(wsp), ConnectionID: string(con),
			Op: op, Item: item, Was: was})
		if err == nil && n != 1 {
			err = kelso.New(problem.Conflict, "the kept item changed meanwhile: no longer kept, or another renewal ran")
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
			WorkspaceID: string(wsp), ConnectionID: it.ConnectionID, Op: it.Op, Item: it.Item})
	})
}

// Recipients implements Items.
func (s Store) Recipients(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (out []core.UserID, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		ids, err := q.KeptRecipients(ctx, string(wsp), string(con))
		for _, id := range ids {
			out = append(out, core.UserID(id))
		}
		return err
	})
	return out, err
}

// DropRemoved implements Items.
func (s Store) DropRemoved(ctx context.Context, wsp core.WorkspaceID) (n int64, err error) {
	err = s.Tx(ctx, wsp, func(q *store.Queries) error {
		n, err = q.KeptDropRemoved(ctx, string(wsp))
		return err
	})
	return n, err
}
