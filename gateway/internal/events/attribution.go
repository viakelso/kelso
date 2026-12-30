package events

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
)

// This file adds attribution to service events (23 Who made a change): subject.args, actor.self and actor.via. It reads
// only metadata: the connection's pinned account, the source's canonical arguments, the ids at the kind's subject
// pointers and kelso's own write marks.

// WriteMarks finds kelso's own recent writes (*attribution.Log). IntakeConfig.Writes is optional: without it no
// event carries actor.via.
type WriteMarks interface {
	Marks(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, root core.PrincipalID,
		keys [][32]byte, from, to time.Time) ([]attribution.Mark, error)
	Sweep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (int64, error)
}

// attributed is what a batch's event carries beyond the item, before it meets a subscriber.
type attributed struct {
	self bool           // the actor is the connection's account
	args map[string]any // subject.args before screening; nil when the kind has none or the event gives none
	key  [32]byte       // the subject's write-mark key, when args
	at   time.Time      // the change time attribution compares marks with
}

// batchAttribution is a batch's attribution: per event (by id), and the write marks per subscriber root.
type batchAttribution struct {
	events map[string]attributed
	marks  map[core.PrincipalID][]attribution.Mark
}

// connectionAccount loads the account the broker pinned for the source's connection ("" while none is reported), by the id
// the service's answers name it with,
// its label (the identity probe's, cleaned; "" when unknown) and its config (the settings a normaliser applies, as op
// code does: Google's sizes, mail's sent folder).
func (in *Intake) connectionAccount(ctx context.Context, wsp core.WorkspaceID, h held) (account, label string, config map[string]string, err error) {
	err = in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionAccount(ctx, string(wsp), h.src.ConnectionID)
		if err != nil || len(rows) == 0 {
			return err
		}
		if rows[0].AccountID != nil {
			account = *rows[0].AccountID
			if rows[0].AccountActsAs != nil {
				account = *rows[0].AccountActsAs
			}
			if rows[0].AccountLabel != nil {
				label = *rows[0].AccountLabel
			}
		}
		config = routing.ConfigOf(rows[0].Config)
		return nil
	})
	return account, label, config, err
}

// attribute computes each event's self flag and subject args and loads the write marks that may explain them, for
// every root among the subscribers. account is the connection's pinned account (connectionAccount); now stands for
// a change time the service didn't give.
func (in *Intake) attribute(ctx context.Context, wsp core.WorkspaceID, h held, k *Kind, args map[string]any, account string,
	evs []normalized, subs []*subscriber, now time.Time) (*batchAttribution, error) {
	out := &batchAttribution{events: make(map[string]attributed, len(evs)), marks: map[core.PrincipalID][]attribution.Mark{}}
	con := core.ConnectionID(h.src.ConnectionID)
	var keys [][32]byte
	var from, to time.Time
	for _, n := range evs {
		a := attributed{at: n.ev.Time}
		if a.at.IsZero() {
			a.at = now
		}
		if n.ev.Actor != nil {
			a.self = attribution.IsSelf(k.Impl, k.Manifest, account, n.ev.Actor.ID)
		}
		if sa, ok := attribution.SubjectArgs(k.Spec.Subject, args, n.ev.Item); ok {
			if f, ok := attribution.Fields(sa); ok {
				a.args, a.key = sa, attribution.Key(con, k.Item, f)
				keys = append(keys, a.key)
				if from.IsZero() || a.at.Before(from) {
					from = a.at
				}
				if a.at.After(to) {
					to = a.at
				}
			}
		}
		out.events[n.id] = a
	}
	if in.cfg.Writes == nil || len(keys) == 0 {
		return out, nil
	}
	roots := map[core.PrincipalID]bool{}
	for _, s := range subs {
		if !s.thin {
			roots[s.owner.Root()] = true
		}
	}
	err := in.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		for root := range roots {
			ms, err := in.cfg.Writes.Marks(ctx, q, wsp, con, root, keys, from.Add(-attribution.Window), to.Add(attribution.Window))
			if err != nil {
				return err
			}
			out.marks[root] = ms
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// argsSurvive reports whether an event's subject.args may be given with a screened item: every value taken from
// the item is unchanged in it (a masked id isn't repeated outside the item). It is computed once per masking
// profile, with the screened item it belongs to.
func (b *batchAttribution) argsSurvive(k *Kind, eventID string, screenedItem json.RawMessage) bool {
	if b == nil {
		return false
	}
	a, ok := b.events[eventID]
	return ok && a.args != nil && attribution.Survives(k.Spec.Subject, a.args, screenedItem)
}

// forSubscriber returns an event's attribution as one subscriber receives it: subject.args when argsKept, and
// actor.via only for a self actor, from a write mark of another chain of the subscriber's own root (Pick). via is
// metadata: it names no value of the item, so it doesn't depend on what screening left of the item; eventBody
// still gives self and via only when the actor's id survived screening.
func (b *batchAttribution) forSubscriber(eventID string, owner core.Principal, argsKept bool) eventAttribution {
	if b == nil {
		return eventAttribution{}
	}
	a, ok := b.events[eventID]
	if !ok {
		return eventAttribution{}
	}
	out := eventAttribution{self: a.self}
	if a.args == nil {
		return out
	}
	if argsKept {
		out.args = a.args
	}
	if a.self {
		if v, ok := attribution.Pick(b.marks[owner.Root()], a.key, a.at, core.OwnerOf(owner).Client); ok {
			out.via = &v
		}
	}
	return out
}

// eventAttribution is the attribution one subscriber's event body carries.
type eventAttribution struct {
	self bool
	via  *attribution.Via
	args map[string]any
}

// kindSubject is a kind's subject as the watch-kinds API shows it; nil when the manifest declares none.
func kindSubject(k *Kind) *core.WatchKindSubject {
	s := k.Spec.Subject
	if s == nil {
		return nil
	}
	return &core.WatchKindSubject{ID: s.ID, Args: slices.Sorted(maps.Keys(s.Args)), Ops: slices.Clone(s.Ops)}
}
