package events

import (
	"cmp"
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Deliverable implements DeliveryPolicy (23 Who sees what): an event of src goes to p only when p may run the
// source's read op on its connection with its arguments now, as a standing read (ctx.watch), under the active
// policy as the database has it (a stream has no later request that would see a change), with the app's consent for the
// connection. For a reader that can no longer see the connection, the kind or the op, or that the policy refuses, the event is
// held: the watch may go on, or another access may read next. So it is where the policy has paused every watch of the
// subscription on the source: the reader's own rights say nothing of those of the watch. One that is paused for anything else
// holds nothing back. It is refused when the subscription has no watch on the source any more, or without the consent. It is
// withheld when whoever it came for may no longer use the connection's credential, and the error says why. That is asked first.
// It is held under a rule of the service's provider that keeps the reader off what the API gave, with provider_rule as the error.
// Any other error is an internal failure.
func (s *Watches) Deliverable(ctx context.Context, p core.Principal, sub core.SubscriptionID, src core.SourceID) (Verdict, error) {
	var rows []store.WatchArgsOfSourceRow
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		rows, err = q.WatchArgsOfSource(ctx, string(p.Workspace), string(src), string(sub))
		return err
	}); err != nil {
		return Hold, err
	}
	switch {
	case len(rows) == 0 || !rows[0].Watched:
		return Refuse, nil
	case rows[0].Held:
		return Hold, nil
	}
	r := rows[0]
	con, err := s.cfg.Catalog.Connection(ctx, p, r.ConnectionID)
	if err != nil {
		return Hold, internalOnly(err)
	}
	k, err := s.kindOf(ctx, p.Workspace, con, r.Kind)
	if err != nil {
		return Hold, internalOnly(err)
	}
	if err := s.permitted(ctx, p.Workspace, k, r); err != nil {
		if consents.Withheld(err) != nil {
			return Withhold, err
		}
		return Hold, err
	}
	if err := s.consent(ctx, p, con.ID); err != nil {
		if kelso.CodeOf(err) == problem.ConsentRequired {
			return Refuse, nil
		}
		return Hold, err
	}
	// The events were read by the API: what the service's provider says about who gets that holds for the reader too.
	if rule := k.Manifest.Forbids(string(p.Use()), manifest.WayAPI, s.cfg.Clock.Now()); rule != nil {
		return Hold, &kelso.Error{Code: problem.ProviderRule, Detail: core.SaysTo(rule, p)}
	}
	d, err := s.evaluate(ctx, p, con, k, r.Args, nil)
	if err != nil {
		return Hold, internalOnly(err)
	}
	if d.Outcome != core.OutcomeAllow {
		return Hold, nil
	}
	return Allow, nil
}

// permitted refuses a source's events whose consumer withdrew from the credentials that they came by (40 Where it is decided).
func (s *Watches) permitted(ctx context.Context, wsp core.WorkspaceID, k *Kind, r store.WatchArgsOfSourceRow) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		return consents.Kept(ctx, q, wsp, originOf(r.ConnectionID, r.Consumer, k))
	})
}

// originOf is what the events of a source of kind k came by: the connection's own credential or that of the kind's stream.
// Either can have brought any of them.
func originOf(con, consumer string, k *Kind) core.Origin {
	slots := []string{brokerlocal.SlotDefault}
	if k.Manifest != nil {
		for _, st := range k.Manifest.Streams {
			if st.Kind == k.Spec.Stream && st.Slot != "" {
				slots = append(slots, st.Slot)
			}
		}
	}
	return core.CameBy(core.ConnectionID(con), cmp.Or(consumer, grant.ConsumerPrograms), slots...)
}

var _ DeliveryPolicy = (*Watches)(nil)
