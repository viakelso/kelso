package events

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Deliverable implements DeliveryPolicy (23 Who sees what): an event of src goes to p only when p may run the
// source's read op on its connection with its arguments now, as a standing read (ctx.watch), under the active
// policy as the database has it (a stream has no later request that would see a change), with the app's consent for the
// connection. A reader that can no longer see the connection, the kind or the op, or that policy refuses, is a no (the
// queue drops the event and counts it); only internal failures are errors. A source with no watch left to name its
// arguments is a no too (fails closed), and so is one on which the policy has paused every watch of the subscription: the
// reader's own rights say nothing of those of the watch. One that is paused because its access ended holds nothing back.
func (s *Watches) Deliverable(ctx context.Context, p core.Principal, sub core.SubscriptionID, src core.SourceID) (bool, error) {
	var rows []store.WatchArgsOfSourceRow
	if err := s.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) (err error) {
		rows, err = q.WatchArgsOfSource(ctx, string(p.Workspace), string(src), string(sub))
		return err
	}); err != nil {
		return false, err
	}
	if len(rows) == 0 || rows[0].Held {
		return false, nil
	}
	r := rows[0]
	con, err := s.cfg.Catalog.Connection(ctx, p, r.ConnectionID)
	if err != nil {
		return false, internalOnly(err)
	}
	k, err := s.kindOf(ctx, p.Workspace, con, r.Kind)
	if err != nil {
		return false, internalOnly(err)
	}
	if err := s.consent(ctx, p, con.ID); err != nil {
		if kelso.CodeOf(err) == problem.ConsentRequired {
			return false, nil
		}
		return false, err
	}
	d, err := s.evaluate(ctx, p, con, k, r.Args, nil)
	if err != nil {
		return false, internalOnly(err)
	}
	return d.Outcome == core.OutcomeAllow, nil
}

var _ DeliveryPolicy = (*Watches)(nil)
