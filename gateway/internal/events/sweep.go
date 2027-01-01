package events

import (
	"context"
	"errors"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// sweepBatch bounds the subscriptions one sweep pass expires, and the workspace cap's rounds.
const sweepBatch = 1000

// Sweep implements core.SubscriptionStore; the gateway runs it at most a minute after something is due or was queued. It:
//
//   - deletes the events whose TTL is up, per subscription under its row lock, with one subscription.gap event per
//     subscription naming the sources and time ranges lost (the rows are deleted, not shredded: see the package
//     comment on what is);
//   - deletes expired dead letters (metadata only);
//   - writes the subscription.acked counts coalescing held back (a quiet subscription's last acks);
//   - enforces the workspace's queue storage (WorkspaceQueueBytes): while the workspace is over it, the subscription with the
//     largest backlog drops its oldest tenth, with a gap event.
//
// Subscriptions themselves don't expire; they go when their owner deletes them, an admin does, or their chain is
// revoked (DeleteForChain). Sweep returns how many events went.
func (s *Queue) Sweep(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	now := s.now()
	total := 0
	expired := s.expiring.Each(ctx, wsp, func(ctx context.Context, after string) (subs []string, err error) {
		err = s.tx(ctx, wsp, func(q *store.Queries) (err error) {
			subs, err = q.EventExpiredSubs(ctx, string(wsp), now, after, s.page)
			return err
		})
		return subs, err
	}, func(ctx context.Context, id string) error {
		n := 0
		err := s.tx(ctx, wsp, func(q *store.Queries) error {
			n = 0
			rows, err := q.SubGetForUpdate(ctx, string(wsp), id)
			if err != nil || len(rows) != 1 {
				return err
			}
			gone, err := q.EventExpireSub(ctx, string(wsp), id, now)
			if err != nil {
				return err
			}
			n = len(gone)
			ls := make([]lost, 0, len(gone))
			for _, g := range gone {
				ls = append(ls, lost{typ: g.Type, src: g.SourceID, at: g.CreatedAt, id: g.EventID, gapEnc: g.GapBodyEnc})
			}
			return s.gap(ctx, q, wsp, rows[0], nil, ls, "expired", now)
		})
		if err != nil {
			return err
		}
		total += n
		if n > 0 {
			s.hub.wake(wsp, core.SubscriptionID(id))
		}
		return nil
	})
	errs := []error{expired} // what fails keeps nothing that comes after it
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		_, err := q.DeadLetterExpire(ctx, string(wsp), now)
		return err
	}); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, s.flushAcks(ctx, wsp, now))
	n, err := s.capWorkspace(ctx, wsp)
	return total + n, errors.Join(append(errs, err)...)
}

// capWorkspace drops the oldest events of the largest backlogs while the workspace's queue storage is over its cap
// (23 The queue: past it, the subscriptions with the largest backlog drop their oldest events with a gap event).
func (s *Queue) capWorkspace(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	total := 0
	for range sweepBatch {
		over, done := int64(0), false
		err := s.tx(ctx, wsp, func(q *store.Queries) error {
			b, err := q.EventWorkspaceBytes(ctx, string(wsp))
			if err != nil {
				return err
			}
			over = b - s.lim.WorkspaceQueueBytes
			done = over <= 0
			return nil
		})
		if err != nil || done {
			return total, err
		}
		dropped := 0
		var sub string
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			dropped = 0
			big, err := q.EventLargestBacklog(ctx, string(wsp))
			if err != nil || len(big) == 0 {
				return err
			}
			sub = big[0].SubscriptionID
			rows, err := q.SubGetForUpdate(ctx, string(wsp), sub)
			if err != nil || len(rows) != 1 {
				return err
			}
			st, err := q.EventStats(ctx, string(wsp), sub)
			if err != nil || st.N == 0 {
				return err
			}
			// Drop the bytes over the cap, and at least a tenth of the backlog, so the loop ends quickly.
			k := max(int64(st.N)/10, 1)
			if st.Bytes > 0 {
				k = max(k, int64(st.N)*min(over, st.Bytes)/st.Bytes+1)
			}
			gone, err := q.EventDropOldest(ctx, string(wsp), sub, int32(min(k, int64(st.N)))) //nolint:gosec // bounded
			if err != nil {
				return err
			}
			dropped = len(gone)
			ls := make([]lost, 0, len(gone))
			for _, g := range gone {
				ls = append(ls, lost{typ: g.Type, src: g.SourceID, at: g.CreatedAt, size: int64(g.BodyBytes),
					id: g.EventID, gapEnc: g.GapBodyEnc})
			}
			return s.gap(ctx, q, wsp, rows[0], nil, ls, "workspace_storage", s.now())
		})
		if err != nil {
			return total, err
		}
		if dropped == 0 {
			return total, nil
		}
		total += dropped
		s.hub.wake(wsp, core.SubscriptionID(sub))
	}
	return total, nil
}
