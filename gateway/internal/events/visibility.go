package events

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// VisibilityFreshFor bounds a successful membership check's age when extending a broker's source lease. A stalled round
// cannot carry authority beyond the source's lifetime plus this bound; no failed lookup pauses a watch.
const VisibilityFreshFor = min(EnforceInterval, SourceLifetime/2)

type visibilityPair struct {
	Root       string `json:"root"`
	Connection string `json:"connection_id"`
}

type visibilityResult struct {
	at      time.Time
	visible bool
	err     error
}

// sourceVisibility belongs to one Sync or Renew, never to the process: a restart or another gateway checks for itself.
// Successful answers are shared only while fresh; a failed pair is left for the next pass, however long this one takes.
type sourceVisibility struct {
	pairs map[visibilityPair]visibilityResult
	errs  []error
}

func (v *sourceVisibility) check(ctx context.Context, s *Sources, wsp core.WorkspaceID, r store.Source) (bool, error) {
	pair, now := visibilityPair{r.RootPrincipalID, r.ConnectionID}, s.cfg.Clock.Now()
	if was, ok := v.pairs[pair]; ok && (was.err != nil || !was.at.After(now) && now.Sub(was.at) < VisibilityFreshFor) {
		return was.visible, was.err
	}
	part, cancel := context.WithTimeout(ctx, VisibilityFreshFor)
	defer cancel()
	result := visibilityResult{at: now}
	rows, err := readVisibility(part, s.cfg.Tx, wsp, []visibilityPair{pair})
	result.err = err
	if err == nil && len(rows) == 1 {
		result.visible = rows[0].Visible
	}
	if result.err == nil && s.cfg.Clock.Now().Sub(now) >= VisibilityFreshFor {
		result.err = errors.New("source visibility check is stale")
	}
	if v.pairs == nil {
		v.pairs = map[visibilityPair]visibilityResult{}
	}
	v.pairs[pair] = result
	if result.err != nil {
		v.errs = append(v.errs, result.err)
	}
	return result.visible && result.err == nil, result.err
}

// enforceVisibility applies each completed batch before reading the next. Failed lookups are reported to the round runner,
// without undoing other pauses or inventing a refusal; source lease extensions check visibility independently.
func (s *Watches) enforceVisibility(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	after, total := "", 0
	seen := map[visibilityPair]bool{}
	var errs []error
	for {
		var page []store.WatchVisibilityPageRow
		if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			page, err = q.WatchVisibilityPage(ctx, string(wsp), after, reevalPage)
			return err
		}); err != nil {
			return total, errors.Join(append(errs, err)...)
		}
		var pairs []visibilityPair
		for _, row := range page {
			pair := visibilityPair{row.RootPrincipalID, row.ConnectionID}
			if !seen[pair] {
				seen[pair] = true
				pairs = append(pairs, pair)
			}
		}
		if len(pairs) > 0 {
			part, cancel := context.WithTimeout(ctx, VisibilityFreshFor)
			rows, err := visibilityBatch(part, s.cfg.Tx, wsp, pairs)
			cancel()
			errs = append(errs, err)
			for _, row := range rows {
				if row.Visible {
					continue
				}
				var ids []string
				err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
					ids, err = q.WatchesOfHiddenConnection(ctx, string(wsp), row.Root, row.ConnectionID)
					return err
				})
				if err == nil {
					n, pauseErr := s.pauseAll(ctx, wsp, ids, core.PauseMembership, false, func(w store.Watch) bool {
						return w.RootPrincipalID == row.Root && w.ConnectionID == row.ConnectionID
					})
					total += n
					err = pauseErr
				}
				errs = append(errs, err)
			}
		}
		if len(page) < reevalPage {
			return total, errors.Join(errs...)
		}
		after = page[len(page)-1].ID
	}
}

// A single damaged lookup must not discard the successful answers beside it. Retries split only a failed batch, within
// the same page deadline. Each attempt uses at most a fifth of the remaining budget, leaving time to split a slow pair.
func visibilityBatch(ctx context.Context, tx TxFunc, wsp core.WorkspaceID, pairs []visibilityPair) ([]store.ConnectionVisibilityRow, error) {
	budget := VisibilityFreshFor / 5
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/5)
	}
	lookup, cancel := context.WithTimeout(ctx, budget)
	rows, err := readVisibility(lookup, tx, wsp, pairs)
	cancel()
	if err == nil {
		return rows, nil
	}
	if len(pairs) == 1 || ctx.Err() != nil {
		return nil, err
	}
	mid := len(pairs) / 2
	left, lerr := visibilityBatch(ctx, tx, wsp, pairs[:mid])
	right, rerr := visibilityBatch(ctx, tx, wsp, pairs[mid:])
	return append(left, right...), errors.Join(lerr, rerr)
}

func readVisibility(ctx context.Context, tx TxFunc, wsp core.WorkspaceID, pairs []visibilityPair) ([]store.ConnectionVisibilityRow, error) {
	b, err := json.Marshal(pairs)
	if err != nil {
		return nil, err
	}
	var rows []store.ConnectionVisibilityRow
	err = tx(ctx, wsp, func(q *store.Queries) (err error) {
		rows, err = q.ConnectionVisibility(ctx, string(wsp), b)
		return err
	})
	return rows, err
}
