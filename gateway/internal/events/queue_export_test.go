package events

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// CursorAt makes a valid cursor of sub at pos whether or not pos was delivered (tests of the "beyond delivered"
// check).
func (s *Queue) CursorAt(ctx context.Context, wsp core.WorkspaceID, sub core.SubscriptionID, pos uint64) (string, error) {
	var cur string
	err := s.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		ck, err := s.cursorKeysFor(ctx, q, wsp, sub)
		if err != nil {
			return err
		}
		defer ck.clear()
		cur = ck.format(pos, 0)
		return nil
	})
	return cur, err
}
