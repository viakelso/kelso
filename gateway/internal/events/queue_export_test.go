package events

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// LongPolls counts the long-polls that hold a slot of p's owner.
func (s *Queue) LongPolls(p core.Principal) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.polls[core.OwnerOf(p)]
}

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

// AccessEnded is what the listener does when the access of who (a token family, web session or user) ended.
func (s *Queue) AccessEnded(wsp core.WorkspaceID, who core.PrincipalID) {
	s.hub.wake(wsp, core.SubscriptionID(who))
}

// ReadExpired sets how many subscriptions with expired events a sweep reads at once.
func (s *Queue) ReadExpired(n int32) { s.page = n }
