package tokens

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// useWait is how long recording a use may hold up the request that it belongs to.
const useWait = 2 * time.Second

// Used records that p did something that counts as use of its access (05 Whose use it is; accessuse says what does). Every
// use is recorded here. It writes at most once a day for each access, and otherwise asks nothing of the database.
//
// It fails no request: one that isn't recorded now is followed by the next.
func (s *Service) Used(ctx context.Context, p core.Principal) {
	if p.CountsFor == "" || !p.UseDue {
		return
	}
	s.recordUse(ctx, p.Workspace, p.CountsFor)
}

func (s *Service) recordUse(ctx context.Context, wsp core.WorkspaceID, access core.FamilyID) {
	// What was done stays done when its caller is gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), useWait)
	defer cancel()
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		_, err := q.RecordAccessUse(ctx, string(wsp), string(access))
		return err
	}); err != nil {
		s.log.WarnContext(ctx, "last use of an access not recorded", "access", string(access), "err", err)
	}
}

// UsedByWatches records the round of the workspace's active watches as a use of the access each belongs to.
func (s *Service) UsedByWatches(ctx context.Context, wsp core.WorkspaceID) error {
	var due []string
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		due, err = q.AccessesOfActiveWatches(ctx, string(wsp))
		return err
	}); err != nil {
		return err
	}
	for _, id := range due {
		s.recordUse(ctx, wsp, core.FamilyID(id))
	}
	return nil
}
