package tokens

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// useWait is how long recording a use may hold up the request that it belongs to.
const useWait = 2 * time.Second

// Used records that p did something that counts as use of its access (05 Whose use it is; accessuse says what does). Every
// use is recorded here. It writes at most once a day for each access, or thirty times in an idle limit of less than 30 days,
// and otherwise asks nothing of the database.
//
// It fails no request: a use that can't be recorded now is kept for RecordUses. It may have been the access's last for long.
func (s *Service) Used(ctx context.Context, p core.Principal) {
	if p.CountsFor == "" || !p.UseDue {
		return
	}
	// What was done stays done when its caller is gone.
	ctx = context.WithoutCancel(ctx)
	if err := s.recordUse(ctx, p.Workspace, p.CountsFor); err != nil {
		s.missed.add(p.Workspace, p.CountsFor)
		s.log.WarnContext(ctx, "last use of an access not recorded, kelso tries again", "access", string(p.CountsFor), "err", err)
	}
}

func (s *Service) recordUse(ctx context.Context, wsp core.WorkspaceID, access core.FamilyID) error {
	ctx, cancel := context.WithTimeout(ctx, useWait)
	defer cancel()
	return s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		_, err := q.RecordAccessUse(ctx, string(wsp), string(access))
		return err
	})
}

// RecordUses records the round of the workspace's active watches as a use of the access each belongs to, and what Used
// couldn't record.
func (s *Service) RecordUses(ctx context.Context, wsp core.WorkspaceID) error {
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return q.RecordUseByWatches(ctx, string(wsp))
	}); err != nil {
		return err
	}
	var failed error
	for _, access := range s.missed.of(wsp) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.recordUse(ctx, wsp, access); err != nil {
			failed = err
			continue
		}
		s.missed.remove(wsp, access)
	}
	return failed
}

// missedUses are the accesses whose use couldn't be recorded. They are in memory only: when the gateway ends before the
// database is back they are lost, and the access's next use makes up for it.
type missedUses struct {
	mu sync.Mutex
	m  map[core.WorkspaceID]map[core.FamilyID]bool
}

func (u *missedUses) add(wsp core.WorkspaceID, access core.FamilyID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[core.WorkspaceID]map[core.FamilyID]bool{}
	}
	if u.m[wsp] == nil {
		u.m[wsp] = map[core.FamilyID]bool{}
	}
	u.m[wsp][access] = true
}

func (u *missedUses) of(wsp core.WorkspaceID) []core.FamilyID {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Collect(maps.Keys(u.m[wsp]))
}

func (u *missedUses) remove(wsp core.WorkspaceID, access core.FamilyID) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if delete(u.m[wsp], access); len(u.m[wsp]) == 0 {
		delete(u.m, wsp)
	}
}
