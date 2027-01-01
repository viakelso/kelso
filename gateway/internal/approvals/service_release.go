package approvals

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

type serviceReleaseKey struct {
	workspace core.WorkspaceID
	call      core.CallID
}
type serviceRelease struct {
	version  int64
	executor string
}

// ReleaseServiceCall hands one stopped run to recovery without ending its process lease. A failed write stays in
// this process's retry set; if the process dies instead, ordinary dead-executor recovery takes the same journal.
func (s *Service) ReleaseServiceCall(ctx context.Context, wsp core.WorkspaceID, call core.CallID, version int64, executor string) error {
	key, pending := serviceReleaseKey{wsp, call}, serviceRelease{version, executor}
	s.mu.Lock()
	if s.serviceReleases == nil {
		s.serviceReleases = map[serviceReleaseKey]serviceRelease{}
	}
	s.serviceReleases[key] = pending
	s.mu.Unlock()
	return s.releaseServiceCall(ctx, key, pending)
}

func (s *Service) releaseServiceCall(ctx context.Context, key serviceReleaseKey, pending serviceRelease) error {
	ctx, cancel := context.WithTimeout(ctx, recoverWait)
	defer cancel()
	err := s.tx(ctx, key.workspace, func(q *store.Queries) error {
		ctx = store.Join(ctx, q)
		rows, err := q.ServiceQuestionCallLock(ctx, string(key.workspace), string(key.call))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return nil
		}
		row := rows[0]
		// One journal save may have committed without its acknowledgement. A later recovery claim advances beyond
		// this range, so a delayed handoff cannot take a newer run away from an executor with the same process lease.
		if row.Status != "executing" || deref(row.Executor) != pending.executor || row.Version < pending.version || row.Version > pending.version+1 {
			return nil
		}
		saved, err := s.openServiceCall(ctx, row)
		if err != nil {
			return err
		}
		defer clear(saved.Payload)
		next := row
		next.Version++
		next.Executor = nil
		next.DropAt = s.now().Add(s.serviceRetention())
		raw, err := json.Marshal(sealedServiceCall{Payload: saved.Payload, Origin: saved.Origin})
		if err != nil {
			return err
		}
		defer clear(raw)
		sealed, wrapped, err := s.sealService(ctx, key.workspace, serviceCallAAD(next), raw, MaxServiceCallBytes)
		if err != nil {
			return err
		}
		defer clear(sealed)
		n, err := q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: row.WorkspaceID, CallID: row.CallID, Version: row.Version, FromStatus: row.Status, Status: row.Status, ActiveApproval: row.ActiveApproval, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, DropAt: next.DropAt})
		if err == nil && n != 1 {
			return errBadRecord
		}
		return err
	})
	if err == nil {
		s.mu.Lock()
		if s.serviceReleases[key] == pending {
			delete(s.serviceReleases, key)
		}
		s.mu.Unlock()
	} else {
		s.cfg.Log.Warn("service call recovery handoff could not be recorded", "workspace", key.workspace, "call", key.call)
	}
	return err
}

func (s *Service) retryServiceReleases(ctx context.Context, wsp core.WorkspaceID) {
	s.mu.Lock()
	pending := map[serviceReleaseKey]serviceRelease{}
	for key, value := range s.serviceReleases {
		if key.workspace == wsp {
			pending[key] = value
		}
	}
	s.mu.Unlock()
	for key, value := range pending {
		if ctx.Err() != nil {
			return
		}
		_ = s.releaseServiceCall(ctx, key, value)
	}
}
