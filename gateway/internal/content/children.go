package content

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// HandedEvents decorates the token service's child sessions (core.ChildSessions): after inner mints a child
// session, it records the events the child was handed in kelso_taint_from, in the same transaction, so that
// session may later ask for the values withheld from those events: they
// are bound to the session that received the event, or an agent's child session that named it. inner has already
// checked that every reference was delivered to the minting chain (TaintTracker.TaintOf). Item references (itm_…)
// name no event and are not recorded. A nil inner is returned as is.
func HandedEvents(inner core.ChildSessions) core.ChildSessions {
	if inner == nil {
		return nil
	}
	return handed{inner: inner}
}

type handed struct{ inner core.ChildSessions }

// Mint implements core.ChildSessions.
func (h handed) Mint(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r core.ChildRequest) (core.WorkSession, error) {
	ws, err := h.inner.Mint(ctx, q, wsp, r)
	if err != nil {
		return ws, err
	}
	seen := map[core.Ref]bool{}
	for _, ref := range r.TaintFrom {
		if seen[ref] || ids.Check(ids.PrefixEvent, string(ref)) != nil {
			continue
		}
		seen[ref] = true
		if err := q.SessionEventInsert(ctx, string(wsp), string(ws.ID), string(ref), ws.ExpiresAt); err != nil {
			return core.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
	}
	return ws, nil
}
