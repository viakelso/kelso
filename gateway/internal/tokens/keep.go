package tokens

import (
	"cmp"
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// KeepAccess implements core.DeviceAdmin. Only the person may: an agent or an app that could keep itself would never end.
// The HTTP layer has verified the step-up of core.KeepUntilEnded.
func (s *Service) KeepAccess(ctx context.Context, p core.Principal, holder string, how core.Keep) (core.AccessEnd, error) {
	user, err := accountUser(p)
	if err != nil {
		return core.AccessEnd{}, err
	}
	var end core.AccessEnd
	err = s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		found, err := s.keepAll(ctx, q, p, user, holder, how)
		if err == nil && !found {
			return errNotFound("access")
		}
		if err != nil {
			return err
		}
		ends, err := accessEnds(ctx, q, p.Workspace, user)
		end = ends[holder]
		return err
	})
	return end, asKelso(err)
}

// keepAll keeps every living access that user gave to holder, since the lists show one end for each holder. It reports whether
// there is one.
func (s *Service) keepAll(ctx context.Context, q *store.Queries, p core.Principal, user, holder string, how core.Keep) (bool, error) {
	accesses, err := q.LockLivingAccesses(ctx, string(p.Workspace), &user, holder)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(p.Workspace), &user)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	accesses = slices.DeleteFunc(accesses, func(id string) bool { return slices.Contains(stopped, id) })
	if len(accesses) == 0 {
		return false, nil
	}
	if how != core.KeepNow {
		if err := q.LiftIdleLimit(ctx, how == core.KeepUntilEnded, string(p.Workspace), accesses); err != nil {
			return false, kelso.Wrap(problem.Internal, err, "")
		}
	}
	if err := q.UseAccesses(ctx, string(p.Workspace), accesses); err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	ends, err := accessEnds(ctx, q, p.Workspace, user)
	if err != nil {
		return false, err
	}
	return true, s.appendAudit(ctx, q, p.Workspace, "access.kept", map[string]any{"by": string(p.ID), "holder": holder,
		"accesses": accesses, "asked": keepAsked[how], "until_ended": ends[holder].Kept})
}

// keepAsked says in the audit log what the person asked for: until_ended alone is false for a prolonging and for a restriction.
var keepAsked = map[core.Keep]string{core.KeepNow: "once", core.KeepUntilEnded: "until_ended", core.KeepByDefault: "while_used"}

// keptAlready reports whether user keeps a living access of holder until they end it. A new one takes that over: the lists show
// one end for each holder, and the holder goes on with the new one.
func keptAlready(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user, holder string) (bool, error) {
	list, err := q.ListLivingAccesses(ctx, string(wsp), &user)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	kept := slices.DeleteFunc(list, func(a store.ListLivingAccessesRow) bool { return !a.IdleLifted || holderOf(a) != holder })
	if len(kept) == 0 {
		return false, nil
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(wsp), &user)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return slices.ContainsFunc(kept, func(a store.ListLivingAccessesRow) bool { return !slices.Contains(stopped, a.ID) }), nil
}

// holderOf is the app, device or agent that holds an access.
func holderOf(a store.ListLivingAccessesRow) string { return cmp.Or(a.AppID, a.PrincipalID) }

// AccessEnds implements core.DeviceAdmin.
func (s *Service) AccessEnds(ctx context.Context, wsp ids.WorkspaceID, user core.UserID) (map[string]core.AccessEnd, error) {
	var out map[string]core.AccessEnd
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		out, err = accessEnds(ctx, q, wsp, string(user))
		return err
	})
	return out, asKelso(err)
}

// accessEnds says when the accesses end that user gave, by the device, agent or app that holds them. Of several of one holder
// the one that ends last counts: until then it can work. One whose work session was closed is no access any more.
func accessEnds(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (map[string]core.AccessEnd, error) {
	list, err := q.ListLivingAccesses(ctx, string(wsp), &user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(wsp), &user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := map[string]core.AccessEnd{}
	for _, a := range list {
		if slices.Contains(stopped, a.ID) {
			continue
		}
		holder, end := holderOf(a), accessEnd(a)
		if was, ok := out[holder]; !ok || was.At != nil && (end.At == nil || end.At.After(*was.At)) {
			out[holder] = end
		}
	}
	return out, nil
}

// accessEnd says when one access ends, and whether that is near: a week before, or the last quarter of a time that is shorter
// than four weeks.
func accessEnd(a store.ListLivingAccessesRow) core.AccessEnd {
	end := core.AccessEnd{Kept: a.IdleLifted}
	if a.EndsAt == 0 {
		return end
	}
	at := time.Unix(a.EndsAt, 0).UTC()
	end.At, end.UnlessUsed = &at, a.FixedEnd == 0 || a.EndsAt < a.FixedEnd
	span := a.FixedEnd - a.GivenAt
	if end.UnlessUsed {
		span = a.IdleS
	}
	end.Soon = a.EndsAt-a.Now <= min(7*86400, span/4)
	return end
}
