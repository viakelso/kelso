package tokens

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// KeepAccess implements core.DeviceAdmin. Only the person may: an agent or an app that could keep itself would never end.
// The HTTP layer has verified the step-up of core.KeepUntilEnded and core.KeepWithoutChosenEnd.
func (s *Service) KeepAccess(ctx context.Context, p core.Principal, holder string, how core.Keep) (core.AccessEnd, error) {
	user, err := accountUser(p)
	if err != nil {
		return core.AccessEnd{}, err
	}
	if how == core.KeepWithoutChosenEnd && ids.Check(ids.PrefixAgent, holder) != nil {
		return core.AccessEnd{}, errNotFound("access")
	}
	if user, err = s.giverOf(ctx, p, user, holder); err != nil {
		return core.AccessEnd{}, err
	}
	var end core.AccessEnd
	kept := map[string]bool{} // the refresh tokens whose locators have no end any more
	for range keepRounds {
		err = s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
			found, err := s.keepAll(ctx, q, p, user, holder, how, kept)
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
		if store.IsDeadlock(err) {
			continue
		}
		var behind *locatorsBehind
		if !errors.As(err, &behind) {
			return end, asKelso(err)
		}
		for _, id := range behind.tokens {
			if err := s.locators.KeepLocator(ctx, store.LocatorRefreshToken, id, p.Workspace); err != nil {
				return core.AccessEnd{}, asKelso(err)
			}
			kept[id] = true
		}
	}
	return core.AccessEnd{}, kelso.New(problem.Conflict, "the agent renews its login at this moment; try again")
}

// keepRounds is how often KeepAccess begins again, because the holder renewed a login meanwhile, before it gives up.
const keepRounds = 5

// locatorsBehind takes a longer end back: a refresh token's locator ends with the token (locatorEnd), and those of tokens would go
// first. Locators are on the identity side, which no transaction here waits for, so they are kept between two rounds.
type locatorsBehind struct{ tokens []string }

func (*locatorsBehind) Error() string { return "tokens: locators have to be kept first" }

// locatorsKept fails with locatorsBehind unless kept has every refresh token that holder goes on with. The caller has changed the end
// and so locked the families: a renewal at the same time is either among them, or reads the new end (FamilyRenewed).
func (s *Service) locatorsKept(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user, holder string, kept map[string]bool) error {
	if s.locators == nil {
		return nil
	}
	tokens, err := q.ListUnusedRefreshTokens(ctx, string(wsp), &user, holder)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if tokens = slices.DeleteFunc(tokens, func(id string) bool { return kept[id] }); len(tokens) > 0 {
		return &locatorsBehind{tokens}
	}
	return nil
}

// keepAll keeps every living access that user gave to holder, since the lists show one end for each holder. It reports whether
// there is one. kept are the refresh tokens whose locators were kept, for core.KeepWithoutChosenEnd.
func (s *Service) keepAll(ctx context.Context, q *store.Queries, p core.Principal, user, holder string, how core.Keep,
	kept map[string]bool) (bool, error) {
	accesses, err := q.LockLivingAccesses(ctx, string(p.Workspace), &user, holder)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(p.Workspace), []string{user})
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	accesses = slices.DeleteFunc(accesses, func(id string) bool { return slices.Contains(stopped, id) })
	if len(accesses) == 0 {
		return false, nil
	}
	switch how {
	case core.KeepWithoutChosenEnd:
		until, err := keptAlready(ctx, q, p.Workspace, user, holder) // as a new login without an end takes it over
		if err != nil {
			return false, err
		}
		if n, err := q.LiftChosenEnd(ctx, string(p.Workspace), accesses); err != nil {
			return false, kelso.Wrap(problem.Internal, err, "")
		} else if n == 0 {
			return false, nil
		}
		if err := s.locatorsKept(ctx, q, p.Workspace, user, holder, kept); err != nil {
			return false, err
		}
		if until {
			if err := q.LiftIdleLimit(ctx, true, string(p.Workspace), accesses); err != nil {
				return false, kelso.Wrap(problem.Internal, err, "")
			}
		}
	case core.KeepUntilEnded, core.KeepByDefault:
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
var keepAsked = map[core.Keep]string{core.KeepNow: "once", core.KeepUntilEnded: "until_ended", core.KeepByDefault: "while_used",
	core.KeepWithoutChosenEnd: "without_chosen_end"}

// keptAlready reports whether user keeps a living access of holder until they end it. A new one takes that over: the lists show
// one end for each holder, and the holder goes on with the new one.
func keptAlready(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user, holder string) (bool, error) {
	list, err := q.ListLivingAccesses(ctx, string(wsp), []string{user})
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	kept := slices.DeleteFunc(list, func(a store.ListLivingAccessesRow) bool { return !a.IdleLifted || holderOf(a) != holder })
	if len(kept) == 0 {
		return false, nil
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(wsp), []string{user})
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

// EndingSoon implements core.DeviceAdmin.
func (s *Service) EndingSoon(ctx context.Context, p core.Principal) ([]core.EndingAccess, error) {
	if !isPerson(p) {
		return nil, nil
	}
	ends, err := s.NearEnds(ctx, p.Workspace, core.UserID(p.Root()))
	if len(ends) == 0 || err != nil {
		return nil, err
	}
	out := make([]core.EndingAccess, len(ends))
	for i, e := range ends {
		out[i] = e.EndingAccess
	}
	return out, nil
}

// isPerson reports whether p is the person themselves, on the web or on a device of theirs. An app acts as the user who
// connected it, so its kind alone looks like the person.
func isPerson(p core.Principal) bool {
	return p.App == "" && (p.Kind == ids.KindUser || p.Kind == ids.KindDevice)
}

// OwnAccess implements core.DeviceAdmin.
func (s *Service) OwnAccess(ctx context.Context, p core.Principal) (*core.AccessEnd, error) {
	if p.Access == "" {
		return nil, nil
	}
	var out *core.AccessEnd
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		user := string(p.Root())
		a, err := q.GetLivingAccess(ctx, store.GetLivingAccessParams{WorkspaceID: string(p.Workspace), ID: string(p.Access),
			RootPrincipalID: &user, PrincipalID: string(p.ID), AppID: p.App})
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		end := accessEnd(store.ListLivingAccessesRow(a))
		out = &end
		return nil
	})
	return out, asKelso(err)
}

// alreadyTold reports whether an end is the one that its person was told of, both in seconds since 1970. After a pause that no round
// has counted yet, which takes about an hour, an end gets later with the clock, and each look would else find a new one. Nothing like
// that makes an end earlier, so an earlier one is news; the minute is for rounding. Another time without use of the workspace is news
// too, and so is none in its place: the person was told how often to use the access, and that isn't enough any more or not needed.
func alreadyTold(a store.ListLivingAccessesRow, end core.AccessEnd) bool {
	return a.ToldEnd != 0 && int64(end.WorkspaceIdle()/time.Second) == a.ToldIdleS && a.EndsAt >= a.ToldEnd-60 && a.EndsAt <= a.ToldEnd+2*3600
}

// watchedBy are the roots whose accesses user hears about: their own, and for an owner or admin those of the agents of the workspace,
// which have no person of their own. names are the names of those agents.
func watchedBy(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (roots []string, names map[string]string, err error) {
	roots, names = []string{user}, map[string]string{}
	agents, err := q.ListWorkspaceAgents(ctx, string(wsp))
	if err != nil {
		return nil, nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(agents) == 0 {
		return roots, names, nil
	}
	_, scopes, err := userBound(ctx, q, wsp, user)
	if err != nil {
		return nil, nil, err
	}
	if slices.ContainsFunc(workspaceAgentRights, func(s string) bool { return !slices.Contains(scopes, s) }) {
		return roots, names, nil
	}
	for _, a := range agents {
		roots = append(roots, a.ID)
		names[a.ID] = a.Name
	}
	return roots, names, nil
}

// giverOf is the root of holder's accesses for a person who looks after them: an agent of the workspace itself, which an owner or
// admin looks after, and for every other holder the person, user.
func (s *Service) giverOf(ctx context.Context, p core.Principal, user, holder string) (string, error) {
	if ids.Check(ids.PrefixAgent, holder) != nil || mayRunAgents(p) != nil {
		return user, nil
	}
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := workspaceAgentOf(ctx, q, p, core.AgentID(holder)); err != nil {
			if kelso.CodeOf(err) == problem.NotFound {
				return nil
			}
			return err
		}
		user = holder
		return nil
	})
	return user, asKelso(err)
}

// NearEnds lists the accesses that user gave, and for an owner or admin those of the agents of the workspace, whose end is near, the
// nearest first (notify.Accesses).
func (s *Service) NearEnds(ctx context.Context, wsp ids.WorkspaceID, user core.UserID) ([]core.NearEnd, error) {
	var out []core.NearEnd
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		roots, ofWorkspace, err := watchedBy(ctx, q, wsp, string(user))
		if err != nil {
			return err
		}
		living, err := livingAccesses(ctx, q, wsp, roots...)
		if err != nil {
			return err
		}
		maps.DeleteFunc(living, func(_ string, a livingAccess) bool { return !a.end.Soon })
		if len(living) == 0 {
			return nil
		}
		names, err := holderNames(ctx, q, wsp, string(user))
		if err != nil {
			return err
		}
		told := map[string]store.AgentEndsToldRow{}
		if len(ofWorkspace) > 0 {
			rows, err := q.AgentEndsTold(ctx, string(wsp), string(user))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			for _, r := range rows {
				told[r.FamilyID] = r
			}
		}
		for holder, a := range living {
			name, of := ofWorkspace[holder]
			if of { // each owner and admin is told, so what one of them was told of is their own
				t := told[a.row.ID]
				a.row.ToldEnd, a.row.ToldIdleS, a.row.ToldCount = t.ToldEnd, t.ToldIdleS, t.ToldCount
			} else {
				name = names[holder]
			}
			out = append(out, core.NearEnd{EndingAccess: core.EndingAccess{Holder: holder, Name: name, End: a.end, OfWorkspace: of},
				Family: core.FamilyID(a.row.ID), Told: alreadyTold(a.row, a.end), Notice: int(a.row.ToldCount)})
		}
		return nil
	})
	slices.SortFunc(out, func(a, b core.NearEnd) int {
		return cmp.Or(a.End.At.Compare(*b.End.At), cmp.Compare(a.Holder, b.Holder))
	})
	return out, asKelso(err)
}

// ToldEnds records that user was told of ends (notify.Accesses).
func (s *Service) ToldEnds(ctx context.Context, wsp ids.WorkspaceID, user core.UserID, ends []core.NearEnd) error {
	// In the order in which whatever else changes several accesses locks them (RevokeTokenFamilyTree).
	ends = slices.SortedFunc(slices.Values(ends), func(a, b core.NearEnd) int { return cmp.Compare(a.Family, b.Family) })
	return asKelso(s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		for _, e := range ends {
			at, idle := e.End.At.Unix(), orNull(int32(e.End.WorkspaceIdle()/time.Second)) //nolint:gosec // G115: read from an integer column, so it fits
			var err error
			if e.OfWorkspace {
				err = q.TellAgentEnd(ctx, store.TellAgentEndParams{WorkspaceID: string(wsp), FamilyID: string(e.Family), UserID: string(user), EndsAt: at, IdleS: idle})
			} else {
				err = q.ToldAccessEnd(ctx, at, idle, string(wsp), string(e.Family))
			}
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		return nil
	}))
}

// Ended implements core.DeviceAdmin.
func (s *Service) Ended(ctx context.Context, p core.Principal) ([]core.EndedAccess, error) {
	if !isPerson(p) {
		return nil, nil
	}
	user := string(p.Root())
	var out []core.EndedAccess
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		roots, ofWorkspace, err := watchedBy(ctx, q, p.Workspace, user)
		if err != nil {
			return err
		}
		rows, err := q.ListEndedUnseen(ctx, string(p.Workspace), roots)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		var holders []string
		for _, r := range rows {
			holder := cmp.Or(r.AppID, r.PrincipalID)
			if slices.Contains(holders, holder) {
				continue
			}
			holders = append(holders, holder)
			_, of := ofWorkspace[holder]
			out = append(out, core.EndedAccess{Holder: holder, OfWorkspace: of, At: r.RevokedAt.UTC(), Reason: problem.Code(deref(r.RevokedReason))})
		}
		if len(out) == 0 {
			return nil
		}
		// A device whose access ended is signed out, so holderNames doesn't have it.
		names, err := q.NotifyNames(ctx, string(p.Workspace), holders)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, n := range names {
			out[slices.Index(holders, n.ID)].Name = n.Name
		}
		return nil
	})
	return out, asKelso(err)
}

// EndSeen implements core.DeviceAdmin. An unknown holder changes nothing. Of an agent of the workspace one owner or admin sees it for all.
func (s *Service) EndSeen(ctx context.Context, p core.Principal, holder string) error {
	user, err := accountUser(p)
	if err != nil {
		return err
	}
	if user, err = s.giverOf(ctx, p, user, holder); err != nil {
		return err
	}
	return asKelso(s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if err := q.SeeEndedAccesses(ctx, string(p.Workspace), &user, holder); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return nil
	}))
}

// holderNames are the names of a user's devices, agents and apps.
func holderNames(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (map[string]string, error) {
	devices, err := q.ListUserDevices(ctx, string(wsp), user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	agents, err := q.ListUserAgents(ctx, string(wsp), user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	apps, err := q.AppListUserConsents(ctx, string(wsp), user)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	names := map[string]string{}
	for _, d := range devices {
		names[d.ID] = d.Name
	}
	for _, a := range agents {
		names[a.ID] = a.Name
	}
	for _, a := range apps {
		names[a.AppID] = a.Name
	}
	return names, nil
}

// accessEnds says when the accesses end that user gave, by the device, agent or app that holds them.
func accessEnds(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (map[string]core.AccessEnd, error) {
	living, err := livingAccesses(ctx, q, wsp, user)
	out := map[string]core.AccessEnd{}
	for holder, a := range living {
		out[holder] = a.end
	}
	return out, err
}

type livingAccess struct {
	row store.ListLivingAccessesRow
	end core.AccessEnd
}

// livingAccesses are the accesses that roots gave, by the device, agent or app that holds them. Of several of one holder the one
// that ends last counts: until then it can work. One whose work session was closed is no access any more.
func livingAccesses(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, roots ...string) (map[string]livingAccess, error) {
	list, err := q.ListLivingAccesses(ctx, string(wsp), roots)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	stopped, err := q.ListStoppedFamilies(ctx, string(wsp), roots)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := map[string]livingAccess{}
	for _, a := range list {
		if slices.Contains(stopped, a.ID) {
			continue
		}
		holder, end := holderOf(a), accessEnd(a)
		if was, ok := out[holder]; !ok || was.end.At != nil && (end.At == nil || end.At.After(*was.end.At)) {
			out[holder] = livingAccess{a, end}
		}
	}
	return out, nil
}

// accessEnd says when one access ends, and whether that is near: a week before, or the last quarter of a time that is shorter
// than four weeks. A chosen end of less than a day is never near.
func accessEnd(a store.ListLivingAccessesRow) core.AccessEnd {
	end := core.AccessEnd{Kept: a.IdleLifted, Chosen: a.ChosenEnd != 0 && ids.Check(ids.PrefixAgent, a.PrincipalID) == nil}
	if a.EndsAt == 0 {
		return end
	}
	at := time.Unix(a.EndsAt, 0).UTC()
	end.LimitedBy = core.LimitedBy(a.EndedBy)
	end.At, end.UnlessUsed = &at, a.FixedEnd == 0 || a.EndsAt < a.FixedEnd
	span := a.FixedEnd - a.GivenAt
	if end.UnlessUsed {
		span, end.IdleLimit = a.IdleS, time.Duration(a.IdleS)*time.Second
	}
	// An end that its person chose for a job of a few hours is no news to them. Every other end is a day away or more, and a
	// chosen one is counted by another clock than the start, so a day has a minute of play.
	end.Soon = a.EndsAt-a.Now <= min(7*86400, span/4) && (end.UnlessUsed || span >= 86400-60)
	// An access that goes on only for the notice of a stricter limit of the workspace (HoldAccessesOff) is told at once, however
	// short the limit, until a use since then shows that it goes on.
	end.Soon = end.Soon || end.LimitedBy == core.LimitedByWorkspace && a.HeldSince != 0 && a.EndsAt == a.NotBefore &&
		(!end.UnlessUsed || a.LastUsed <= a.HeldSince)
	return end
}
