package managed

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// People keeps the users of a workspace (*team.Service). It doesn't ask whether the app may do this.
type People interface {
	AddExternal(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, external string) (u core.ExternalUser, created bool, err error)
	External(ctx context.Context, wsp core.WorkspaceID, external string) (core.ExternalUser, error)
	RemoveExternal(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, u core.ExternalUser) (core.ExternalUser, error)
}

// within makes the live check and answers the history, when the workspace is the app's and in one of the states.
func (w *Workspaces) within(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, states ...string) (string, error) {
	return w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceForUpdate(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		if slices.Contains(states, workspaceOf(row, now).State) {
			return nil, nil
		}
		if row.State == "creating" {
			return nil, kelso.New(problem.WorkspaceCreating, "")
		}
		return nil, changeable(row, history, now)
	})
}

var notDeleted = []string{"creating", "active", StateSuspended, "deleting"}

func (w *Workspaces) keepsPeople() error {
	if w.people == nil {
		return core.CheckUnavailable(errors.New("managed: nothing keeps users here"))
	}
	return nil
}

// AddUser adds a user, or answers the one who is there under this name.
func (w *Workspaces) AddUser(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (u core.ExternalUser, created bool, err error) {
	if !externalID.MatchString(external) {
		return u, false, kelso.New(problem.InvalidInput, "external_id")
	}
	if err := w.keepsPeople(); err != nil {
		return u, false, err
	}
	if _, err := w.within(ctx, by, id, "creating", "active", StateSuspended); err != nil {
		return u, false, err
	}
	if err := w.make(ctx, id, string(by.App)); err != nil { // a creation that broke off has no place for a user yet
		return u, false, err
	}
	u, created, err = w.people.AddExternal(ctx, id, by, external)
	return u, created, w.deleting(ctx, by, id, err)
}

// deleting turns the database's refusal to write in a workspace that is being deleted into the app's: the deletion went on since the
// live check.
func (w *Workspaces) deleting(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, err error) error {
	if !store.IsDeleting(err) {
		return err
	}
	if _, now := w.within(ctx, by, id); kelso.CodeOf(now) == problem.WorkspaceDeleting || kelso.CodeOf(now) == problem.WorkspaceDeleted {
		return now
	}
	return kelso.New(problem.WorkspaceDeleting, "") // this side hasn't got it yet
}

// User answers the user who is there under this name.
func (w *Workspaces) User(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (core.ExternalUser, error) {
	u, history, err := w.user(ctx, by, id, external)
	if err == nil && u.Removed != nil {
		return core.ExternalUser{}, &kelso.Error{Code: problem.UserUnknown, History: history}
	}
	return u, err
}

// user answers also the one removed last.
func (w *Workspaces) user(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (u core.ExternalUser, history string, err error) {
	if !externalID.MatchString(external) {
		return u, "", kelso.New(problem.InvalidInput, "external_id")
	}
	if err := w.keepsPeople(); err != nil {
		return u, "", err
	}
	if history, err = w.within(ctx, by, id, notDeleted...); err != nil {
		return u, "", err
	}
	if u, err = w.people.External(ctx, id, external); kelso.CodeOf(err) == problem.UserUnknown {
		err = &kelso.Error{Code: problem.UserUnknown, History: history}
	}
	return u, history, err
}

// RemoveUser ends a user's access and what depends on them, which takes a place in the hourly limit as a deletion of the
// workspace does. When nobody is there it orders the credentials of the one removed last destroyed once more, and answers that one.
// The entry is in the workspace's own log, written with the removal.
func (w *Workspaces) RemoveUser(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (core.ExternalUser, error) {
	u, _, err := w.user(ctx, by, id, external)
	if err == nil {
		err = w.keepsConnections()
	}
	if err != nil {
		return core.ExternalUser{}, err
	}
	if u.Removed != nil {
		return u, w.deleting(ctx, by, id, w.conns.DestroyAgain(ctx, id, by, u.ID))
	}
	if err := w.r.CountDestruction(ctx, by.App, id); err != nil {
		return core.ExternalUser{}, err
	}
	// The workspace's side can't see the app and its key, so they are asked once more right before it.
	if _, err := w.within(ctx, by, id, notDeleted...); err != nil {
		return core.ExternalUser{}, err
	}
	u, err = w.people.RemoveExternal(ctx, id, by, u)
	return u, w.deleting(ctx, by, id, err)
}

// MayReadOutcome checks that the app may look up what became of a request in the workspace, also when it is suspended or in
// deletion: neither hides whether a request sent just before took effect (37 The ceiling and the stop).
func (w *Workspaces) MayReadOutcome(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (history string, err error) {
	return w.within(ctx, by, id, "active", StateSuspended, "deleting")
}
