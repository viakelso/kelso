package managed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// byOperator is who an operator's deletion names. It is no app's id, so what they order only they take back.
const byOperator = "operator"

// Operator is what whoever runs the gateway does with every app's workspaces, also with those of a stopped app. Host access
// is the root of trust, so nothing here asks who calls. No route may reach it.
type Operator struct{ w *Workspaces }

// Operator returns the operator's side of w.
func (w *Workspaces) Operator() Operator { return Operator{w} }

// List answers the workspaces of an app, or of every app when app is empty, by app and age; state narrows it.
func (o Operator) List(ctx context.Context, app core.AppID, state string) (out []Workspace, err error) {
	apps := []App{{ID: app}}
	if app == "" {
		if apps, err = o.w.r.List(ctx); err != nil {
			return nil, err
		}
	}
	for _, a := range apps {
		for after := ""; ; {
			var page []Workspace
			if err := o.w.r.tx(ctx, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
				rows, err := q.ListManagedWorkspaces(ctx, identitydb.ListManagedWorkspacesParams{AppID: string(a.ID), State: state, After: after, Lim: maxWorkspacePage})
				if err != nil {
					return nil, err
				}
				at := make([]*Workspace, len(rows))
				page = make([]Workspace, len(rows))
				for i, r := range rows {
					page[i] = workspaceOf(r, now)
					at[i] = &page[i]
				}
				return nil, storesOf(ctx, q, at...)
			}); err != nil {
				return nil, err
			}
			if out = append(out, page...); len(page) < maxWorkspacePage {
				break
			}
			after = string(page[len(page)-1].ID)
		}
	}
	return out, nil
}

func (o Operator) row(ctx context.Context, q *identitydb.Queries, id core.WorkspaceID) (identitydb.ManagedWorkspace, error) {
	row, err := q.AnyManagedWorkspace(ctx, string(id))
	if store.IsNotFound(err) {
		err = kelso.New(problem.NotFound, "no app runs a workspace with this id")
	}
	return row, err
}

// on runs fn with the workspace's row, which nobody changes meanwhile. fn returns the row as it is afterwards.
func (o Operator) on(ctx context.Context, id core.WorkspaceID, event string,
	fn func(q *identitydb.Queries, row identitydb.ManagedWorkspace, now time.Time) (after identitydb.ManagedWorkspace, changed bool, err error)) (out Workspace, err error) {
	err = o.w.r.tx(ctx, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		row, err := o.row(ctx, q, id)
		if err != nil {
			return nil, err
		}
		row, changed, err := fn(q, row, now)
		if err != nil {
			return nil, err
		}
		out = workspaceOf(row, now)
		if err := storesOf(ctx, q, &out); err != nil {
			return nil, err
		}
		if !changed {
			return nil, removed(ctx, q, &out)
		}
		return &core.AuditEntry{Event: event, Fields: map[string]any{"app": row.AppID, "workspace": string(id)}}, nil
	})
	return out, err
}

// Get answers one workspace, in every state.
func (o Operator) Get(ctx context.Context, id core.WorkspaceID) (Workspace, error) {
	out, err := o.on(ctx, id, "", func(_ *identitydb.Queries, row identitydb.ManagedWorkspace, _ time.Time) (identitydb.ManagedWorkspace, bool, error) {
		return row, false, nil
	})
	if err != nil || out.State != "creating" || out.Store == nil || out.Store.broker == "" {
		return out, err
	}
	// Whether the broker was revoked is known in the workspace alone.
	err = o.w.st.WithWorkspace(ctx, id, func(q *store.Queries) error {
		rows, err := q.BrokerGet(ctx, string(id), string(out.Store.broker))
		out.Store.Unknown = len(rows) == 0
		out.Store.Revoked = len(rows) == 1 && rows[0].Status != "active"
		return err
	})
	return out, err
}

// Suspend ends the use of an active workspace. The app can't resume it.
func (o Operator) Suspend(ctx context.Context, id core.WorkspaceID) (Workspace, error) {
	return o.on(ctx, id, EventSuspended, func(q *identitydb.Queries, row identitydb.ManagedWorkspace, now time.Time) (identitydb.ManagedWorkspace, bool, error) {
		if err := usable(row, now); err != nil || row.SuspendedByOperator {
			return row, false, err
		}
		row, err := q.SuspendManagedByOperator(ctx, now, string(id))
		return row, true, err
	})
}

// Resume lifts the operator's suspension. The app's own stays.
func (o Operator) Resume(ctx context.Context, id core.WorkspaceID) (Workspace, error) {
	return o.on(ctx, id, EventResumed, func(q *identitydb.Queries, row identitydb.ManagedWorkspace, now time.Time) (identitydb.ManagedWorkspace, bool, error) {
		if err := usable(row, now); err != nil || !row.SuspendedByOperator {
			return row, false, err
		}
		row, err := q.ResumeManagedByOperator(ctx, now, string(id))
		return row, true, err
	})
}

// UsersLimit answers how many users a workspace may hold, 0 for the gateway's default (team.DefaultUsersPerWorkspace).
func (o Operator) UsersLimit(ctx context.Context, id core.WorkspaceID) (n int, err error) {
	err = o.w.st.WithWorkspace(ctx, id, func(q *store.Queries) error {
		row, err := q.TeamSettings(ctx, string(id))
		if store.IsNotFound(err) { // not made yet, or removed
			return nil
		}
		if err == nil && row.UsersPerWorkspace != nil {
			n = int(*row.UsersPerWorkspace)
		}
		return err
	})
	return n, err
}

// SetUsersLimit changes that number. Who is there already stays. The log says so first: a change that broke off is in it and is
// made by the repeat, so none goes unlogged.
func (o Operator) SetUsersLimit(ctx context.Context, id core.WorkspaceID, n int) (out Workspace, err error) {
	if n < 0 || n > core.MaxLimitSetting {
		return Workspace{}, kelso.New(problem.InvalidInput, fmt.Sprintf("the number of users is 1 to %d, or 0 for the default", core.MaxLimitSetting))
	}
	is, err := o.UsersLimit(ctx, id)
	if err != nil {
		return Workspace{}, err
	}
	err = o.w.r.tx(ctx, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		row, err := o.row(ctx, q, id)
		if err != nil {
			return nil, err
		}
		if out = workspaceOf(row, now); usable(row, now) != nil {
			return nil, usable(row, now)
		}
		if n == is {
			return nil, nil
		}
		return &core.AuditEntry{Event: EventUsersLimit, Fields: map[string]any{"app": row.AppID, "workspace": string(id), "from": is, "to": n}}, nil
	})
	if err != nil || n == is {
		return out, err
	}
	return out, o.w.st.WithWorkspace(ctx, id, func(q *store.Queries) error {
		var to *int32
		if n > 0 {
			v := int32(n) // #nosec G115 -- at most core.MaxLimitSetting
			to = &v
		}
		rows, err := q.TeamSetUsersLimit(ctx, to, string(id))
		if err == nil && rows != 1 {
			err = kelso.New(problem.NotFound, "the workspace is gone")
		}
		return err
	})
}

// ClearWork has do clear what a user's work has read (37 Which work session a token has), all own tokens' shared session or the keys
// whose sessions have ended. The log of the home workspace says so first, as for SetUsersLimit.
func (o Operator) ClearWork(ctx context.Context, id core.WorkspaceID, user core.UserID, shared bool, do func() error) error {
	if err := o.w.r.tx(ctx, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		row, err := o.row(ctx, q, id)
		if err == nil {
			err = usable(row, now)
		}
		if err != nil {
			return nil, err
		}
		return &core.AuditEntry{Event: EventWorkCleared, Fields: map[string]any{"app": row.AppID, "workspace": string(id), "user": string(user), "shared": shared}}, nil
	}); err != nil {
		return err
	}
	return do()
}

// usable refuses to suspend or resume what is neither active nor suspended.
func usable(row identitydb.ManagedWorkspace, now time.Time) error {
	if row.State == "creating" {
		return kelso.New(problem.WorkspaceCreating, "it isn't in use yet")
	}
	return changeable(row, "", now)
}

// Delete begins the deletion of a workspace, or makes the app's own the operator's: then the app can't take it back. It counts
// for no limit of the app.
func (o Operator) Delete(ctx context.Context, id core.WorkspaceID, noGrace bool) (Workspace, error) {
	is, err := o.Get(ctx, id)
	if err != nil || is.State == "deleted" {
		return is, err
	}
	if is.State != "deleting" {
		if err := o.w.make(ctx, id, string(is.App)); err != nil { // as Workspaces.Delete
			return Workspace{}, fmt.Errorf("managed: finishing the creation before the deletion: %w", err)
		}
	}
	err = o.w.removals.Begin(ctx, removal.Order{Workspace: id, By: byOperator, NoGrace: noGrace})
	if err != nil && kelso.CodeOf(err) != problem.WorkspaceDeleted {
		return Workspace{}, err
	}
	return o.Get(ctx, id)
}

// Restore takes back a deletion while its grace period runs, whoever ordered it.
func (o Operator) Restore(ctx context.Context, id core.WorkspaceID) (Workspace, error) {
	is, err := o.Get(ctx, id)
	if err != nil || is.State != "deleting" && is.State != "deleted" {
		return is, err
	}
	if err := o.w.removals.Restore(ctx, id, byOperator, ""); err != nil && kelso.CodeOf(err) != problem.Conflict {
		return Workspace{}, err
	}
	if is, err = o.Get(ctx, id); err == nil && is.State == "deleting" {
		return Workspace{}, core.CheckUnavailable(errors.New("managed: the restore isn't finished yet"))
	}
	return is, err
}
