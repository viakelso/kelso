package managed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Audit events of suspensions by an app or the operator, in the home workspace's log. Deletions and restores are in the events
// of package removal, which are written with the order itself and name an app's key too.
const (
	EventSuspended = "managed_workspace.suspended" // app, workspace; with_kid, or via=host for the operator
	EventResumed   = "managed_workspace.resumed"   // as above
	// EventUsersLimit is written before the limit changes: app, workspace, from, to (0: the default), via=host.
	EventUsersLimit = "managed_workspace.users_limit_changed"
	// EventWorkCleared is written before a user's work is cleared: app, workspace, user, shared, via=host.
	EventWorkCleared = "managed_workspace.work_cleared"
)

// Removals deletes workspaces and takes that back (*removal.Remover). It asks again whether the app may order that, in the
// transaction that records the order: what is checked here can have changed by then.
type Removals interface {
	Begin(ctx context.Context, o removal.Order) error
	Restore(ctx context.Context, wsp core.WorkspaceID, by, kid string) error
}

// Suspend ends the use of an active workspace from the next live check on. What waits there is cleaned up by the jobs, which
// notice the change; the check refuses it before.
func (w *Workspaces) Suspend(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (Workspace, string, error) {
	return w.turn(ctx, by, id, EventSuspended, func(row identitydb.ManagedWorkspace) (bool, error) { return !row.SuspendedByApp, nil },
		func(q *identitydb.Queries, now time.Time) (identitydb.ManagedWorkspace, error) {
			return q.SuspendManagedByApp(ctx, now, string(id))
		})
}

// Resume lifts the app's own suspension, but not while the operator's stands.
func (w *Workspaces) Resume(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (Workspace, string, error) {
	return w.turn(ctx, by, id, EventResumed, func(row identitydb.ManagedWorkspace) (bool, error) {
		if row.SuspendedByOperator {
			return false, kelso.New(problem.WorkspaceSuspended, "by_operator")
		}
		return row.SuspendedByApp, nil
	}, func(q *identitydb.Queries, now time.Time) (identitydb.ManagedWorkspace, error) {
		return q.ResumeManagedByApp(ctx, now, string(id))
	})
}

// turn changes a workspace that is active or suspended, when needed says that there is something to change.
func (w *Workspaces) turn(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, event string,
	needed func(identitydb.ManagedWorkspace) (bool, error),
	change func(q *identitydb.Queries, now time.Time) (identitydb.ManagedWorkspace, error)) (out Workspace, history string, err error) {
	history, err = w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceForUpdate(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		if err := changeable(row, history, now); err != nil {
			return nil, err
		}
		if row.State == "creating" {
			return nil, kelso.New(problem.WorkspaceCreating, "")
		}
		do, err := needed(row)
		if err != nil {
			return nil, err
		}
		var e *core.AuditEntry
		if do {
			if row, err = change(q, now); err != nil {
				return nil, err
			}
			e = entry(event, by, id, map[string]any{})
		}
		out = workspaceOf(row, now)
		return e, nil
	})
	return out, history, err
}

// Delete begins the deletion of a workspace, or with noGrace ends the grace period of the one that runs. Everything else
// changes nothing and is answered as it is: it takes no place in the hourly limit, and the deletion's own job carries on.
func (w *Workspaces) Delete(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, noGrace bool) (is Workspace, history string, err error) {
	history, err = w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceForUpdate(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		if noGrace {
			if a, err := q.GetManagingApp(ctx, string(by.App)); err != nil {
				return nil, err
			} else if !a.WithoutGrace {
				return nil, kelso.New(problem.CeilingDenied, "grace")
			}
		}
		is = workspaceOf(row, now)
		if noGrace && is.DeletedBy == "by_operator" && is.RestorableUntil != nil { // only the operator ends that time
			return nil, changeable(row, history, now)
		}
		return nil, removed(ctx, q, &is)
	})
	if err != nil {
		return Workspace{}, "", err
	}
	running := is.State == "deleting"
	if is.State == "deleted" || running && (!noGrace || is.RestorableUntil == nil) {
		return is, history, nil
	}
	if err := w.r.CountDestruction(ctx, by.App, id); err != nil {
		return Workspace{}, "", err
	}
	if !running { // a deletion closes both sides, so a creation that broke off is finished first
		if err := w.make(ctx, id, string(by.App)); err != nil {
			return Workspace{}, "", fmt.Errorf("managed: finishing the creation before the deletion: %w", err)
		}
	}
	err = w.removals.Begin(ctx, removal.Order{Workspace: id, By: string(by.App), Kid: by.Kid, NoGrace: noGrace})
	if err != nil && kelso.CodeOf(err) != problem.WorkspaceDeleted { // that one says that nothing is written there any more
		return Workspace{}, "", err
	}
	return w.Get(ctx, by, id)
}

// Restore takes back the app's own deletion while its grace period runs. A workspace that isn't in deletion stays as it is.
func (w *Workspaces) Restore(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (out Workspace, history string, err error) {
	history, err = w.as(ctx, by, func(q *identitydb.Queries, history string, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagedWorkspaceForUpdate(ctx, string(id), string(by.App))
		if err != nil {
			return nil, unknown(err, history)
		}
		if out = workspaceOf(row, now); out.State != "deleting" {
			if out.State == "deleted" {
				return nil, changeable(row, history, now)
			}
			return nil, nil
		}
		if out.DeletedBy != "by_app" || out.RestorableUntil == nil {
			return nil, changeable(row, history, now)
		}
		return nil, nil
	})
	if err != nil || out.State != "deleting" {
		return out, history, err
	}
	// Conflict: another request has just taken it back.
	if err := w.removals.Restore(ctx, id, string(by.App), by.Kid); err != nil && kelso.CodeOf(err) != problem.Conflict {
		return Workspace{}, "", err
	}
	if out, history, err = w.Get(ctx, by, id); err != nil {
		return out, history, err
	}
	if out.State == "deleting" { // restored, and the job goes on with what failed: an answer now would say the opposite
		return Workspace{}, "", core.CheckUnavailable(errors.New("managed: the restore isn't finished yet"))
	}
	return out, history, nil
}

// removed adds to those of list that are in deletion or deleted what the record of the deletion says so far.
func removed(ctx context.Context, q *identitydb.Queries, list ...*Workspace) error {
	at := map[string]*Workspace{}
	for _, w := range list {
		if w.State == "deleting" || w.State == "deleted" {
			at[string(w.ID)] = w
		}
	}
	if len(at) == 0 {
		return nil
	}
	rows, err := q.ManagedRemovals(ctx, slices.Collect(maps.Keys(at)))
	if err != nil {
		return err
	}
	for _, r := range rows {
		w := at[r.WorkspaceID]
		if w.State == "deleted" {
			w.RowsRemoved, w.LogStays = r.RowsRemovedAt, r.LogAfter
		}
		if r.Credentials != nil {
			w.Credentials, w.CredentialsGone = *r.Credentials, r.CredentialsDestroyedAt
		}
		if r.Credentials != nil && r.ServiceAccess != nil {
			if err := json.Unmarshal(r.ServiceAccess, &w.ServiceAccess); err != nil {
				return fmt.Errorf("the service access record of %s: %w", w.ID, err)
			}
		}
		if r.ScheduledLeft != nil {
			w.Scheduled.Count = int(*r.ScheduledLeft)
			if err := json.Unmarshal(r.ScheduledItems, &w.Scheduled.Items); err != nil {
				return fmt.Errorf("the record of the deletion of %s: %w", w.ID, err)
			}
		}
	}
	return nil
}
