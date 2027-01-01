package managed

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Connections are the accounts that a workspace's users connected (*admin.Admin). It doesn't ask whether the app may do this.
type Connections interface {
	ManagedConnections(ctx context.Context, wsp core.WorkspaceID, f core.ManagedConnectionFilter) (list []core.ManagedConnection, more bool, err error)
	ManagedConnection(ctx context.Context, wsp core.WorkspaceID, id core.ConnectionID) (core.ManagedConnection, error)
	EndManaged(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, id core.ConnectionID, now bool) (core.ManagedConnection, error)
	DestroyAgain(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, user core.UserID) error
}

// UseConnections gives w what keeps the connections, which is made after it. Without it none is listed or disconnected, and
// nobody is removed.
func (w *Workspaces) UseConnections(c Connections) { w.conns = c }

func (w *Workspaces) keepsConnections() error {
	if w.conns == nil {
		return core.CheckUnavailable(errors.New("managed: nothing keeps connections here"))
	}
	return nil
}

// ListConnections lists the workspace's connections, also those whose credential is destroyed.
func (w *Workspaces) ListConnections(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, f core.ManagedConnectionFilter) (list []core.ManagedConnection, more bool, err error) {
	if f.User != "" && !externalID.MatchString(f.User) {
		return nil, false, kelso.New(problem.InvalidInput, "user")
	}
	if err := w.keepsConnections(); err != nil {
		return nil, false, err
	}
	if _, err := w.within(ctx, by, id, notDeleted...); err != nil {
		return nil, false, err
	}
	return w.conns.ManagedConnections(ctx, id, f)
}

// Disconnect ends a connection and orders its credential destroyed, again when that was done before. Only the first order takes a
// place in the hourly limit. now: the credential doesn't wait until its drafts are deleted.
func (w *Workspaces) Disconnect(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, con core.ConnectionID, now bool) (out core.ManagedConnection, err error) {
	if err := w.keepsConnections(); err != nil {
		return out, err
	}
	if _, err := w.within(ctx, by, id, notDeleted...); err != nil {
		return out, err
	}
	c, err := w.conns.ManagedConnection(ctx, id, con)
	if err != nil {
		return out, err
	}
	if !c.Ordered && !c.Beyond {
		if err := w.r.CountDestruction(ctx, by.App, id); err != nil {
			return out, err
		}
	}
	// As for RemoveUser: the other side can't see the app and its key.
	if _, err := w.within(ctx, by, id, notDeleted...); err != nil {
		return out, err
	}
	out, err = w.conns.EndManaged(ctx, id, by, con, now)
	return out, w.deleting(ctx, by, id, err)
}
