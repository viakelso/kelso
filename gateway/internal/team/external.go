package team

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// The users of a managed workspace (37 API), known by the app's own name for them. Whether the app may do this is checked by
// the caller, package managed.

// AddExternal adds a user, or answers the one who is there. A removed one never comes back: the same name makes a new user.
func (s *Service) AddExternal(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, external string) (out core.ExternalUser, created bool, err error) {
	add := func() error {
		return s.tx(ctx, wsp, func(q *store.Queries) error {
			out, err = externalUser(ctx, q, wsp, external)
			if err == nil && out.Removed == nil || err != nil && !store.IsNotFound(err) {
				return err
			}
			id, err := s.insertUser(ctx, q, wsp, newUser{external: &external, roles: []string{store.RoleMember}})
			if err != nil {
				return err
			}
			f := appFields(by)
			f["user"], f["roles"], f["managed"] = string(id), []string{store.RoleMember}, true
			if err := s.audit(ctx, q, core.Principal{Workspace: wsp}, core.AuditAdmin, audit.EventUserJoined, f); err != nil {
				return err
			}
			created = true
			out, err = externalUser(ctx, q, wsp, external)
			return err
		})
	}
	if err = add(); store.IsUniqueViolation(err) { // another request has just added them
		err = add()
	}
	return out, created && err == nil, internal(err)
}

// External answers the user who is there under this name, else the one removed last, else user_unknown.
func (s *Service) External(ctx context.Context, wsp core.WorkspaceID, external string) (out core.ExternalUser, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		out, err = externalUser(ctx, q, wsp, external)
		return err
	})
	if store.IsNotFound(err) {
		return out, kelso.New(problem.UserUnknown, "")
	}
	return out, internal(err)
}

// RemoveExternal runs the leave procedure for a user and answers the one it was for, whoever has the name by then. Somebody who is
// gone already stays as they are.
func (s *Service) RemoveExternal(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, u core.ExternalUser) (core.ExternalUser, error) {
	if _, err := s.leave(ctx, core.Principal{Workspace: wsp}, u.ID, leaving{removal: true, app: &by}); err != nil && kelso.CodeOf(err) != problem.NotFound {
		return core.ExternalUser{}, err
	}
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.TeamGetUser(ctx, string(wsp), string(u.ID))
		if err == nil && len(rows) != 1 {
			err = kelso.New(problem.UserUnknown, "")
		}
		if err == nil {
			u.Disabled, u.Removed = rows[0].Status == core.UserDisabled, rows[0].LeftAt
		}
		return err
	})
	return u, internal(err)
}

func externalUser(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, external string) (core.ExternalUser, error) {
	u, err := q.TeamExternalUser(ctx, string(wsp), external)
	return core.ExternalUser{ID: core.UserID(u.ID), ExternalID: external, Created: u.CreatedAt, Disabled: u.Status == core.UserDisabled, Removed: u.LeftAt}, err
}

// appFields name the managing app and its key in an entry, as package managed does in the home workspace's log.
func appFields(by core.ManagingCaller) map[string]any {
	return map[string]any{"app": string(by.App), "via": "app", "with_kid": by.Kid}
}
