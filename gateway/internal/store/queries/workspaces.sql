-- Tenancy and identity basics (11 Tables: workspaces, users, roles, role_bindings). Every query filters by workspace_id
-- explicitly; row-level security is the second line of defence (11 Workspace isolation).

-- name: CreateWorkspace :one
INSERT INTO workspaces (workspace_id, name, slug)
VALUES (@workspace_id, @name, @slug)
RETURNING *;

-- name: GetWorkspace :one
SELECT * FROM workspaces WHERE workspace_id = @workspace_id;

-- name: CreateUser :one
INSERT INTO users (workspace_id, id, handle, display_name, email)
VALUES (@workspace_id, @id, @handle, @display_name, sqlc.narg(email))
RETURNING *;

-- name: GetUser :one
SELECT * FROM users WHERE workspace_id = @workspace_id AND id = @id;

-- name: GetUserByHandle :one
SELECT * FROM users WHERE workspace_id = @workspace_id AND handle = @handle;

-- name: ListUsers :many
SELECT * FROM users WHERE workspace_id = @workspace_id ORDER BY handle;

-- name: CreateRole :one
INSERT INTO roles (workspace_id, id, name, builtin, permissions)
VALUES (@workspace_id, @id, @name, @builtin, @permissions)
RETURNING *;

-- name: GetRoleByName :one
SELECT * FROM roles WHERE workspace_id = @workspace_id AND name = @name;

-- name: ListRoles :many
SELECT * FROM roles WHERE workspace_id = @workspace_id ORDER BY name;

-- name: CreateRoleBinding :one
INSERT INTO role_bindings (workspace_id, id, user_id, role_id, scope)
VALUES (@workspace_id, @id, @user_id, @role_id, @scope)
RETURNING *;

-- name: DeleteUserRoleBindings :execrows
-- Removes every role binding of a user (taking their roles away narrows their tokens on next use). Used by tests only.
DELETE FROM role_bindings WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: ListUserRoles :many
-- The roles bound to a user, with the scope of each binding ('workspace' or 'connection:<id>').
SELECT r.name, r.builtin, r.permissions, b.scope
FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
WHERE b.workspace_id = @workspace_id AND b.user_id = @user_id
ORDER BY r.name, b.scope;

-- name: CountActiveRoleHolders :one
-- Active users holding a role workspace-wide (14 Roles: there is at least one owner).
SELECT count(DISTINCT u.id)
FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
WHERE b.workspace_id = @workspace_id AND r.name = @role_name AND b.scope = 'workspace' AND u.status = 'active';

-- name: WorkspaceSharedPersonAccounts :one
-- Whether shared connections may hold a person's token (14 Shared and personal connections). No row
-- (a workspace not set up yet) reads as false, the default.
SELECT coalesce((SELECT shared_person_accounts FROM workspaces WHERE workspace_id = @workspace_id), false)::boolean;

-- name: WorkspaceSetSharedPersonAccounts :execrows
UPDATE workspaces SET shared_person_accounts = @shared_person_accounts WHERE workspace_id = @workspace_id;

-- name: WorkspaceLimits :many
-- The workspace's limit settings (core.LimitSettings): NULL keeps the gateway's default. No row (a workspace not set
-- up yet) reads as every default.
SELECT watches_per_principal, watches_per_workspace, subscriptions_per_principal, subscriptions_per_workspace,
       pending_approvals_per_principal, joiners_per_approval
FROM workspaces WHERE workspace_id = @workspace_id;

-- name: WorkspaceLockLimits :many
-- The workspace's limit settings, its row locked until the transaction ends: a change reads, then writes them all,
-- so two admins changing different limits at once don't undo each other's.
SELECT watches_per_principal, watches_per_workspace, subscriptions_per_principal, subscriptions_per_workspace,
       pending_approvals_per_principal, joiners_per_approval
FROM workspaces WHERE workspace_id = @workspace_id FOR UPDATE;

-- name: WorkspaceSetLimits :execrows
UPDATE workspaces SET watches_per_principal = sqlc.narg(watches_per_principal),
    watches_per_workspace = sqlc.narg(watches_per_workspace),
    subscriptions_per_principal = sqlc.narg(subscriptions_per_principal),
    subscriptions_per_workspace = sqlc.narg(subscriptions_per_workspace),
    pending_approvals_per_principal = sqlc.narg(pending_approvals_per_principal),
    joiners_per_approval = sqlc.narg(joiners_per_approval)
WHERE workspace_id = @workspace_id;

-- name: GetManagedSide :one
-- The workspace side of the live check without a token (37): the database's history, and the app that runs the workspace
-- ('' for none).
SELECT kelso_history()::text AS history,
       coalesce((SELECT m.app_id FROM workspace_manager m WHERE m.workspace_id = @workspace_id), '')::text AS manager;

-- name: InsertWorkspaceManager :exec
INSERT INTO workspace_manager (workspace_id, app_id) VALUES (@workspace_id, @app_id);

-- name: FollowManagedPolicy :execrows
-- The workspace's policy follows the app's choice @policy_seq from this transaction on. None when it follows a later one.
UPDATE workspace_manager SET policy_seq = @policy_seq WHERE workspace_id = @workspace_id AND policy_seq <= @policy_seq;

-- name: ListInviteAndEnrolCodeIDs :many
-- By them the identity side finds the workspace's passkey ceremonies when it is deleted.
SELECT i.id FROM invites i WHERE i.workspace_id = @workspace_id
UNION ALL
SELECT e.id FROM enrol_codes e WHERE e.workspace_id = @workspace_id;
