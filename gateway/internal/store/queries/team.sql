-- Team core, workspace side (14 Members and connections, 29 Membership, Invitations): users and their roles, the
-- last-owner lock, invites, owner offers and the team's settings. Every query filters by workspace_id explicitly;
-- row-level security is the second line of defence.

-- name: TeamSettings :one
-- The team's settings; NULL keeps the gateway's default (team.Settings).
SELECT invite_ttl_s, users_per_workspace FROM workspaces WHERE workspace_id = @workspace_id;

-- name: TeamSetUsersLimit :execrows
-- How many users the workspace may hold; NULL is the gateway's default.
UPDATE workspaces SET users_per_workspace = sqlc.narg(users_per_workspace) WHERE workspace_id = @workspace_id;

-- name: TeamWorkspaceOffer :one
-- What an invite's page shows of the workspace: its name, and whether joining needs the workspace's provider (the
-- confirmation method is upstream, ADR-0027).
SELECT name, coalesce(settings->'confirmations'->>'method', 'per_person')::text AS confirm_method
FROM workspaces WHERE workspace_id = @workspace_id;

-- name: TeamListUsers :many
-- Users by id from @after (keyset), each with the names of its workspace-wide roles.
SELECT u.id, u.handle, u.display_name, u.status, u.account_id, u.created_at, u.left_at,
       coalesce((SELECT array_agg(r.name ORDER BY r.name)::text[] FROM role_bindings b
                 JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
                 WHERE b.workspace_id = u.workspace_id AND b.user_id = u.id AND b.scope = 'workspace'),
                '{}')::text[] AS roles
FROM users u
WHERE u.workspace_id = @workspace_id AND u.id > @after
ORDER BY u.id
LIMIT @lim;

-- name: TeamGetUser :many
SELECT u.id, u.handle, u.display_name, u.status, u.account_id, u.created_at, u.left_at,
       coalesce((SELECT array_agg(r.name ORDER BY r.name)::text[] FROM role_bindings b
                 JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
                 WHERE b.workspace_id = u.workspace_id AND b.user_id = u.id AND b.scope = 'workspace'),
                '{}')::text[] AS roles
FROM users u
WHERE u.workspace_id = @workspace_id AND u.id = @id;

-- name: UserHoldForReading :many
-- A user row, held until the transaction ends for what is read of the user's rights: a change of their roles or status
-- (TeamLockUser) waits for it, and it waits for one under way.
SELECT status FROM users WHERE workspace_id = @workspace_id AND id = @id FOR SHARE;

-- name: TeamLockUser :many
-- A user row, locked until the transaction ends: two changes of one user (a role and a removal) serialise. FOR UPDATE, not
-- FOR NO KEY UPDATE: it waits for a transaction that adds something of the user (a personal connection, a device), whose
-- foreign key holds the row, so that a removal finds and ends what that one added.
SELECT * FROM users WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: UserHoldAll :many
-- Holds users' rows as an insert that refers to them does, but before the connections (11 Workspace isolation, Order of
-- locks).
SELECT id FROM users WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) ORDER BY id FOR KEY SHARE;

-- name: TeamCountUsers :one
-- Users that count towards users_per_workspace: every membership that hasn't left.
SELECT count(*) FROM users WHERE workspace_id = @workspace_id AND status IN ('active', 'disabled');

-- name: TeamHasOthers :one
-- Whether another person is an active member, in a workspace that no app manages. A user without an account is no person.
SELECT (EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = @workspace_id AND u.id <> @id AND u.status = 'active' AND u.account_id IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM workspace_manager m WHERE m.workspace_id = @workspace_id))::bool;

-- name: TeamHandleTaken :one
SELECT EXISTS (SELECT 1 FROM users WHERE workspace_id = @workspace_id AND handle = @handle)::bool;

-- name: TeamInsertUser :one
-- A membership's workspace side (29 Membership): account_id is NULL for a managed user (27), and external_id for everybody
-- but a managing app's users (37). No row when the app's user is there already: as an error, the app's own name for them would
-- stand in the database's log.
INSERT INTO users (workspace_id, id, handle, display_name, account_id, external_id)
VALUES (@workspace_id, @id, @handle, @display_name, sqlc.narg(account_id), sqlc.narg(external_id))
ON CONFLICT (workspace_id, external_id) WHERE status IN ('active', 'disabled') DO NOTHING
RETURNING *;

-- name: TeamExternalUser :one
-- A managing app's user: the one who is there, else the one removed last.
SELECT * FROM users WHERE workspace_id = @workspace_id AND external_id = @external_id::text AND status IN ('active', 'disabled', 'left')
ORDER BY status = 'left', left_at DESC LIMIT 1;

-- name: TeamSetUserStatus :execrows
-- Disable or enable a membership (never 'left': that is the leave procedure).
UPDATE users SET status = @status, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('active', 'disabled');

-- name: TeamSetDisplayName :execrows
UPDATE users SET display_name = @display_name, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'left';

-- name: TeamRoleID :many
SELECT id FROM roles WHERE workspace_id = @workspace_id AND name = @name;

-- name: TeamGrantRole :execrows
INSERT INTO role_bindings (workspace_id, id, user_id, role_id, scope)
VALUES (@workspace_id, @id, @user_id, @role_id, 'workspace')
ON CONFLICT (workspace_id, user_id, role_id, scope) DO NOTHING;

-- name: TeamRevokeRole :execrows
DELETE FROM role_bindings WHERE workspace_id = @workspace_id AND user_id = @user_id AND role_id = @role_id
  AND scope = 'workspace';

-- name: TeamLockOwnerBindings :many
-- The last-owner lock (29 Leaving, removal and the last-owner rule): every workspace-wide owner binding, locked
-- until the transaction ends. A change that can end an active owner takes it first, then counts in a statement of
-- its own (TeamCountActiveOwners), whose snapshot sees what a change that held the lock before it committed.
SELECT b.id FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
WHERE b.workspace_id = @workspace_id AND r.name = 'owner' AND b.scope = 'workspace'
ORDER BY b.id
FOR UPDATE OF b;

-- name: TeamCountActiveOwners :one
-- Active users holding owner workspace-wide, other than @except_user ('' counts everyone).
SELECT count(DISTINCT u.id) FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
WHERE b.workspace_id = @workspace_id AND r.name = 'owner' AND b.scope = 'workspace' AND u.status = 'active'
  AND u.id <> @except_user::text;

-- name: TeamInsertInvite :one
INSERT INTO invites (workspace_id, id, secret_hash, role_id, created_by, expires_at, created_at)
VALUES (@workspace_id, @id, @secret_hash, @role_id, @created_by, @expires_at, @now)
RETURNING *;

-- name: TeamListInvites :many
-- Invites, newest first, with the role's name: open ones and those that ended after @since.
SELECT i.id, i.created_by, i.expires_at, i.accepted_at, i.accepted_by, i.revoked_at, i.created_at, r.name AS role
FROM invites i JOIN roles r ON r.workspace_id = i.workspace_id AND r.id = i.role_id
WHERE i.workspace_id = @workspace_id
  AND ((i.accepted_at IS NULL AND i.revoked_at IS NULL) OR greatest(i.accepted_at, i.revoked_at, i.expires_at) > @since::timestamptz)
ORDER BY i.created_at DESC, i.id
LIMIT @lim;

-- name: TeamGetInvite :many
-- An invite by id with the role's name, locked until the transaction ends: two accepts of one invite serialise, and
-- the second sees the first's accepted_at.
SELECT i.id, i.secret_hash, i.role_id, i.created_by, i.expires_at, i.accepted_at, i.accepted_by, i.revoked_at,
       i.created_at, r.name AS role
FROM invites i JOIN roles r ON r.workspace_id = i.workspace_id AND r.id = i.role_id
WHERE i.workspace_id = @workspace_id AND i.id = @id
FOR UPDATE OF i;

-- name: TeamRevokeInvite :execrows
UPDATE invites SET revoked_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND accepted_at IS NULL AND revoked_at IS NULL;

-- name: TeamAcceptInvite :execrows
UPDATE invites SET accepted_at = @now::timestamptz, accepted_by = @accepted_by::text
WHERE workspace_id = @workspace_id AND id = @id AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > @now::timestamptz;

-- name: TeamRevokeInvitesBy :many
-- Revokes the open invites @created_by made, when they can no longer invite (they left, were disabled or are no
-- owner or admin any more): they saw the tokens, and an unbound invite is a bearer link.
UPDATE invites SET revoked_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND created_by = @created_by AND accepted_at IS NULL AND revoked_at IS NULL
  AND expires_at > @now::timestamptz
RETURNING id;

-- name: TeamPutOwnerOffer :exec
INSERT INTO owner_offers (workspace_id, user_id, offered_by, expires_at, created_at)
VALUES (@workspace_id, @user_id, @offered_by, @expires_at, @now)
ON CONFLICT (workspace_id, user_id) DO UPDATE SET offered_by = EXCLUDED.offered_by, expires_at = EXCLUDED.expires_at,
  created_at = EXCLUDED.created_at;

-- name: TeamDropOwnerOfferTo :execrows
-- The offer to a user who is no admin any more.
DELETE FROM owner_offers WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: TeamTakeOwnerOffer :many
-- Deletes the user's offer and returns it, live or expired; the caller checks expires_at.
DELETE FROM owner_offers WHERE workspace_id = @workspace_id AND user_id = @user_id
RETURNING offered_by, expires_at;

-- name: TeamAccountHeld :one
-- Whether the account already holds a membership here that hasn't left: an active one (users_account_active allows
-- one), or a disabled one, which another invite must not step around.
SELECT EXISTS (SELECT 1 FROM users WHERE workspace_id = @workspace_id AND account_id = @account_id::text
  AND status IN ('active', 'disabled'))::bool;

-- name: TeamAccountMembers :many
-- Every membership of an account (users rows with an account), for reconciling the index with the workspace side.
SELECT id, account_id::text AS account_id, display_name, status FROM users
WHERE workspace_id = @workspace_id AND account_id IS NOT NULL
ORDER BY id;

-- name: TeamMembershipEnds :many
-- When the last membership of each of the accounts here ended. still: one hasn't (a disabled member's), or its end isn't known.
SELECT account_id::text AS account_id, bool_or(status <> 'left' OR left_at IS NULL)::bool AS still,
  coalesce(max(left_at), max(created_at))::timestamptz AS ended_at
FROM users WHERE workspace_id = @workspace_id AND account_id = ANY(@account_ids::text[]) GROUP BY account_id;
