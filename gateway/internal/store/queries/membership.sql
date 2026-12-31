-- Team core, connection membership and the leave procedure (14 Shared and personal connections, Members leaving). Every
-- query filters by workspace_id explicitly.

-- name: MemberVisibility :many
-- What Membership.Visible needs about one connection for one user: its scope and owner, whether it lists members at all
-- (none: every member of the workspace may use it), whether the user is one of them (by user or by a role the user
-- holds workspace-wide), and whether the user is an active member of the workspace.
SELECT c.scope, c.owner_user_id,
       EXISTS (SELECT 1 FROM connection_members m
               WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)::bool AS listed,
       EXISTS (SELECT 1 FROM connection_members m
               WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id
                 AND (m.principal_id = @user_id::text
                      OR m.role_id IN (SELECT b.role_id FROM role_bindings b
                                       WHERE b.workspace_id = c.workspace_id AND b.user_id = @user_id::text
                                         AND b.scope = 'workspace')))::bool AS member,
       EXISTS (SELECT 1 FROM users u
               WHERE u.workspace_id = c.workspace_id AND u.id = @user_id::text AND u.status = 'active')::bool AS active
FROM connections c
WHERE c.workspace_id = @workspace_id AND c.id = @connection_id;

-- name: MemberConnection :many
-- A connection's scope, owner and status, locked against a concurrent change of its members.
SELECT id, scope, owner_user_id, status FROM connections
WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: MemberListConnectionMembers :many
-- The members of a connection: users (principal_id, with the user's status) and roles (role_id, with the role's
-- name).
SELECT m.principal_id, u.status AS user_status, r.name AS role_name
FROM connection_members m LEFT JOIN roles r ON r.workspace_id = m.workspace_id AND r.id = m.role_id
     LEFT JOIN users u ON u.workspace_id = m.workspace_id AND u.id = m.principal_id
WHERE m.workspace_id = @workspace_id AND m.connection_id = @connection_id
ORDER BY m.principal_id, r.name;

-- name: MemberClearConnectionMembers :execrows
DELETE FROM connection_members WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: MemberAddConnectionMember :exec
INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access)
VALUES (@workspace_id, @id, @connection_id, @principal_id, 'read_write');

-- name: MemberActiveUsers :many
-- The ids among @ids of users that are active members of the workspace.
SELECT id FROM users WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) AND status = 'active';

-- name: MemberAlone :one
-- Whether the user is the workspace's only active member.
SELECT (EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = @workspace_id AND u.id = @user_id::text AND u.status = 'active')
        AND NOT EXISTS (SELECT 1 FROM users u
                        WHERE u.workspace_id = @workspace_id AND u.id <> @user_id::text AND u.status = 'active'))::bool AS alone;

-- name: MemberLeave :execrows
-- The leave procedure's workspace side: the users row stays, with status left (29 Leaving).
UPDATE users SET status = 'left', left_at = @now::timestamptz, updated_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('active', 'disabled');

-- name: MemberRevokeFamilies :many
-- Revokes every token family rooted at the user (05 Act chains: their agents', devices' and apps' too).
UPDATE token_families tf SET revoked_at = @now::timestamptz, revoked_reason = @reason::text
WHERE tf.workspace_id = @workspace_id AND tf.id IN (
  SELECT f.id FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.root_principal_id = @user_id::text AND f.revoked_at IS NULL
  ORDER BY f.depth, f.id
  FOR NO KEY UPDATE)
RETURNING id;

-- name: MemberRevokeAgents :execrows
UPDATE agents SET status = 'revoked' WHERE workspace_id = @workspace_id AND owner_user_id = @user_id AND status = 'active';

-- name: MemberRevokeDevices :execrows
UPDATE devices SET status = 'revoked' WHERE workspace_id = @workspace_id AND user_id = @user_id AND status = 'active';

-- name: MemberRevokePATs :execrows
-- PATs of the user, of the user's agents and of the user's devices.
UPDATE pats p SET revoked_at = @now::timestamptz
WHERE p.workspace_id = @workspace_id AND p.revoked_at IS NULL
  AND (p.principal_id = @user_id::text
       OR p.principal_id IN (SELECT a.id FROM agents a WHERE a.workspace_id = p.workspace_id AND a.owner_user_id = @user_id::text)
       OR p.principal_id IN (SELECT d.id FROM devices d WHERE d.workspace_id = p.workspace_id AND d.user_id = @user_id::text));

-- name: MemberDropOwnerOffers :execrows
DELETE FROM owner_offers WHERE workspace_id = @workspace_id AND (user_id = @user_id OR offered_by = @user_id);

-- name: MemberPersonalConnections :many
-- The user's personal connections that are not removed (disabled ones too: the broker may not have applied the
-- narrowing yet).
SELECT * FROM connections
WHERE workspace_id = @workspace_id AND scope = 'personal' AND owner_user_id = @user_id::text AND status <> 'removed'
ORDER BY id;

-- name: MemberDisableConnection :many
-- As ConnectionStop, and for good (end_stop): its owner leaves. No row for a connection that is disabled already.
UPDATE connections SET status = 'disabled', stops = stops + 1, end_stop = stops + 1, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('active', 'pending')
RETURNING stops;

-- name: MemberInviteLinkChallenge :exec
-- An invite's provider link (29 Invitations, step 3): the round trip that creates the account is begun by someone
-- who showed the invite's token; the challenge names the invite (reference) and the new account's display name
-- (summary), and has no user yet. Purpose link and method upstream, as every link at the provider.
INSERT INTO confirm_challenges (workspace_id, id, purpose, reference, method, summary, expires_at, created_at)
VALUES (@workspace_id, @id, 'link', @invite_id, 'upstream', @display_name::text, @expires_at, @now);

-- name: MemberSpendInviteLinkChallenge :many
-- Spends an invite's link challenge once, at the provider's callback: unspent, undenied, unexpired, of no user and
-- naming an invite. A link challenge of a signed-in user names a provider and its user, and never matches.
UPDATE confirm_challenges SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = 'link' AND method = 'upstream' AND user_id IS NULL
  AND reference LIKE 'inv\_%' AND used_at IS NULL AND denied_at IS NULL AND expires_at > @now
RETURNING reference, coalesce(summary, '')::text AS display_name;
