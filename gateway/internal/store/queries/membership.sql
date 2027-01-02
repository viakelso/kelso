-- Team core, connection membership and the leave procedure (14 Shared and personal connections, Members leaving). Every
-- query filters by workspace_id explicitly.

-- name: MemberVisibility :many
-- What Membership.Visible needs about one connection for the root of a chain, a user or an agent of the workspace: its scope and
-- owner, whether it lists members at all (none: every member of the workspace may use it), whether the root is one of them (by
-- itself, or by a role that the user holds workspace-wide), whether a user is an active member of the workspace, and whether an
-- agent of the workspace was given the connection.
SELECT c.scope, c.owner_user_id,
       EXISTS (SELECT 1 FROM connection_members m
               WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)::bool AS listed,
       EXISTS (SELECT 1 FROM connection_members m
               WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id
                 AND (m.principal_id = @root::text
                      OR m.role_id IN (SELECT b.role_id FROM role_bindings b
                                       WHERE b.workspace_id = c.workspace_id AND b.user_id = @root::text
                                         AND b.scope = 'workspace')))::bool AS member,
       EXISTS (SELECT 1 FROM users u
               WHERE u.workspace_id = c.workspace_id AND u.id = @root::text AND u.status = 'active')::bool AS active,
       (@root::text LIKE 'agt\_%' AND kelso_agent_has(c.workspace_id, @root::text, c.id))::bool AS given
FROM connections c
WHERE c.workspace_id = @workspace_id AND c.id = @connection_id;

-- name: MemberConnection :many
-- A connection's scope, owner and status, locked against a concurrent change of its members.
SELECT id, scope, owner_user_id, status FROM connections
WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: MemberListConnectionMembers :many
-- The members of a connection: users (principal_id, with the user's status), agents of the workspace (principal_id, with the
-- agent's status) and roles (role_id, with the role's name).
SELECT m.principal_id, u.status AS user_status, a.status AS agent_status, r.name AS role_name
FROM connection_members m LEFT JOIN roles r ON r.workspace_id = m.workspace_id AND r.id = m.role_id
     LEFT JOIN users u ON u.workspace_id = m.workspace_id AND u.id = m.principal_id
     LEFT JOIN agents a ON a.workspace_id = m.workspace_id AND a.id = m.principal_id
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

-- name: MemberActiveAgents :many
-- The ids among @ids of active agents that belong to the workspace itself.
SELECT id FROM agents WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) AND status = 'active'
  AND owner_user_id IS NULL AND parent_id = @workspace_id;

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
UPDATE agents SET status = 'revoked' WHERE workspace_id = @workspace_id AND owner_user_id = @user_id::text AND status = 'active';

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

-- name: MemberSharedAccounts :many
-- The shared connections in use that have an account at their service, and who last set its credential ('' when nobody knows).
SELECT sqlc.embed(c), coalesce(a.credential_set_by, '')::text AS set_by FROM connections c
LEFT JOIN connection_activity a ON a.workspace_id = c.workspace_id AND a.connection_id = c.id
WHERE c.workspace_id = @workspace_id AND c.scope = 'shared' AND c.status = 'active' AND c.account_id IS NOT NULL
ORDER BY c.label, c.id;

-- name: MemberLivingAgents :many
-- The user's agents that can still work, by the time of their last use, the latest first; 0: never used.
SELECT a.id, a.name, coalesce(extract(epoch FROM greatest(a.last_seen_at, max(f.last_used_at))), 0)::bigint AS last_used FROM agents a
JOIN token_families f ON f.workspace_id = a.workspace_id AND f.principal_id = a.id AND f.revoked_at IS NULL
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE a.workspace_id = @workspace_id AND a.owner_user_id = @user_id::text AND a.status = 'active'
  AND kelso_family_end(f, w) > clock_timestamp()
GROUP BY a.workspace_id, a.id
ORDER BY last_used DESC, a.name, a.id;

-- name: MemberAskedAbout :many
-- The agents of the workspace that name the user as the person to ask about them, by name. They go on without them.
SELECT id, name FROM agents
WHERE workspace_id = @workspace_id AND owner_user_id IS NULL AND responsible = @user_id::text AND status = 'active'
ORDER BY name, id;

-- name: MemberLivingApps :many
-- The apps that hold a living access of the user, by name.
SELECT p.id, p.name FROM apps p
WHERE p.workspace_id = @workspace_id AND EXISTS (SELECT 1 FROM token_families f JOIN workspaces w ON w.workspace_id = f.workspace_id
  WHERE f.workspace_id = p.workspace_id AND f.app_id = p.id AND f.root_principal_id = @user_id::text AND f.revoked_at IS NULL
    AND kelso_family_end(f, w) > clock_timestamp())
ORDER BY p.name, p.id;

-- name: MemberLeavingCounts :one
-- What else of the user's stops: watches, and of them the active ones, the drafts kelso keeps with their personal connections, their
-- requests that wait for a decision (MemberWaitingRequests), and the open invites they made.
SELECT (SELECT count(*) FROM watches w WHERE w.workspace_id = @workspace_id AND w.root_principal_id = @user_id::text)::bigint AS watches,
  (SELECT count(*) FROM watches w WHERE w.workspace_id = @workspace_id AND w.root_principal_id = @user_id::text
     AND w.status = 'active')::bigint AS watches_active,
  (SELECT count(*) FROM kept_items k JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
     WHERE k.workspace_id = @workspace_id AND c.scope = 'personal' AND c.owner_user_id = @user_id::text
       AND c.status <> 'removed' AND k.left_code IS NULL)::bigint AS drafts,
  (SELECT count(*) FROM approvals p WHERE p.workspace_id = @workspace_id AND p.requester_root = @user_id::text
     AND p.status = 'pending' AND p.expires_at > @now)::bigint AS requests,
  (SELECT count(*) FROM invites i WHERE i.workspace_id = @workspace_id AND i.created_by = @user_id::text AND i.accepted_at IS NULL
     AND i.revoked_at IS NULL AND i.expires_at > @now)::bigint AS invites;

-- name: MemberWaitingRequests :many
-- The requests of the user, their agents and their apps that wait for a decision.
SELECT p.id FROM approvals p WHERE p.workspace_id = @workspace_id AND p.requester_root = @user_id::text
  AND p.status = 'pending' AND p.expires_at > @now
ORDER BY p.id;

-- name: ConnectionVisibility :many
-- The live membership decision for bounded root/connection pairs, shared by watch enforcement and source lease extensions.
SELECT coalesce(p.root, '')::text AS root, coalesce(p.connection_id, '')::text AS connection_id, EXISTS (
  SELECT 1 FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = p.connection_id AND c.status = 'active'
    AND ((p.root LIKE 'usr\_%' AND EXISTS (SELECT 1 FROM users u
           WHERE u.workspace_id = c.workspace_id AND u.id = p.root AND u.status = 'active')
          AND (c.scope = 'shared' OR c.scope = 'personal' AND c.owner_user_id = p.root))
      OR (p.root LIKE 'agt\_%' AND c.scope = 'shared' AND kelso_agent_has(c.workspace_id, p.root, c.id)))
    AND (c.scope <> 'shared' OR NOT EXISTS (SELECT 1 FROM connection_members m
           WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)
      OR EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id
           AND (m.principal_id = p.root OR p.root LIKE 'usr\_%' AND m.role_id IN (
             SELECT b.role_id FROM role_bindings b WHERE b.workspace_id = c.workspace_id AND b.user_id = p.root AND b.scope = 'workspace'))))
)::bool AS visible
FROM jsonb_to_recordset(@pairs::jsonb) AS p(root text, connection_id text);
