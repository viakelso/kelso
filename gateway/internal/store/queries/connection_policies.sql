-- The owner's entry for a personal connection (gateway/internal/policy/personal*.go). Every query runs inside
-- store.WithWorkspace: row-level security limits it to the transaction's workspace, and each query also filters by
-- @workspace_id.

-- name: PersonalPolicyConnections :many
-- The workspace's personal connections that have an owner and aren't removed, each with its owner's entry if it has
-- one: what the effective policy and the personal-widening check read. A pending one counts: nothing may widen it
-- between its creation's check and its first call.
SELECT c.id, c.label, c.connector, coalesce(c.env, '')::text AS env, coalesce(c.owner_user_id, '')::text AS owner_user_id,
       p.version AS entry_version, p.document AS entry_document
FROM connections c
LEFT JOIN connection_policies p ON p.workspace_id = c.workspace_id AND p.connection_id = c.id
WHERE c.workspace_id = @workspace_id AND c.scope = 'personal' AND c.owner_user_id IS NOT NULL
  AND c.status IN ('pending', 'active', 'disabled')
ORDER BY c.id;

-- name: PersonalPolicyConnectionLock :many
-- One connection for its owner's entry, locked against a concurrent change of the entry (zero or one row).
SELECT c.id, c.label, c.scope, coalesce(c.owner_user_id, '')::text AS owner_user_id, c.status
FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @connection_id
FOR UPDATE;

-- name: PersonalPolicyEntry :many
SELECT * FROM connection_policies WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: PersonalPolicySetActor :exec
-- Declares the user this transaction writes an owner's entry for: the table's trigger refuses an entry whose updated_by
-- isn't this actor.
SELECT set_config('kelso.actor', @actor::text, true) FROM workspaces WHERE workspace_id = @workspace_id;

-- name: PersonalPolicyUpsert :one
INSERT INTO connection_policies (workspace_id, connection_id, version, document, updated_by, updated_at)
VALUES (@workspace_id, @connection_id, 1, @document, @updated_by, @updated_at)
ON CONFLICT (workspace_id, connection_id) DO UPDATE
  SET version = connection_policies.version + 1, document = EXCLUDED.document, updated_by = EXCLUDED.updated_by,
      updated_at = EXCLUDED.updated_at
RETURNING *;

-- name: PolicyConfirmUpstream :one
-- Whether the workspace may confirm through its provider (ADR-0027; workspaces.settings.confirmations): the upstream
-- method, or per_person (the default) with a provider. Then top_direct relaxations are inert, and a version that adds
-- one isn't activated.
SELECT (coalesce(w.settings->'confirmations'->>'method', 'per_person') = 'upstream'
  OR (coalesce(w.settings->'confirmations'->>'method', 'per_person') = 'per_person'
      AND EXISTS (SELECT 1 FROM identity_providers p WHERE p.workspace_id = w.workspace_id)))::boolean AS upstream
FROM workspaces w WHERE w.workspace_id = @workspace_id;
