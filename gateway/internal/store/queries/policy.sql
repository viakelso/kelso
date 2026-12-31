-- Policy versions (gateway/internal/policy). Every query runs inside store.WithWorkspace: row-level security limits it
-- to the transaction's workspace, and each query also filters by @workspace_id.

-- name: PolicyLock :exec
-- Serialises version creation and activation per workspace for the rest of the transaction.
SELECT pg_advisory_xact_lock(hashtextextended('kelso.policy:' || t.workspace_id, 0))
FROM workspaces t WHERE t.workspace_id = @workspace_id;

-- name: PolicyNextVersion :one
SELECT (coalesce(max(version), 0) + 1)::integer AS next FROM policy_versions WHERE workspace_id = @workspace_id;

-- name: PolicyInsertVersion :one
INSERT INTO policy_versions (workspace_id, id, version, hash, document, source, author_id, widening, created_at, format)
VALUES (@workspace_id, @id, @version, @hash, @document, @source, @author_id, @widening, @created_at, @format)
RETURNING *;

-- Lookups that may find nothing are :many (zero or one row), so callers outside store need no driver error types.

-- name: PolicyVersionByNumber :many
SELECT * FROM policy_versions WHERE workspace_id = @workspace_id AND version = @version;

-- name: PolicyVersionByHash :many
SELECT * FROM policy_versions WHERE workspace_id = @workspace_id AND hash = @hash;

-- name: PolicyVersionByID :many
SELECT * FROM policy_versions WHERE workspace_id = @workspace_id AND id = @id;

-- name: PolicyListVersions :many
-- Newest first, before a version number (the cursor); pass a large number for the first page.
SELECT * FROM policy_versions WHERE workspace_id = @workspace_id AND version < @before ORDER BY version DESC LIMIT @lim;

-- name: PolicyActiveVersionID :many
SELECT version_id FROM policy_active WHERE workspace_id = @workspace_id;

-- name: PolicySetActive :exec
INSERT INTO policy_active (workspace_id, version_id, updated_by, updated_at)
VALUES (@workspace_id, @version_id, @updated_by, @updated_at)
ON CONFLICT (workspace_id) DO UPDATE
  SET version_id = EXCLUDED.version_id, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at;

-- name: PolicyLintApps :many
-- The workspace's registered apps for the policy lint (principal.app values are app ids): ids and names only, capped.
SELECT id, name FROM apps WHERE workspace_id = @workspace_id ORDER BY id LIMIT 5000;

-- The queries of the update to documents that hold ids (policy.Upgrade). They name their columns, all of the first
-- schema: the check before an update reads a database that the newer migrations haven't reached.

-- name: PolicyUpgradeActive :many
SELECT v.id, v.version, v.hash, v.document, v.source, v.format
FROM policy_active a JOIN policy_versions v ON v.workspace_id = a.workspace_id AND v.id = a.version_id
WHERE a.workspace_id = @workspace_id;

-- name: PolicyUpgradeConnections :many
SELECT id, label, connector, (status = 'removed')::boolean AS removed FROM connections WHERE workspace_id = @workspace_id ORDER BY label, id;

-- name: PolicyUpgradeEntries :many
-- What owners wrote for their personal connections.
SELECT p.connection_id, p.version, p.document, p.updated_by, c.label
FROM connection_policies p JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
WHERE p.workspace_id = @workspace_id AND c.status <> 'removed' ORDER BY c.label, c.id;

-- name: PolicyUpgradeEntry :execrows
-- The owner's entry in its new form. The caller acts as the owner (PersonalPolicySetActor).
UPDATE connection_policies SET document = @document, version = version + 1, updated_at = @updated_at
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND version = @version;
