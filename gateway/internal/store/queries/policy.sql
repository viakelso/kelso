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
