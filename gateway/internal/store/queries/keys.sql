-- Workspace key records (11 Tables: workspace_keys; 11 Rotation). The key material itself stays in the KeyWrapper
-- backend; a row records which backend key version serves a workspace and purpose, and its lifecycle. Every query
-- filters by workspace_id explicitly; row-level security is the second line of defence.

-- name: InsertWorkspaceKey :one
-- status is 'active' (provisioning) or 'next' (a staged rotation).
INSERT INTO workspace_keys (workspace_id, id, purpose, key_ref, version, status, public_key, not_before, retire_after)
VALUES (@workspace_id, @id, @purpose, @key_ref, @version, @status, sqlc.narg(public_key), @not_before, NULL)
RETURNING *;

-- name: LockWorkspaceKeyPurpose :exec
-- Serializes rotations of one workspace and purpose until the end of the transaction. A row lock isn't enough: the
-- rows change status under it, and READ COMMITTED re-checks the WHERE clause against the new version.
SELECT pg_advisory_xact_lock(hashtextextended('kelso.workspace_keys/' || @workspace_id::text || '/' || @purpose::text, 0));

-- name: LockNextWorkspaceKey :one
-- The staged key, locked until the end of the transaction.
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose AND status = 'next'
FOR UPDATE;

-- name: MaxWorkspaceKeyVersion :one
-- The highest version ever recorded for a purpose (0 when none): a backend version at or below it is stale.
SELECT coalesce(max(version), 0)::integer FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose;

-- name: ActivateWorkspaceKey :execrows
-- next → active; the caller retires the old active key first in the same transaction (one active per purpose).
UPDATE workspace_keys SET status = 'active', not_before = @not_before
WHERE workspace_id = @workspace_id AND id = @id AND status = 'next';

-- name: GetActiveWorkspaceKey :one
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose AND status = 'active';

-- name: LockActiveWorkspaceKey :one
-- The active key, locked until the end of the transaction, so concurrent rotations serialize.
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose AND status = 'active'
FOR UPDATE;

-- name: GetWorkspaceKeyVersion :one
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose AND version = @version;

-- name: ListWorkspaceKeys :many
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id AND purpose = @purpose ORDER BY version;

-- name: ListAllWorkspaceKeys :many
SELECT * FROM workspace_keys WHERE workspace_id = @workspace_id ORDER BY purpose, version;

-- name: RetireWorkspaceKey :execrows
-- Active → retiring: still usable to unwrap and verify, never to wrap or sign. retire_after NULL means "until
-- disabled explicitly" (data KEKs wait for the re-wrap job; log keys verify old checkpoints).
UPDATE workspace_keys SET status = 'retiring', retire_after = sqlc.narg(retire_after)
WHERE workspace_id = @workspace_id AND id = @id AND status = 'active';

-- name: DisableWorkspaceKey :execrows
UPDATE workspace_keys SET status = 'disabled'
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('next', 'active', 'retiring');

-- name: DisableExpiredWorkspaceKeys :many
-- Retiring keys whose overlap has ended become disabled.
UPDATE workspace_keys SET status = 'disabled'
WHERE workspace_id = @workspace_id AND status = 'retiring' AND retire_after IS NOT NULL AND retire_after <= @now::timestamptz
RETURNING *;

-- name: DisableAllWorkspaceKeys :execrows
-- Crypto-shredding (11 Deletion): every key of the workspace becomes unusable at once.
UPDATE workspace_keys SET status = 'disabled'
WHERE workspace_id = @workspace_id AND status IN ('next', 'active', 'retiring');

-- name: EndWorkspaceKeys :one
-- The records of a sealed workspace's keys, which only this function still changes (migration 0020). No row when the
-- workspace isn't sealed.
SELECT kelso_end_keys(f.workspace_id, f.generation, @destroy::boolean)::bigint FROM workspace_fences f
WHERE f.workspace_id = @workspace_id AND f.state = 'sealed';
