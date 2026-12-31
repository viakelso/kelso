-- Workspace keys wrapped by the root key (ADR-0046; keywrap/envelope). Every query filters by workspace_id explicitly;
-- row-level security is the second line of defence.

-- name: LockKeyMaterial :exec
-- Serializes the inserts and the shredding of one workspace's keys (taken first in each such transaction), so a key
-- made while the workspace is being shredded can't slip past Disable or Destroy.
SELECT pg_advisory_xact_lock(hashtextextended('workspace_key_material:' || @workspace_id::text, 0));

-- name: WorkspaceKeyMaterialShredded :one
-- Whether the workspace has a disabled or destroyed key: then it gets no new one, ever.
SELECT EXISTS (SELECT 1 FROM workspace_key_material WHERE workspace_id = @workspace_id AND state <> 'active');

-- name: InsertKeyMaterial :execrows
INSERT INTO workspace_key_material (workspace_id, purpose, version, key_id, alg, wrapped, root_ref, state, created_at)
VALUES (@workspace_id, @purpose, @version, @key_id, @alg, @wrapped, @root_ref, @state, @created_at)
ON CONFLICT DO NOTHING;

-- name: GetKeyMaterial :one
SELECT * FROM workspace_key_material WHERE workspace_id = @workspace_id AND purpose = @purpose AND version = @version;

-- name: LatestKeyMaterial :one
SELECT * FROM workspace_key_material WHERE workspace_id = @workspace_id AND purpose = @purpose
ORDER BY version DESC LIMIT 1;

-- name: ListKeyMaterial :many
SELECT * FROM workspace_key_material WHERE workspace_id = @workspace_id ORDER BY purpose, version;

-- name: RewrapKeyMaterial :execrows
-- A compare-and-set on the root reference: a version another rewrap moved first is left alone.
UPDATE workspace_key_material SET wrapped = @wrapped, root_ref = @to_ref
WHERE workspace_id = @workspace_id AND purpose = @purpose AND version = @version AND root_ref = @from_ref
  AND wrapped IS NOT NULL;

-- name: DisableKeyMaterial :execrows
UPDATE workspace_key_material SET state = 'disabled' WHERE workspace_id = @workspace_id AND state = 'active';

-- name: DestroyKeyMaterial :execrows
-- Crypto-shredding: the wrapped secrets go, for good.
UPDATE workspace_key_material SET state = 'destroyed', wrapped = NULL WHERE workspace_id = @workspace_id;


-- name: EndKeyMaterial :one
-- The same for a sealed workspace, whose rows only this function still changes (migration 0020): disabled, or destroyed. No
-- row when the workspace isn't sealed.
SELECT kelso_end_key_material(f.workspace_id, f.generation, @destroy::boolean)::bigint FROM workspace_fences f
WHERE f.workspace_id = @workspace_id AND f.state = 'sealed';
