-- Staged uploads (docs/design/25-files.md, Uploads). Only sealed bytes are stored.

-- name: StageInsert :exec
INSERT INTO file_stages (workspace_id, id, chain_hash, dpop_jkt, key_kref, key_wdek, name_ct, status, expires_at,
                         created_at)
VALUES (@workspace_id, @id, @chain_hash, sqlc.narg(dpop_jkt), @key_kref, @key_wdek, @name_ct, 'staging', @expires_at,
        @created_at);

-- name: StageChunkInsert :exec
INSERT INTO file_stage_chunks (workspace_id, stage_id, seq, ct, last)
VALUES (@workspace_id, @stage_id, @seq, @ct, @last);

-- name: StageComplete :execrows
-- Ends staging: the facts are final and the stage is ready for one call.
UPDATE file_stages SET status = 'ready', size = @size, sha256 = @sha256, facts = @facts,
                       preview_ct = sqlc.narg(preview_ct)
WHERE workspace_id = @workspace_id AND id = @id AND status = 'staging';

-- name: StageGet :many
SELECT * FROM file_stages WHERE workspace_id = @workspace_id AND id = @id;

-- name: StageBind :execrows
-- Binds a ready, live stage to one call (single use).
UPDATE file_stages SET status = 'bound', call_id = @call_id
WHERE workspace_id = @workspace_id AND id = @id AND status = 'ready' AND expires_at > @now;

-- name: StageExtend :execrows
-- Keeps a bound stage alive while its approval waits (never past the approval's own expiry).
UPDATE file_stages SET expires_at = @expires_at
WHERE workspace_id = @workspace_id AND id = @id AND status = 'bound' AND call_id = @call_id;

-- name: StageChunks :many
SELECT seq, ct, last FROM file_stage_chunks
WHERE workspace_id = @workspace_id AND stage_id = @stage_id AND seq >= @from_seq
ORDER BY seq
LIMIT @max_rows;

-- name: StageDelete :execrows
DELETE FROM file_stages WHERE workspace_id = @workspace_id AND id = @id;

-- name: StageSweep :execrows
DELETE FROM file_stages WHERE workspace_id = @workspace_id AND expires_at <= @now;

-- name: StageQuotaLock :exec
-- Serialises the stage quotas of one workspace for the rest of the transaction: a stage that opens and a chunk that
-- grows a stage are counted and stored under it, so concurrent uploads can't pass the workspace's quota together.
SELECT pg_advisory_xact_lock(hashtextextended('kelso.stage:' || t.workspace_id, 0))
FROM workspaces t WHERE t.workspace_id = @workspace_id;

-- name: StageUsage :one
-- The live staged bytes the workspace's quota counts: each stage what it holds so far, and at least @min_charge (one
-- chunk), so the quota bounds the number of open stages as well as their bytes.
SELECT coalesce(sum(greatest(size, @min_charge::bigint)), 0)::bigint AS bytes
FROM file_stages
WHERE workspace_id = @workspace_id AND expires_at > @now;

-- name: StageGrow :execrows
-- Counts a stored chunk's plaintext bytes into a stage still arriving.
UPDATE file_stages SET size = size + @n::bigint
WHERE workspace_id = @workspace_id AND id = @id AND status = 'staging';

-- name: StageDeleteForCall :execrows
-- Deletes the stage bound to a call: in the transaction that ends the call's approval (denied, cancelled,
-- expired, executed, failed or unknown), so a staged copy never outlives its decision.
DELETE FROM file_stages WHERE workspace_id = @workspace_id AND call_id = @call_id::text;

-- name: RewrapFileStages :many
-- Live stages whose data key a file KEK version other than keep wraps (ADR-0053); an expired one is swept.
SELECT id, key_kref, key_wdek FROM file_stages
WHERE workspace_id = @workspace_id AND expires_at > @now AND key_kref <> @keep::text AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapFileStageSwap :execrows
UPDATE file_stages SET key_kref = @kref, key_wdek = @wdek
WHERE workspace_id = @workspace_id AND id = @id AND key_wdek = @old_wdek;

-- name: RewrapFileStagesLeft :one
SELECT count(*) FROM file_stages WHERE workspace_id = @workspace_id AND expires_at > @now AND key_kref <> @keep::text;
