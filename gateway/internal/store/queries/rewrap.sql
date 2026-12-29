-- Re-wrap jobs and the stored data keys they move (ADR-0053; gateway/internal/keys/rewrap). Every query filters by
-- workspace_id explicitly; row-level security is the second line of defence. The scans return rows whose key reference
-- is not @keep (the purpose's active version), in id order after @after; the swaps are compare-and-set on the wrapped
-- key and its reference, so a row another writer changed first is left alone.

-- name: RewrapJobCreate :execrows
INSERT INTO key_rewrap_jobs (workspace_id, purpose, to_version, created_at, updated_at)
VALUES (@workspace_id, @purpose, @to_version, @now, @now)
ON CONFLICT DO NOTHING;

-- name: RewrapJobList :many
SELECT * FROM key_rewrap_jobs WHERE workspace_id = @workspace_id ORDER BY purpose, to_version;

-- name: RewrapJobLock :many
-- The job's row, held until the transaction ends; none when another runner holds it.
SELECT * FROM key_rewrap_jobs WHERE workspace_id = @workspace_id AND purpose = @purpose AND to_version = @to_version
FOR UPDATE SKIP LOCKED;

-- name: RewrapJobSave :exec
UPDATE key_rewrap_jobs SET state = @state, source = @source, after_key = @after_key, pass = @pass, moved = @moved,
  pass_moved = @pass_moved, failed = @failed, remaining = sqlc.narg(remaining), last_error = @last_error,
  retired_versions = @retired_versions, runner = @runner, updated_at = @updated_at,
  rewrapped_at = sqlc.narg(rewrapped_at), retire_after = sqlc.narg(retire_after), retired_at = sqlc.narg(retired_at)
WHERE workspace_id = @workspace_id AND purpose = @purpose AND to_version = @to_version;

-- name: RewrapJobResume :execrows
-- Puts a stuck job back to work from the start of a new pass (keys rewrap run).
UPDATE key_rewrap_jobs SET state = 'rewrapping', source = '', after_key = '', pass = pass + 1, pass_moved = 0,
  failed = 0, last_error = '', updated_at = @now
WHERE workspace_id = @workspace_id AND state = 'stuck';

-- name: RewrapApprovalInputs :many
SELECT id, coalesce(connection_id, '')::text AS connection_id, op, dh, input_wdek, input_kref FROM approvals
WHERE workspace_id = @workspace_id AND input_kref IS NOT NULL AND input_kref <> @keep AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapApprovalInputSwap :execrows
UPDATE approvals SET input_wdek = @wdek, input_kref = @kref
WHERE workspace_id = @workspace_id AND id = @id AND input_kref = @old_kref AND input_wdek = @old_wdek;

-- name: RewrapApprovalInputsLeft :one
SELECT count(*) FROM approvals WHERE workspace_id = @workspace_id AND input_kref IS NOT NULL AND input_kref <> @keep;

-- name: RewrapWithheldValues :many
SELECT * FROM withheld_items
WHERE workspace_id = @workspace_id AND shredded_at IS NULL AND length(value_wdek) > 0 AND value_kref <> @keep
  AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapWithheldValueSwap :execrows
UPDATE withheld_items SET value_wdek = @wdek, value_kref = @kref
WHERE workspace_id = @workspace_id AND id = @id AND shredded_at IS NULL AND value_kref = @old_kref AND value_wdek = @old_wdek;

-- name: RewrapWithheldValuesLeft :one
SELECT count(*) FROM withheld_items
WHERE workspace_id = @workspace_id AND shredded_at IS NULL AND length(value_wdek) > 0 AND value_kref <> @keep;

-- name: RewrapBrokerCAs :many
SELECT key_wdek, key_kref FROM broker_cas WHERE workspace_id = @workspace_id AND key_kref <> @keep;

-- name: RewrapBrokerCASwap :execrows
UPDATE broker_cas SET key_wdek = @wdek, key_kref = @kref
WHERE workspace_id = @workspace_id AND key_kref = @old_kref AND key_wdek = @old_wdek;

-- name: RewrapBrokerCAsLeft :one
SELECT count(*) FROM broker_cas WHERE workspace_id = @workspace_id AND key_kref <> @keep;

-- name: RewrapSubscriptionKeys :many
SELECT id, key_wdek, key_kref FROM subscriptions
WHERE workspace_id = @workspace_id AND key_kref <> @keep AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapSubscriptionKeySwap :execrows
UPDATE subscriptions SET key_wdek = @wdek, key_kref = @kref
WHERE workspace_id = @workspace_id AND id = @id AND key_kref = @old_kref AND key_wdek = @old_wdek;

-- name: RewrapSubscriptionKeysLeft :one
SELECT count(*) FROM subscriptions WHERE workspace_id = @workspace_id AND key_kref <> @keep;

-- name: RewrapFileHandles :many
-- Live handles only: an expired one opens nothing and the sweeper deletes it. The sealed input is JSON whose "k" is
-- the key reference (files.Handles.Seal).
SELECT id, call_id, input_sealed FROM file_handles
WHERE workspace_id = @workspace_id AND expires_at > @now
  AND (convert_from(input_sealed, 'UTF8')::jsonb ->> 'k') IS DISTINCT FROM @keep::text AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapFileHandleSwap :execrows
UPDATE file_handles SET input_sealed = @sealed
WHERE workspace_id = @workspace_id AND id = @id AND input_sealed = @old_sealed;

-- name: RewrapFileHandlesLeft :one
SELECT count(*) FROM file_handles
WHERE workspace_id = @workspace_id AND expires_at > @now
  AND (convert_from(input_sealed, 'UTF8')::jsonb ->> 'k') IS DISTINCT FROM @keep::text;
