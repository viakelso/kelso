-- Idempotency keys of op calls (13 REST resources). Every query filters by workspace_id explicitly; row-level security
-- is the second line of defence.

-- name: IdempotencyPrune :exec
-- Removes a scope's expired keys before it reserves a new one.
DELETE FROM idempotency_keys
WHERE workspace_id = @workspace_id AND principal_id = @principal_id AND expires_at <= @now::timestamptz;

-- name: IdempotencyReserve :execrows
-- Without an expiry: it is set once the outcome is final (IdempotencyFinish, IdempotencySettle).
INSERT INTO idempotency_keys (workspace_id, principal_id, key, request_hash, created_at)
VALUES (@workspace_id, @principal_id, @key, @request_hash, @now)
ON CONFLICT (workspace_id, principal_id, key) DO NOTHING;

-- name: IdempotencyGet :one
SELECT * FROM idempotency_keys
WHERE workspace_id = @workspace_id AND principal_id = @principal_id AND key = @key;

-- name: IdempotencyFinish :execrows
-- Records the outcome of the request that reserved the key; only once, and only for that request. expires_at is NULL
-- while the outcome isn't final (a held call).
UPDATE idempotency_keys
SET response_status = @response_status, response_ref = @response_ref, response = @response, expires_at = @expires_at
WHERE workspace_id = @workspace_id AND principal_id = @principal_id AND key = @key AND request_hash = @request_hash
  AND response_status IS NULL;

-- name: IdempotencyRelease :execrows
-- Frees a key whose request ended before anything was sent, so a retry runs it.
DELETE FROM idempotency_keys
WHERE workspace_id = @workspace_id AND principal_id = @principal_id AND key = @key AND request_hash = @request_hash
  AND response_status IS NULL;

-- name: IdempotencyFinishCall :execrows
-- Records the outcome of a call whose gateway is gone, on the key it ran for, if that isn't finished.
UPDATE idempotency_keys
SET response_status = @response_status::integer, response_ref = @call_id::text, response = @response, expires_at = @expires_at::timestamptz
WHERE workspace_id = @workspace_id AND call_id = @call_id::text AND response_status IS NULL;

-- name: IdempotencySettle :execrows
-- Starts the retention of keys whose outcome became final without IdempotencyFinish: a held call whose approval
-- ended, and a request that never finished and isn't running (running holds principal_id, a line feed and the key). A key
-- whose call is recorded waits for the call's end, whichever gateway asks. As only a key with an expiry is ever deleted for
-- its age, this is the one place that has to know.
UPDATE idempotency_keys k SET expires_at = @expires_at::timestamptz
WHERE k.workspace_id = @workspace_id AND k.expires_at IS NULL
  AND (k.response_status IS NULL AND k.created_at <= @lost_before::timestamptz
         AND NOT (k.principal_id || E'\n' || k.key = ANY(@running::text[])) AND NOT kelso_call_recorded(k.workspace_id, k.call_id)
    OR k.response_status = 202 AND NOT EXISTS (
         SELECT 1 FROM approvals a WHERE a.workspace_id = k.workspace_id AND a.id = k.response_ref
           AND a.status IN ('pending', 'approved', 'executing')));

-- name: IdempotencySweep :execrows
-- Deletes a workspace's expired keys (the periodic sweep).
DELETE FROM idempotency_keys WHERE workspace_id = @workspace_id AND expires_at <= @now::timestamptz;
