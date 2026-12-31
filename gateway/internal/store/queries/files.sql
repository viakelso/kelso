-- File handles (docs/design/25-files.md, Handles): file handles, the approvals a handle carries, the DPoP key a handle
-- binds, and the gateway fleet's file protocol. No file bytes are ever stored.

-- name: FileHandleInsert :exec
INSERT INTO file_handles (workspace_id, id, call_id, access_family_id, chain_hash, dpop_jkt, input_sealed, targets, fingerprint,
                          policy_version, approval_id, expires_at, created_at)
VALUES (@workspace_id, @id, @call_id, sqlc.narg(access_family_id), @chain_hash, sqlc.narg(dpop_jkt), @input_sealed, @targets, @fingerprint,
        @policy_version, sqlc.narg(approval_id), @expires_at, @created_at);

-- name: FileHandleLock :many
-- One handle with its row locked for the attempt being claimed.
SELECT * FROM file_handles WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: FileHandleCountAttempt :execrows
-- Counts and opens one fetch attempt of a live handle: no attempt open, not used up, before expires_at, fewer
-- than 3 attempts.
UPDATE file_handles SET attempts = attempts + 1, open_attempt = attempts + 1
WHERE workspace_id = @workspace_id AND id = @id AND open_attempt IS NULL AND finished_at IS NULL AND expires_at > @now
  AND attempts < 3;

-- name: FileHandleMarkTainted :execrows
UPDATE file_handles SET taint_raised = true WHERE workspace_id = @workspace_id AND id = @id;

-- name: FileHandleFinish :execrows
-- Ends the open attempt @attempt with its outcome; delivered uses the handle up (finished_at). Only the open attempt
-- ends, and only once.
UPDATE file_handles
SET open_attempt = NULL, outcome = @outcome,
    finished_at = CASE WHEN @outcome::text = 'delivered' THEN @now::timestamptz ELSE finished_at END
WHERE workspace_id = @workspace_id AND id = @id AND open_attempt = @attempt::smallint AND finished_at IS NULL;

-- name: FileHandleSweep :execrows
-- Deletes handles past their expiry (the sweeper; a used or expired handle answers file_handle_gone until then).
DELETE FROM file_handles WHERE workspace_id = @workspace_id AND expires_at <= @now;

-- name: FileFamilyJKT :many
-- The DPoP key a token family is bound to (token_families.dpop_jkt), for binding a handle to it.
SELECT dpop_jkt FROM token_families WHERE workspace_id = @workspace_id AND id = @id;

-- name: FileApproval :many
-- What a handle's approval says now (25 Approvals): its status, descriptor hash and bind, and its newest consumed
-- statement's broker, expiry and grant count.
SELECT a.status, a.dh, a.bind, s.broker_id, s.exp, s.n, s.grants_used
FROM approvals a
JOIN approval_statements s ON s.workspace_id = a.workspace_id AND s.approval_id = a.id AND s.consumed_at IS NOT NULL
WHERE a.workspace_id = @workspace_id AND a.id = @id
ORDER BY s.consumed_at DESC, s.exp DESC
LIMIT 1;

-- name: FileApprovalUseGrant :execrows
-- Counts one file step grant against the approval a handle carries (25 Approvals: the approval is consumed at the
-- decision, the handle is its only holder, and each fetch's file step grant counts against n): the approval must
-- still be executing or executed, its newest consumed statement unexpired and not used up.
UPDATE approval_statements s SET grants_used = s.grants_used + 1
FROM approvals a
WHERE s.workspace_id = @workspace_id AND s.approval_id = @id AND a.workspace_id = s.workspace_id AND a.id = s.approval_id
  AND a.status IN ('executing', 'executed') AND s.consumed_at IS NOT NULL AND s.grants_used < s.n AND s.exp > @now
  AND s.nonce = (SELECT s2.nonce FROM approval_statements s2
                 WHERE s2.workspace_id = @workspace_id AND s2.approval_id = @id AND s2.consumed_at IS NOT NULL
                 ORDER BY s2.consumed_at DESC, s2.exp DESC LIMIT 1);

-- name: GatewayInstanceUpsert :exec
-- Records this gateway instance's release and file protocol (at start, then on every heartbeat).
INSERT INTO gateway_instances (workspace_id, instance, release, file_protocol, started_at, seen_at)
VALUES (@workspace_id, @instance, @release, @file_protocol, @now, @now)
ON CONFLICT (workspace_id, instance) DO UPDATE SET
  release = EXCLUDED.release, file_protocol = EXCLUDED.file_protocol, seen_at = EXCLUDED.seen_at,
  started_at = CASE WHEN gateway_instances.release <> EXCLUDED.release THEN EXCLUDED.started_at
                    ELSE gateway_instances.started_at END;

-- name: GatewayInstanceFileProtocol :one
-- The lowest file protocol among the instances seen since @since, how many there are, and whether @instance is one.
SELECT count(*)::integer AS live, COALESCE(min(file_protocol), 0)::integer AS lowest,
       COALESCE(bool_or(instance = @instance::text), false)::boolean AS self
FROM gateway_instances WHERE workspace_id = @workspace_id AND seen_at >= @since;

-- name: GatewayInstanceSweep :execrows
-- Forgets instances not seen since @before (a stopped instance stops counting once its row is gone or stale).
DELETE FROM gateway_instances WHERE workspace_id = @workspace_id AND seen_at < @before;
