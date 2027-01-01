-- The calls whose requests may be on their way to a service (gateway/internal/callstart; 12 Before a call). Every query
-- filters by workspace_id explicitly; row-level security is the second line of defence.

-- name: CallStartInsert :execrows
-- Records a call with its first grant, while its gateway holds its lease at this moment, and links to it the reserved
-- Idempotency-Key it runs for. From then on the call's end decides the key's outcome and starts its retention, also if a sweep
-- had taken the request for lost before. No row: no lease, or the key isn't reserved for this request any more, or
-- names another call: a start that arrives very late must not take the key from the retry that runs by then. The CASE asks
-- for the lease last, for the key's row may have to be waited for.
WITH linked AS (
  UPDATE idempotency_keys k SET call_id = @call_id::text, expires_at = NULL
  WHERE k.workspace_id = @workspace_id AND k.principal_id = sqlc.narg(key_scope)::text AND k.key = sqlc.narg(key)::text
    AND k.request_hash = sqlc.narg(key_hash)::bytea AND k.response_status IS NULL
    AND (k.call_id IS NULL OR k.call_id = @call_id::text)
  RETURNING k.key
)
INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id, approval_id,
                         session_id, client_id, access, chain, op, tier, outcome, rules, grants, started_at)
SELECT w.workspace_id, @id, @executor::text, @kind, @call_id::text, @connection_id, @connector, @broker_id, sqlc.narg(approval_id),
       sqlc.narg(session_id), sqlc.narg(client_id), sqlc.narg(access), @chain::text[], @op, @tier, @outcome, @rules::text[],
       ARRAY[@first_grant::bytea], @now::timestamptz
FROM workspaces w WHERE w.workspace_id = @workspace_id
  AND CASE WHEN sqlc.narg(key)::text IS NULL OR EXISTS (SELECT 1 FROM linked) THEN kelso_lease_live(@executor::text) ELSE false END;

-- name: CallStartAppend :execrows
-- Adds a grant before its request leaves. No row: the call was taken for lost, or its gateway's lease is over.
UPDATE call_starts SET grants = array_append(grants, @next_grant::bytea)
WHERE workspace_id = @workspace_id AND id = @id AND executor = @executor::text AND kelso_lease_live(executor);

-- name: CallStartEnd :execrows
-- The first statement of the transaction that records the call's end: who deletes the row owns the end.
DELETE FROM call_starts WHERE workspace_id = @workspace_id AND id = @id;

-- name: CallStartList :many
-- The recorded calls and who runs them, by id after @after.
SELECT s.id, s.executor FROM call_starts s
WHERE s.workspace_id = @workspace_id AND s.id > @after
  AND NOT EXISTS (SELECT 1 FROM service_question_calls q WHERE q.workspace_id = s.workspace_id
                  AND q.call_id = s.call_id AND q.status IN ('pending', 'executing') AND (q.drop_at > @now OR q.status = 'executing' AND kelso_lease_live(q.executor)))
ORDER BY s.id LIMIT @lim;

-- name: CallStartOldest :many
-- The recorded call that has run longest, and how many there are.
SELECT call_id, op, connection_id, executor, started_at, count(*) OVER () AS open FROM call_starts
WHERE workspace_id = @workspace_id
ORDER BY started_at, id LIMIT 1;

-- name: CallStartTake :many
-- Takes a call whose gateway is gone, to end it as unknown: the lease is checked again here, for the gateway may have
-- renewed it meanwhile. A record that somebody holds is passed over: its call may be ending, and one whose gateway lost its
-- network stays held until the database notices.
DELETE FROM call_starts s
WHERE s.workspace_id = @workspace_id AND NOT kelso_lease_live(s.executor)
  AND NOT EXISTS (SELECT 1 FROM service_question_calls q WHERE q.workspace_id = s.workspace_id
                  AND q.call_id = s.call_id AND q.status IN ('pending', 'executing') AND (q.drop_at > @now OR q.status = 'executing' AND kelso_lease_live(q.executor)))
  AND s.id IN (
  SELECT t.id FROM call_starts t WHERE t.workspace_id = @workspace_id AND t.id = @id AND t.executor = @executor::text
  FOR UPDATE SKIP LOCKED)
RETURNING *;

-- name: CallStartTakeOwn :many
-- Takes a call that this gateway itself has given up. No row: its end is recorded after all.
DELETE FROM call_starts s WHERE s.workspace_id = @workspace_id AND s.id = @id
  AND NOT EXISTS (SELECT 1 FROM service_question_calls q WHERE q.workspace_id = s.workspace_id
                  AND q.call_id = s.call_id AND q.status IN ('pending', 'executing'))
RETURNING s.*;

-- name: CallStartEntered :one
-- Whether the log has this very call's entry under the record's id: the record then came too late, from a commit nobody
-- waited for any more. An entry that was erased or pruned no longer names its call; the id is random, so it is this call's too.
SELECT EXISTS (SELECT 1 FROM audit_entries WHERE workspace_id = @workspace_id AND id = @id AND kind IN ('call', 'refusal')
  AND (entry IS NULL OR entry ->> 'call' = @call_id::text));

-- name: CallStartLockWait :exec
-- How long any statement of this transaction waits for a lock.
SELECT set_config('lock_timeout', @wait::text, true) FROM workspaces WHERE workspace_id = @workspace_id;

-- name: CallStartResume :execrows
-- Only the executor that claimed the service response can adopt its original call record. It retains the audit id
-- and every earlier grant; an old executor can no longer append to it.
UPDATE call_starts s SET executor = @executor::text
WHERE s.workspace_id = @workspace_id AND s.id = @id AND s.call_id = @call_id
  AND kelso_lease_live(@executor::text)
  AND EXISTS (SELECT 1 FROM service_question_calls q WHERE q.workspace_id = s.workspace_id
              AND q.call_id = s.call_id AND q.status = 'executing' AND q.executor = @executor::text);
