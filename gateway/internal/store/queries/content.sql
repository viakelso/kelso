-- Content release (gateway/internal/content; docs/design/08-approvals.md, Withheld-content release). Every query runs
-- inside store.WithWorkspace: row-level security limits it to the transaction's workspace, and each query also filters
-- by @workspace_id. Times come from the caller's clock (@now). Lookups that may find nothing are :many (zero or one
-- row), so callers outside store need no driver error types.

-- name: WithheldInsert :exec
INSERT INTO withheld_items (workspace_id, id, connection_id, session_id, call_id, subscription_id, event_id, path, reason,
                            value_enc, value_wdek, value_kref, created_at, expires_at, origin, way)
VALUES (@workspace_id, @id, @connection_id, sqlc.narg(session_id), sqlc.narg(call_id), sqlc.narg(subscription_id),
        sqlc.narg(event_id), @path, @reason, @value_enc, @value_wdek, @value_kref, @now, @expires_at, @origin, sqlc.narg(way));

-- name: WithheldGet :many
-- One withheld item with the owner of its subscription (event items), locked for the rest of the transaction.
SELECT sqlc.embed(w), s.root_principal_id AS sub_root, s.client AS sub_client, s.reader_session_id AS sub_reader
FROM withheld_items w LEFT JOIN subscriptions s ON s.workspace_id = w.workspace_id AND s.id = w.subscription_id
WHERE w.workspace_id = @workspace_id AND w.id = @id
FOR UPDATE OF w;

-- name: WithheldDelete :execrows
DELETE FROM withheld_items WHERE workspace_id = @workspace_id AND id = @id;

-- name: WithheldShred :execrows
-- Crypto-shreds expired values: the ciphertext and its wrapped DEK go; the row stays as a tombstone until purged.
UPDATE withheld_items SET value_enc = '\x'::bytea, value_wdek = '\x'::bytea, value_kref = '', shredded_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND expires_at <= @now AND shredded_at IS NULL;

-- name: WithheldPurge :execrows
-- Removes tombstones shredded before @before.
DELETE FROM withheld_items WHERE workspace_id = @workspace_id AND shredded_at IS NOT NULL AND shredded_at < @before::timestamptz;

-- name: SessionLineage :many
-- A work session and its ancestors (parent_session_id), nearest first, at most @depth of them.
WITH RECURSIVE up (id, parent_session_id, root_principal_id, depth) AS (
  SELECT ws.id, ws.parent_session_id, ws.root_principal_id, 1
  FROM work_sessions ws WHERE ws.workspace_id = @workspace_id AND ws.id = @id
  UNION ALL
  SELECT p.id, p.parent_session_id, p.root_principal_id, up.depth + 1
  FROM work_sessions p JOIN up ON p.id = up.parent_session_id
  WHERE p.workspace_id = @workspace_id AND up.depth < @depth::integer
)
SELECT id, root_principal_id FROM up ORDER BY depth;

-- name: ContentReleaseLockApproval :many
-- The approval's status, with its row locked until the transaction ends (see the approvals_release_denied trigger).
SELECT status FROM approvals WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ContentReleaseLink :exec
INSERT INTO content_releases (workspace_id, approval_id, withheld_id, session_id, requester, screen, created_at)
VALUES (@workspace_id, @approval_id, @withheld_id, sqlc.narg(session_id), @requester, @screen, @now)
ON CONFLICT (workspace_id, approval_id) DO NOTHING;

-- name: ContentReleaseOf :many
SELECT withheld_id, session_id, requester, screen FROM content_releases
WHERE workspace_id = @workspace_id AND approval_id = @approval_id;

-- name: ContentReleasePreview :many
-- The value an approval releases and the connection's screening configuration, for the approver's preview: read
-- without locks (a view never waits for an execution).
SELECT sqlc.embed(w), r.screen FROM content_releases r
JOIN withheld_items w ON w.workspace_id = r.workspace_id AND w.id = r.withheld_id
WHERE r.workspace_id = @workspace_id AND r.approval_id = @approval_id;

-- name: SessionEventInsert :exec
INSERT INTO content_session_events (workspace_id, session_id, event_id, expires_at)
VALUES (@workspace_id, @session_id, @event_id, @expires_at)
ON CONFLICT (workspace_id, session_id, event_id) DO UPDATE SET expires_at = GREATEST(content_session_events.expires_at, EXCLUDED.expires_at);

-- name: SessionEventNamed :one
SELECT EXISTS (SELECT 1 FROM content_session_events
               WHERE workspace_id = @workspace_id AND session_id = @session_id AND event_id = @event_id AND expires_at > @now);

-- name: SessionEventSweep :execrows
DELETE FROM content_session_events WHERE workspace_id = @workspace_id AND expires_at <= @now;
