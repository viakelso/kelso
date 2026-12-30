-- Browser sessions (gateway/internal/browsers; docs/design/38-browser-sessions.md). Whoever changes a profile's session or
-- wanted state holds the lock of BrowserProfileLock, so everything about one profile happens one after the other.

-- name: BrowserProfileLock :many
SELECT * FROM browser_profiles WHERE workspace_id = @workspace_id AND connection_id = @connection_id FOR UPDATE;

-- name: BrowserProfileGet :many
SELECT * FROM browser_profiles WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileInsert :exec
INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes)
VALUES (@workspace_id, @connection_id, @hosts, @max_file_bytes);

-- name: BrowserProfileSet :exec
-- The wanted state with its number, the session that has the profile and its lease, in one step.
UPDATE browser_profiles SET number = @number, want = sqlc.narg(want), session_id = sqlc.narg(session_id), lease_end = sqlc.narg(lease_end)
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileConnection :many
-- The profile's connection and its host's status.
SELECT sqlc.embed(c), h.status AS host_status, h.connection AS host_connection FROM connections c
JOIN browser_hosts h ON h.workspace_id = c.workspace_id AND h.id = c.browser_host_id
WHERE c.workspace_id = @workspace_id AND (c.id = @ref OR c.label = @ref);

-- name: BrowserConnectionHost :many
-- The browser host of any connection, null for one of a broker.
SELECT browser_host_id FROM connections WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserProfilesOfHost :many
SELECT p.connection_id FROM browser_profiles p
JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
WHERE p.workspace_id = @workspace_id AND c.browser_host_id = @host_id::text ORDER BY p.connection_id;

-- name: BrowserProfilesDue :many
-- Profiles whose lease has run out, or with a session that has waited too long.
SELECT p.connection_id FROM browser_profiles p
WHERE p.workspace_id = @workspace_id AND (p.lease_end <= @now::timestamptz OR EXISTS (
  SELECT 1 FROM browser_sessions s WHERE s.workspace_id = p.workspace_id AND s.connection_id = p.connection_id
    AND s.state = 'waiting' AND s.turn_at IS NULL AND s.queued_at <= @queued_before::timestamptz))
ORDER BY p.connection_id;

-- name: BrowserHostGet :many
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserHostConnected :one
UPDATE browser_hosts SET connection = connection + 1 WHERE workspace_id = @workspace_id AND id = @id RETURNING connection;

-- name: BrowserHostLock :many
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: BrowserHostSetEvents :exec
UPDATE browser_hosts SET events_stored = @events_stored WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionInsert :exec
INSERT INTO browser_sessions (workspace_id, id, connection_id, family_id, work_session_id, purpose, start_url, length_s, state,
                              created_at)
VALUES (@workspace_id, @id, @connection_id, @family_id, @work_session_id, @purpose, @start_url, @length_s, 'asked',
        @now);

-- name: BrowserSessionGet :many
SELECT * FROM browser_sessions WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionsQueued :many
-- The queue, without the session that has the profile.
SELECT s.* FROM browser_sessions s
JOIN browser_profiles p ON p.workspace_id = s.workspace_id AND p.connection_id = s.connection_id
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.state = 'waiting'
  AND s.id IS DISTINCT FROM p.session_id
ORDER BY s.queued_at, s.place;

-- name: BrowserSessionsQueuedBy :one
-- How many in the queue are of the person who is at the root of a token family, with any of their agents.
SELECT count(*) FROM browser_sessions s
JOIN browser_profiles p ON p.workspace_id = s.workspace_id AND p.connection_id = s.connection_id
JOIN token_families f ON f.workspace_id = s.workspace_id AND f.id = s.family_id
JOIN token_families own ON own.workspace_id = f.workspace_id AND own.root_principal_id = f.root_principal_id
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.state = 'waiting'
  AND s.id IS DISTINCT FROM p.session_id AND own.id = @family_id;

-- name: BrowserSessionQueue :execrows
UPDATE browser_sessions SET state = 'waiting', queued_at = @now::timestamptz, approval_id = sqlc.narg(approval_id)
WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked';

-- name: BrowserSessionAsked :exec
-- The approval that a session waits for.
UPDATE browser_sessions SET approval_id = @approval_id::text
WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked' AND approval_id IS NULL;

-- name: BrowserSessionsNotApproved :exec
-- Ends the sessions whose approval has ended without opening them, or only the one with this id.
UPDATE browser_sessions s SET state = 'ended', end_reason = 'approval_' || a.status, ended_at = @now::timestamptz
FROM approvals a
WHERE s.workspace_id = @workspace_id AND s.state = 'asked' AND (sqlc.narg(id)::text IS NULL OR s.id = sqlc.narg(id))
  AND a.workspace_id = s.workspace_id AND a.id = s.approval_id
  AND a.status IN ('denied', 'expired', 'cancelled', 'failed', 'unknown');

-- name: BrowserSessionSet :exec
UPDATE browser_sessions SET state = @state, turn_at = sqlc.narg(turn_at), active_at = sqlc.narg(active_at),
                            person_since = sqlc.narg(person_since), person_ms = @person_ms
WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionEnding :exec
UPDATE browser_sessions SET state = 'ending', end_reason = @reason::text
WHERE workspace_id = @workspace_id AND id = @id AND state NOT IN ('ending', 'ended');

-- name: BrowserSessionEnded :exec
-- The reason it was ending for stays.
UPDATE browser_sessions SET state = 'ended', end_reason = coalesce(end_reason, @reason::text), ended_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND state <> 'ended';

-- name: BrowserSessionForget :exec
-- One that was asked for and that nobody can approve any more.
DELETE FROM browser_sessions WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked';

-- name: BrowserSessionsForgetAsked :exec
DELETE FROM browser_sessions WHERE workspace_id = @workspace_id AND state = 'asked' AND created_at < @before::timestamptz;
