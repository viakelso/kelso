-- A person's session and each viewer are changed only while holding its profile's lock.

-- name: BrowserPersonSessionInsert :exec
INSERT INTO browser_sessions (workspace_id, id, connection_id, person_id, purpose, start_url, length_s, state, created_at, queued_at)
VALUES (@workspace_id, @id, @connection_id, @person_id::text, 'sign_in', 'about:blank', @length_s, 'waiting', @now, @now);

-- name: BrowserPersonRecordInsert :exec
INSERT INTO browser_person_sessions (workspace_id, session_id, user_id, web_session, login_family, scopes, clean, ends_at)
VALUES (@workspace_id, @id, @person_id, sqlc.narg(web_session), sqlc.narg(login_family), @scopes::text[], @clean::boolean, @ends_at);

-- name: BrowserPersonSessionGet :many
SELECT * FROM browser_person_sessions WHERE workspace_id = @workspace_id AND session_id = @session_id;

-- name: BrowserPersonSessionSaved :exec
UPDATE browser_person_sessions SET saved_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND session_id = @session_id AND saved_at IS NULL;

-- name: BrowserViewerInsert :exec
INSERT INTO browser_viewers (workspace_id, id, session_id, user_id, control, secret_hash, expires_at, web_session, login_family, scopes, constraints, login_ends_at)
VALUES (@workspace_id, @id, @session_id, @user_id, @control, @secret_hash, @expires_at, sqlc.narg(web_session), sqlc.narg(login_family), @scopes::text[], @constraints, sqlc.narg(login_ends_at));

-- name: BrowserViewerGet :many
SELECT v.*, s.connection_id, s.state AS session_state, s.person_id FROM browser_viewers v
JOIN browser_sessions s ON s.workspace_id = v.workspace_id AND s.id = v.session_id
WHERE v.workspace_id = @workspace_id AND v.id = @id;

-- name: BrowserViewerUse :execrows
UPDATE browser_viewers SET used_at = @now::timestamptz, client_address = @client_address::text
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL AND ended_at IS NULL AND expires_at > @now;

-- name: BrowserViewersEnd :many
UPDATE browser_viewers SET ended_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND session_id = @session_id AND ended_at IS NULL
RETURNING id;

-- name: BrowserPersonLatest :many
SELECT s.* FROM browser_sessions s
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.person_id = @person_id::text
ORDER BY s.created_at DESC, s.place DESC LIMIT 1;

-- name: BrowserProfileUsed :one
-- Whether a browser ever ran on the profile: its host confirmed one for a session.
SELECT EXISTS (SELECT 1 FROM browser_sessions s
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.turn_at IS NOT NULL)::boolean;

-- name: BrowserViewerEnd :exec
UPDATE browser_viewers SET ended_at = coalesce(ended_at, @now::timestamptz)
WHERE workspace_id = @workspace_id AND id = @id;
