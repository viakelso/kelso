-- OAuth sign-ins the gateway began and their outcomes. Every query filters by workspace_id explicitly; row-level
-- security is the second line of defence.

-- name: OAuthFlowBegin :exec
INSERT INTO oauth_flows (workspace_id, flow_id, principal_id, connection_id, state_hash, scopes, expires_at, created_at)
VALUES (@workspace_id, @flow_id, @principal_id, @connection_id, @state_hash, @scopes, @expires_at, @now);

-- name: OAuthFlowLive :one
-- Counts a workspace's flows whose state hasn't expired (the cap on flows in progress).
SELECT count(*) FROM oauth_flows WHERE workspace_id = @workspace_id AND expires_at > @now;

-- name: OAuthFlowByState :one
-- The flow a callback's state belongs to, for its connection.
SELECT * FROM oauth_flows
WHERE workspace_id = @workspace_id AND state_hash = @state_hash AND connection_id = @connection_id;

-- name: OAuthFlowBegun :one
-- Whether a state is one the gateway handed out that still waits for its callback.
SELECT EXISTS (SELECT 1 FROM oauth_flows WHERE workspace_id = @workspace_id AND state_hash = @state_hash
  AND expires_at > @now AND (result IS NULL OR provisional));

-- name: OAuthFlowFinish :execrows
-- Records how the flow ended, once: a replayed callback doesn't change it. A @provisional outcome (a denial on an
-- instance that didn't hand out the state, which nothing checked) is the exception: a checked outcome that arrives
-- later replaces it, and another provisional one doesn't.
UPDATE oauth_flows SET result = @result::text, reason = sqlc.narg(reason)::text, detail = sqlc.narg(detail)::text, done_at = @now::timestamptz,
                       provisional = @provisional::boolean
WHERE workspace_id = @workspace_id AND state_hash = @state_hash AND connection_id = @connection_id
  AND (result IS NULL OR (provisional AND NOT @provisional::boolean));

-- name: OAuthFlowGet :one
-- A flow, for the principal that began it and its connection only.
SELECT * FROM oauth_flows
WHERE workspace_id = @workspace_id AND flow_id = @flow_id AND principal_id = @principal_id AND connection_id = @connection_id;

-- name: OAuthFlowSweep :execrows
-- Deletes a workspace's flows whose outcome was kept long enough (@before: the state expired before it).
DELETE FROM oauth_flows WHERE workspace_id = @workspace_id AND expires_at <= @before;
