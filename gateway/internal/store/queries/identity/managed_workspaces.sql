-- Managed workspaces (37 The ceiling and the stop): what the live check asks this side.

-- name: GetManagedStanding :one
-- Everything the live check needs from this side, in one statement: app, stop, state and ceiling are of one moment, and so
-- is the sum of the stops. Always one row; app_id is empty when no app runs the workspace. act_kids are the act keys that work.
-- removing and final are of the deletion's record, which an ordinary workspace has too.
SELECT kelso_history()::text AS history,
       coalesce(w.app_id, '')::text AS app_id,
       coalesce(a.status, '')::text AS app_status,
       coalesce(w.state, '')::text AS state,
       coalesce(w.suspended_by_app, false)::boolean AS suspended_by_app,
       coalesce(w.suspended_by_operator, false)::boolean AS suspended_by_operator,
       coalesce(w.deleted_by, '')::text AS deleted_by,
       w.restorable_until,
       (coalesce(a.stops, 0) + coalesce(w.stops, 0))::bigint AS epoch,
       coalesce(a.narrowings, 0)::bigint AS narrowings,
       coalesce(d.state <> 'open', false)::boolean AS removing,
       (d.final_at IS NOT NULL)::boolean AS final,
       coalesce(a.steering, 'ask')::text AS steering,
       coalesce(a.scopes, '{}')::text[] AS scopes,
       coalesce(a.connectors, '{}')::text[] AS connectors,
       coalesce(a.operations, '{}')::text[] AS operations,
       coalesce(a.raw_http, false)::boolean AS raw_http,
       coalesce(a.raw_graphql, false)::boolean AS raw_graphql,
       coalesce(a.mcp_tools, false)::boolean AS mcp_tools,
       coalesce(a.loosest_read, 'deny')::text AS loosest_read,
       coalesce(a.loosest_write, 'deny')::text AS loosest_write,
       coalesce(a.loosest_outward, 'deny')::text AS loosest_outward,
       coalesce(a.loosest_high_risk, 'deny')::text AS loosest_high_risk,
       ARRAY(SELECT k.kid FROM managing_app_keys k
             WHERE k.app_id = w.app_id AND k.key_set = 'act' AND k.retired_at IS NULL ORDER BY k.kid)::text[] AS act_kids
FROM (SELECT @workspace_id::text AS id) asked
LEFT JOIN managed_workspaces w ON w.workspace_id = asked.id
LEFT JOIN managing_apps a ON a.id = w.app_id
LEFT JOIN workspace_removals d ON d.workspace_id = asked.id;

-- name: GetIdentityHistory :one
-- The database's history by this side.
SELECT kelso_history()::text AS history;

-- name: ManagedChanges :many
-- When each managed workspace and its app were last changed.
SELECT w.workspace_id, w.changed_at AS workspace_changed, a.changed_at AS app_changed
FROM managed_workspaces w JOIN managing_apps a ON a.id = w.app_id
WHERE w.state <> 'deleted';

-- name: ManagedWorkspacesOf :many
-- An app's workspaces that still have rows, by id, after a cursor.
SELECT workspace_id FROM managed_workspaces
WHERE app_id = @app_id AND state <> 'deleted' AND workspace_id > @after ORDER BY workspace_id LIMIT @lim;
