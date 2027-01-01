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
       coalesce(a.automation, 'automated')::text AS automation,
       coalesce(a.mint_taint_floor, 'high')::text AS mint_taint_floor,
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

-- name: InsertManagedWorkspace :execrows
-- None when the app has a workspace with this external_id that isn't deleted.
INSERT INTO managed_workspaces (workspace_id, app_id, external_id, state, created_at, changed_at, unsettled_since, next_settle,
  policy_read, policy_write, policy_outward, policy_high_risk)
VALUES (@workspace_id, @app_id, @external_id::text, 'creating', @now, @now, @now, @next_settle, @read, @write, @outward, @high_risk)
ON CONFLICT (app_id, external_id) WHERE state <> 'deleted' DO NOTHING;

-- name: GetManagedWorkspace :one
SELECT * FROM managed_workspaces WHERE workspace_id = @workspace_id AND app_id = @app_id;

-- name: GetManagedWorkspaceForUpdate :one
SELECT * FROM managed_workspaces WHERE workspace_id = @workspace_id AND app_id = @app_id FOR UPDATE;

-- name: GetManagedWorkspaceByExternalID :one
SELECT * FROM managed_workspaces WHERE app_id = @app_id AND external_id = @external_id::text AND state <> 'deleted';

-- name: ListManagedWorkspaces :many
-- Oldest first, after the workspace @after, which is empty for the first page. A deleted one has no external_id to be found by.
SELECT * FROM managed_workspaces w
WHERE w.app_id = @app_id
  AND (@external_id::text = '' OR w.external_id = @external_id::text)
  AND (@state::text = '' OR @state::text =
       CASE WHEN w.state = 'active' AND (w.suspended_by_app OR w.suspended_by_operator) THEN 'suspended' ELSE w.state END)
  AND (@after::text = '' OR (w.created_at, w.workspace_id) >
       (SELECT a.created_at, a.workspace_id FROM managed_workspaces a WHERE a.workspace_id = @after::text AND a.app_id = @app_id))
ORDER BY w.created_at, w.workspace_id LIMIT @lim;

-- name: SetManagedPolicy :one
UPDATE managed_workspaces SET policy_read = @read, policy_write = @write, policy_outward = @outward, policy_high_risk = @high_risk,
  policy_seq = policy_seq + 1, changed_at = @now, unsettled_since = coalesce(unsettled_since, @now),
  next_settle = @next_settle, settle_tries = 0
WHERE workspace_id = @workspace_id RETURNING *;

-- name: ListUnsettledWorkspaces :many
-- Those that are due, in that order. One in deletion is left alone: settling would write what is being removed.
SELECT workspace_id, unsettled_since, next_settle, settle_tries FROM managed_workspaces
WHERE next_settle <= @now AND state IN ('creating', 'active') ORDER BY next_settle, workspace_id LIMIT @lim;

-- name: PostponeSettling :execrows
-- None when another gateway took it up, the app chose again or it is finished.
UPDATE managed_workspaces SET next_settle = @next_settle, settle_tries = settle_tries + 1
WHERE workspace_id = @workspace_id AND next_settle = @seen;

-- name: GetUnsettledWorkspace :one
SELECT * FROM managed_workspaces WHERE workspace_id = @workspace_id AND unsettled_since IS NOT NULL AND state IN ('creating', 'active');

-- name: SettleManagedWorkspace :execrows
-- None when the app chose again meanwhile. One that isn't active stays unfinished: it still needs its store, now or after a restore.
UPDATE managed_workspaces SET unsettled_since = CASE WHEN state <> 'active' THEN unsettled_since END,
  next_settle = CASE WHEN state <> 'active' THEN next_settle END, settle_tries = CASE WHEN state <> 'active' THEN settle_tries ELSE 0 END
WHERE workspace_id = @workspace_id AND policy_seq = @policy_seq;

-- name: ActivateManagedWorkspace :many
-- None when it isn't being created any more, or has no store in a pool that stands. It stays unfinished until its policy is
-- looked at once more.
UPDATE managed_workspaces w SET state = 'active', changed_at = @now, next_settle = @now, settle_tries = 0,
  waits_for_job = NULL, job_waits_since = NULL, job_failures = 0
FROM pool_stores s JOIN broker_pools p ON p.id = s.pool_id
WHERE w.workspace_id = @workspace_id AND w.state = 'creating' AND w.unsettled_since IS NOT NULL
  AND s.workspace_id = w.workspace_id AND s.app_id = w.app_id AND s.state = 'active' AND p.status = 'active'
RETURNING s.pool_id;

-- name: CreationWaitsForJob :exec
-- A workspace that is being created has its store and waits for a background job, since @since unless it waited for that job before.
-- It is due again at once: each gateway tries it when it looks next, because one where the job has had its round is enough.
UPDATE managed_workspaces SET job_waits_since = CASE WHEN waits_for_job = @job::text THEN job_waits_since ELSE @since::timestamptz END,
  waits_for_job = @job::text, job_failures = @failures, next_settle = @now::timestamptz
WHERE workspace_id = @workspace_id AND state = 'creating';

-- name: StoresOfManaged :many
-- Which pool has, or is to make, the stores of these workspaces. broker_id is the workspace's broker, empty before its store is enrolled.
SELECT s.workspace_id, s.pool_id, s.state, coalesce(s.broker_id, '')::text AS broker_id, p.status AS pool_status, p.connected_at FROM pool_stores s JOIN broker_pools p ON p.id = s.pool_id
WHERE s.workspace_id = ANY(@workspaces::text[]);

-- name: FinishCreatingNow :exec
-- Something that creations wait for is there: a store for this workspace, or a pool for all (no @workspace_id).
-- One in deletion can be restored, and goes on then.
UPDATE managed_workspaces SET next_settle = @now::timestamptz, settle_tries = 0
WHERE state IN ('creating', 'deleting') AND next_settle > @now::timestamptz AND (@workspace_id::text = '' OR workspace_id = @workspace_id::text);

-- name: SuspendManagedByApp :one
-- A higher number of stops ends for good what began before (37 The ceiling and the stop).
UPDATE managed_workspaces SET suspended_by_app = true, stops = stops + 1, changed_at = @now WHERE workspace_id = @workspace_id RETURNING *;

-- name: ResumeManagedByApp :one
UPDATE managed_workspaces SET suspended_by_app = false, changed_at = @now WHERE workspace_id = @workspace_id RETURNING *;

-- name: AnyManagedWorkspace :one
-- For the operator alone: whichever app runs it.
SELECT * FROM managed_workspaces WHERE workspace_id = @workspace_id FOR UPDATE;

-- name: SuspendManagedByOperator :one
-- As SuspendManagedByApp.
UPDATE managed_workspaces SET suspended_by_operator = true, stops = stops + 1, changed_at = @now WHERE workspace_id = @workspace_id RETURNING *;

-- name: ResumeManagedByOperator :one
UPDATE managed_workspaces SET suspended_by_operator = false, changed_at = @now WHERE workspace_id = @workspace_id RETURNING *;

-- name: ManagedRemovals :many
-- What the records of the deletions of these workspaces say so far. log_after is until when the audit log stays at least.
SELECT workspace_id, rows_removed_at, log_after, credentials, credentials_destroyed_at, scheduled_left, scheduled_items, service_access FROM workspace_removals
WHERE workspace_id = ANY(@workspaces::text[]) AND state <> 'open';
