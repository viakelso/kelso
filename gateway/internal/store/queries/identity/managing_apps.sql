-- Managing apps and their keys (37 The ceiling and the stop, Keys).

-- name: InsertManagingApp :exec
INSERT INTO managing_apps (id, name, status, automation, mint_taint_floor, steering, scopes, connectors, operations,
  raw_http, raw_graphql, mcp_tools, loosest_read, loosest_write, loosest_outward, loosest_high_risk,
  users_per_hour, destructions_per_hour, without_grace, created_at, changed_at)
VALUES (@id, @name, 'active', @automation, @mint_taint_floor, @steering, @scopes, @connectors, @operations,
  @raw_http, @raw_graphql, @mcp_tools, @loosest_read, @loosest_write, @loosest_outward, @loosest_high_risk,
  @users_per_hour, @destructions_per_hour, @without_grace, @now, @now);

-- name: GetManagingApp :one
SELECT * FROM managing_apps WHERE id = @id;

-- name: GetManagingAppForUpdate :one
-- Every change of an app or its keys holds this row, so two at once can't add a third key or both see the old ceiling.
SELECT * FROM managing_apps WHERE id = @id FOR UPDATE;

-- name: ListManagingApps :many
SELECT * FROM managing_apps ORDER BY created_at, id;

-- name: UpdateManagingAppCeiling :exec
UPDATE managing_apps
SET automation = @automation, mint_taint_floor = @mint_taint_floor, steering = @steering, scopes = @scopes,
    connectors = @connectors, operations = @operations, raw_http = @raw_http, raw_graphql = @raw_graphql,
    mcp_tools = @mcp_tools, loosest_read = @loosest_read, loosest_write = @loosest_write,
    loosest_outward = @loosest_outward, loosest_high_risk = @loosest_high_risk, users_per_hour = @users_per_hour,
    destructions_per_hour = @destructions_per_hour, without_grace = @without_grace,
    narrowings = narrowings + CASE WHEN @narrowed::boolean THEN 1 ELSE 0 END, changed_at = @now
WHERE id = @id;

-- name: StopManagingApp :one
-- The number grows with the stop, in one statement. No row: the app is stopped already.
UPDATE managing_apps SET status = 'stopped', stops = stops + 1, changed_at = @now
WHERE id = @id AND status = 'active'
RETURNING stops;

-- name: StartManagingApp :execrows
UPDATE managing_apps SET status = 'active', changed_at = @now WHERE id = @id AND status = 'stopped';

-- name: InsertManagingAppKey :exec
INSERT INTO managing_app_keys (app_id, kid, key_set, jwk, thumbprint, added_at)
VALUES (@app_id, @kid, @key_set, @jwk, @thumbprint, @added_at);

-- name: ListManagingAppKeys :many
SELECT * FROM managing_app_keys WHERE app_id = @app_id ORDER BY added_at, kid;

-- name: RetireManagingAppKey :execrows
UPDATE managing_app_keys SET retired_at = @now::timestamptz WHERE app_id = @app_id AND kid = @kid AND retired_at IS NULL;

-- name: GetManagingAppStanding :one
-- What the live check for the management routes needs, of one moment. No row: the app has no such working manage key.
SELECT a.status, kelso_history()::text AS history FROM managing_apps a
JOIN managing_app_keys k ON k.app_id = a.id AND k.kid = @kid AND k.key_set = 'manage' AND k.retired_at IS NULL
WHERE a.id = @id;

-- name: HoldManagingAppForOrder :one
-- Keeps the app, its keys and its ceiling as they are until the order that asks is recorded: every change of them holds this row
-- for itself. Whether the key stands is asked afterwards, in a statement of its own, which sees what it waited for here.
SELECT status, without_grace FROM managing_apps WHERE id = @id FOR SHARE;

-- name: ManageKeyStands :one
SELECT EXISTS (SELECT 1 FROM managing_app_keys WHERE app_id = @app_id AND kid = @kid AND key_set = 'manage' AND retired_at IS NULL)::bool;

-- name: SpendManagingAppJTI :execrows
-- 0: it was used before.
INSERT INTO managing_app_jtis (app_id, kind, jti_hash, expires_at) VALUES (@app_id, @kind, @jti_hash, @expires_at)
ON CONFLICT DO NOTHING;

-- name: PruneManagingAppJTIs :exec
-- SKIP LOCKED: two requests at once would otherwise wait for each other in different orders.
DELETE FROM managing_app_jtis j USING (
  SELECT x.app_id, x.kind, x.jti_hash FROM managing_app_jtis x WHERE x.app_id = @app_id AND x.expires_at <= @now
  ORDER BY x.expires_at LIMIT 100 FOR UPDATE SKIP LOCKED) old
WHERE j.app_id = old.app_id AND j.kind = old.kind AND j.jti_hash = old.jti_hash;

-- name: KeepManagingAppPlace :execrows
-- Whoever is counted already keeps the place for another hour. 0: not counted within the hour.
UPDATE managing_app_counts SET last_at = greatest(last_at, @now::timestamptz)
WHERE app_id = @app_id AND limited = @limited AND counted = @counted AND last_at > @since::timestamptz;

-- name: TakeManagingAppPlace :exec
INSERT INTO managing_app_counts (app_id, limited, counted, last_at) VALUES (@app_id, @limited, @counted, @now);

-- name: PruneManagingAppCounts :exec
-- The caller holds the app's row.
DELETE FROM managing_app_counts WHERE app_id = @app_id AND limited = @limited AND last_at <= @since;

-- name: ManagingAppPlaces :one
-- How many places are taken, and when the last of those was used that must end before one is free under the limit. The caller
-- holds the app's row.
SELECT count(*)::bigint AS taken,
       coalesce((array_agg(last_at ORDER BY last_at DESC))[@most::integer], 'epoch')::timestamptz AS free_after
FROM managing_app_counts WHERE app_id = @app_id AND limited = @limited;

-- name: ManagingAppAlerted :execrows
-- 1: the operator wasn't told of this limit within the hour, and is told now.
UPDATE managing_apps
SET users_alerted_at = CASE WHEN @limited::text = 'users' THEN @now::timestamptz ELSE users_alerted_at END,
    destructions_alerted_at = CASE WHEN @limited = 'destructions' THEN @now ELSE destructions_alerted_at END
WHERE id = @id AND coalesce(CASE WHEN @limited = 'users' THEN users_alerted_at ELSE destructions_alerted_at END, '-infinity') <= @since::timestamptz;

-- name: GetManagedRestoreCutoff :one
SELECT kelso_restored_at()::timestamptz AS restored_at;
