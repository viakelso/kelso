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
