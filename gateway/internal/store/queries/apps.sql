-- Registered app clients (ADR-0031; 11 Tables: apps, oauth_clients, oauth_client_jtis, app_consents). Every query
-- filters by workspace_id explicitly; row-level security is the second line of defence. An app's identity lives in
-- apps, its registration in oauth_clients; both rows are written together. Assertion ids are stored only as SHA-256
-- hashes.

-- ---------------------------------------------------------------------------------------------------------------
-- Registrations
-- ---------------------------------------------------------------------------------------------------------------

-- name: AppInsert :exec
INSERT INTO apps (workspace_id, id, name, client_id, redirect_uris, client_auth_method, jwks_url, status, created_at)
VALUES (@workspace_id, @id, @name, @client_id, @redirect_uris, 'private_key_jwt', sqlc.narg(jwks_url), 'active', @created_at);

-- name: AppInsertClient :exec
INSERT INTO oauth_clients (
  workspace_id, app_id, jwks, jwks_url, grants, scopes, max_level, automation, mint_taint_floor, changed_by, created_at,
  updated_at, signed_approval_decisions, approval_max_age, without_agent_at, without_agent_by)
VALUES (
  @workspace_id, @app_id, sqlc.narg(jwks), sqlc.narg(jwks_url), @grants, @scopes, @max_level, sqlc.narg(automation),
  @mint_taint_floor, @changed_by, @created_at, @created_at, @signed_approval_decisions, sqlc.narg(approval_max_age),
  sqlc.narg(without_agent_at), sqlc.narg(without_agent_by));

-- name: AppGet :one
SELECT sqlc.embed(a), sqlc.embed(c)
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.id = @id;

-- name: AppGetForUpdate :one
SELECT sqlc.embed(a), sqlc.embed(c)
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.id = @id
FOR UPDATE OF a, c;

-- name: AppGetByClientID :one
SELECT sqlc.embed(a), sqlc.embed(c)
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.client_id = @client_id;

-- name: AppList :many
-- A page of registrations in id order after @after ('' for the first page).
SELECT sqlc.embed(a), sqlc.embed(c)
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.id > @after
ORDER BY a.id
LIMIT @lim;

-- name: AppInboxClients :many
-- The client ids of the active apps that may read every approval their person may decide: signed_approval_decisions
-- on and @scope (approvals:read_all) in their scopes (35 Client approvals).
SELECT a.client_id
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.status = 'active' AND c.signed_approval_decisions
  AND @scope::text = ANY(c.scopes)
ORDER BY a.client_id;

-- name: AppSetKeysLogged :exec
-- The digest of the key set an app.keys_seen entry just logged; changes nothing the app's ETag covers.
UPDATE oauth_clients SET keys_logged = @keys_logged
WHERE workspace_id = @workspace_id AND app_id = @app_id;

-- name: AppUpdate :exec
UPDATE apps SET name = @name, redirect_uris = @redirect_uris, jwks_url = sqlc.narg(jwks_url), status = @status
WHERE workspace_id = @workspace_id AND id = @id;

-- name: AppUpdateClient :exec
UPDATE oauth_clients
SET jwks = sqlc.narg(jwks), jwks_url = sqlc.narg(jwks_url), grants = @grants, scopes = @scopes, max_level = @max_level,
    automation = sqlc.narg(automation), mint_taint_floor = @mint_taint_floor, changed_by = @changed_by,
    updated_at = @updated_at, signed_approval_decisions = @signed_approval_decisions,
    approval_max_age = sqlc.narg(approval_max_age), without_agent_at = sqlc.narg(without_agent_at),
    without_agent_by = sqlc.narg(without_agent_by)
WHERE workspace_id = @workspace_id AND app_id = @app_id;

-- ---------------------------------------------------------------------------------------------------------------
-- Client assertions (private_key_jwt replay protection)
-- ---------------------------------------------------------------------------------------------------------------

-- name: AppPruneClientJTIs :exec
DELETE FROM oauth_client_jtis WHERE workspace_id = @workspace_id AND app_id = @app_id AND expires_at < @now;

-- name: AppSpendClientJTI :execrows
-- Records an assertion's jti until its exp; zero rows means the jti was seen before.
INSERT INTO oauth_client_jtis (workspace_id, app_id, jti_hash, expires_at)
VALUES (@workspace_id, @app_id, @jti_hash, @expires_at)
ON CONFLICT (workspace_id, app_id, jti_hash) DO NOTHING;

-- ---------------------------------------------------------------------------------------------------------------
-- Consents
-- ---------------------------------------------------------------------------------------------------------------

-- name: AppUpsertConsent :exec
INSERT INTO app_consents (workspace_id, user_id, app_id, scopes, connections, rules, consented_at)
VALUES (@workspace_id, @user_id, @app_id, @scopes, @connections, coalesce(@rules::text[], '{}'), @consented_at)
ON CONFLICT (workspace_id, user_id, app_id)
DO UPDATE SET scopes = EXCLUDED.scopes, connections = EXCLUDED.connections, rules = EXCLUDED.rules,
  consented_at = EXCLUDED.consented_at;

-- name: AppGetConsentForUpdate :one
-- A change of one consent (a connection or a rule added or removed) reads it FOR UPDATE: a redemption or a refresh
-- holding it FOR SHARE finishes first, and the change sees the family it created.
SELECT * FROM app_consents WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id FOR UPDATE;

-- name: AppSetConsentChoice :exec
UPDATE app_consents SET connections = @connections, rules = @rules
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id;

-- name: AppRuleConsents :many
-- The user's consents to active apps with a rule for a connector, in app order: what a new connection of it joins.
SELECT c.app_id, a.name
FROM app_consents c JOIN apps a ON a.workspace_id = c.workspace_id AND a.id = c.app_id
WHERE c.workspace_id = @workspace_id AND c.user_id = @user_id AND a.status = 'active' AND @connector::text = ANY(c.rules)
ORDER BY c.app_id;

-- name: AppSyncFamilies :exec
-- Writes the consent's connections to the constraint of the app's own families for the user (05 Act chains: every
-- verification reads it, so the change takes effect at once). A family the app exchanged for another resource holds
-- no list unless it asked for one, so it follows. The agents the app minted hold their own list inside it: a removed
-- connection leaves them too, an added one doesn't reach them.
UPDATE token_families f
SET constraints = jsonb_set(f.constraints, '{connections}', to_jsonb(c.connections)),
    constraints_version = f.constraints_version + 1
FROM app_consents c
WHERE c.workspace_id = @workspace_id AND c.user_id = @user_id AND c.app_id = @app_id
  AND f.workspace_id = c.workspace_id AND f.app_id = c.app_id AND f.root_principal_id = c.user_id
  AND f.revoked_at IS NULL AND f.constraints -> 'connections' IS DISTINCT FROM to_jsonb(c.connections);

-- name: AppGetConsent :one
SELECT * FROM app_consents WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id;

-- name: AppGetConsentForShare :one
-- A redemption or a refresh reads the consent and the app FOR SHARE: a revocation or a disable waits for it, then
-- sees the family it created.
SELECT * FROM app_consents WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id FOR SHARE;

-- name: AppGetForShare :one
SELECT sqlc.embed(a), sqlc.embed(c)
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.id = @id
FOR SHARE OF a, c;

-- name: AppListUserConsents :many
SELECT c.app_id, a.name, c.scopes, c.connections, c.rules, c.consented_at
FROM app_consents c JOIN apps a ON a.workspace_id = c.workspace_id AND a.id = c.app_id
WHERE c.workspace_id = @workspace_id AND c.user_id = @user_id AND a.status = 'active'
ORDER BY c.app_id;

-- name: AppDeleteConsent :execrows
DELETE FROM app_consents WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id;

-- name: AppDeleteConsents :many
-- Removes every consent to an app (disable) and returns the users who had one.
DELETE FROM app_consents WHERE workspace_id = @workspace_id AND app_id = @app_id
RETURNING user_id;

-- name: AppConsentConnections :many
-- The connections a user may let an app use: the workspace's active shared connections and the user's own personal
-- ones, in label order.
SELECT id, label, connector FROM connections
WHERE workspace_id = @workspace_id AND status = 'active' AND (scope = 'shared' OR owner_user_id = @user_id::text)
ORDER BY label, id;

-- ---------------------------------------------------------------------------------------------------------------
-- Token families of an app
-- ---------------------------------------------------------------------------------------------------------------

-- name: AppRevokeFamilies :many
-- Revokes every family issued to an app (for one root user, or for every user when @root is NULL) and their
-- descendants (the agents the app minted), and returns the ids it revoked.
WITH RECURSIVE tree AS (
  SELECT f.id, 0 AS hop FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.app_id = @app_id
    AND (sqlc.narg(root)::text IS NULL OR f.root_principal_id = sqlc.narg(root)::text)
  UNION ALL
  SELECT f.id, t.hop + 1
  FROM token_families f
  JOIN tree t ON f.parent_family_id = t.id
  WHERE f.workspace_id = @workspace_id AND t.hop < 16
)
UPDATE token_families tf SET revoked_at = @revoked_at, revoked_reason = @reason
WHERE tf.workspace_id = @workspace_id AND tf.id IN (SELECT tree.id FROM tree) AND tf.revoked_at IS NULL
RETURNING tf.id;

-- name: AppIssuedTo :one
-- Whether any family of an app was ever issued to a user (index token_families_app).
SELECT EXISTS (SELECT 1 FROM token_families
               WHERE workspace_id = @workspace_id AND app_id = @app_id AND root_principal_id = @root)::boolean;

-- name: AppFamilyRoots :many
-- The root users any family of an app was ever issued to (their watches and subscriptions end with the app).
SELECT DISTINCT root_principal_id FROM token_families
WHERE workspace_id = @workspace_id AND app_id = @app_id
ORDER BY root_principal_id;

-- name: AppFloor :one
-- An app's automation and mint_taint_floor and whether it is active, for a child session (23 Taint).
SELECT a.status, c.automation, c.mint_taint_floor
FROM apps a JOIN oauth_clients c ON c.workspace_id = a.workspace_id AND c.app_id = a.id
WHERE a.workspace_id = @workspace_id AND a.id = @id;

-- name: ChildParentSession :one
-- A child session's parent, read FOR SHARE: a taint raise on it waits for the child, or the child sees it.
SELECT * FROM work_sessions WHERE workspace_id = @workspace_id AND id = @id FOR SHARE;

-- name: AppConsentsForConnection :many
-- The (user, app) consents that leave a connection ticked: the apps that may see it (connection.state.changed).
SELECT user_id, app_id FROM app_consents WHERE workspace_id = @workspace_id AND @connection::text = ANY(connections);
