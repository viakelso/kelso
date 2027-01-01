-- Managed assertion grants (37 Acting for a user). The identity side remains authoritative for keys and the ceiling.

-- name: EnsureManagedApp :exec
INSERT INTO apps (workspace_id, id, client_id, name, client_auth_method)
VALUES (@workspace_id, @app_id, @app_id, @app_id, 'private_key_jwt')
ON CONFLICT (workspace_id, id) DO NOTHING;

-- name: EnsureManagedClient :exec
-- Empty inline keys cannot authenticate: managing apps always use the identity side's act set.
INSERT INTO oauth_clients (workspace_id, app_id, jwks, grants, scopes, automation, mint_taint_floor, changed_by)
VALUES (@workspace_id, @app_id, '{"keys":[]}', ARRAY['urn:ietf:params:oauth:grant-type:token-exchange','refresh_token'], @scopes,
  @automation, @floor, @app_id)
ON CONFLICT (workspace_id, app_id) DO NOTHING;

-- name: SetManagedFamilyKey :execrows
UPDATE token_families SET managed_kid = @kid::text
WHERE workspace_id = @workspace_id AND id = @id AND parent_family_id IS NULL;

-- name: EnsureManagedWork :exec
INSERT INTO managed_work (workspace_id, user_id, app_id, kind)
VALUES (@workspace_id, @user_id, @app_id, @kind)
ON CONFLICT DO NOTHING;

-- name: LockManagedWork :one
SELECT * FROM managed_work WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND kind = @kind
FOR UPDATE;

-- name: SetManagedWorkSession :exec
UPDATE managed_work SET session_id = @session_id::text
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND kind = @kind;

-- name: ContinueManagedWorkSession :execrows
-- A new assertion is the product's order, even after a close. Old tokens stay dead; late reads still taint the new work.
UPDATE work_sessions SET continued_by = @next::text
WHERE workspace_id = @workspace_id AND id = @id AND continued_by IS NULL;

-- name: MergeManagedSessionState :one
UPDATE work_sessions SET
  taint = CASE WHEN taint = 'high' OR @taint::text = 'high' THEN 'high'
               WHEN taint = 'base' OR @taint::text = 'base' THEN 'base' ELSE 'none' END,
  conf_max = CASE WHEN array_position(ARRAY['public','org','private','restricted'], conf_max) >=
                      array_position(ARRAY['public','org','private','restricted'], @conf_max::text)
                  THEN conf_max ELSE @conf_max::text END
WHERE workspace_id = @workspace_id AND id = @id
RETURNING *;
