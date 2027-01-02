-- name: ConnectSessionInsert :exec
INSERT INTO connect_sessions (workspace_id, id, app_id, user_id, external_user, connector, binding, state, deadline, created_at,
  epoch, narrowings, link_hash, private_enc, private_wdek, private_kref)
VALUES (@workspace_id, @id, @app_id, @user_id, @external_user, @connector, @binding, 'created', @deadline, @created_at,
  @epoch, @narrowings, @link_hash, @private_enc, @private_wdek, @private_kref);

-- name: ConnectSessionGet :one
SELECT * FROM connect_sessions WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConnectSessionLock :one
SELECT * FROM connect_sessions WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ConnectSessionSave :exec
UPDATE connect_sessions SET state = @state, reason = @reason, deadline = @deadline, ended_at = sqlc.narg(ended_at),
 generation = @generation, cookie_hash = @cookie_hash, code_hash = @code_hash, accepted_user = sqlc.narg(accepted_user),
 canonical = @canonical, account_hash = @account_hash, action = @action, lease_until = @lease_until, attempt = @attempt,
 retry_at = @retry_at, failures = @failures, private_enc = @private_enc, private_wdek = @private_wdek, private_kref = @private_kref,
 transient_enc = @transient_enc, transient_wdek = @transient_wdek, transient_kref = sqlc.narg(transient_kref)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConnectSessionPage :many
SELECT * FROM connect_sessions WHERE workspace_id = @workspace_id AND id > @after
 AND (ended_at IS NULL OR action <> '') ORDER BY id LIMIT @lim;

-- name: ConnectSessionPrune :execrows
DELETE FROM connect_sessions WHERE workspace_id = @workspace_id AND ended_at < @before
 AND action = '' AND lease_until <= @now;

-- name: ConnectSessionsEnd :execrows
-- Durable cleanup belongs to the transaction that ends access. No network is needed.
UPDATE connect_sessions SET state = 'cancelled', reason = 'access_ended', ended_at = @now,
 action = CASE WHEN generation <> '0' OR action = 'begin' OR attempt > 0 THEN 'drop' ELSE action END, retry_at = @now,
 transient_enc = NULL, transient_wdek = NULL, transient_kref = NULL, account_hash = NULL, canonical = ''
WHERE workspace_id = @workspace_id AND ended_at IS NULL
 AND (@user_id::text = '' OR user_id = @user_id)
 AND (@connection_id::text = '' OR binding ->> 'connection' = @connection_id
      OR binding ->> 'reconnect' = @connection_id OR canonical = @connection_id
      OR (user_id = @account_owner::text AND account_hash = @account_hash::bytea));

-- name: RewrapConnectSessions :many
SELECT id, private_wdek, private_kref FROM connect_sessions
WHERE workspace_id = @workspace_id AND private_kref <> @keep AND id > @after ORDER BY id LIMIT @lim;

-- name: RewrapConnectSessionSwap :execrows
UPDATE connect_sessions SET private_wdek = @wdek, private_kref = @kref
WHERE workspace_id = @workspace_id AND id = @id AND private_wdek = @old_wdek AND private_kref = @old_kref;

-- name: RewrapConnectSessionsLeft :one
SELECT count(*) FROM connect_sessions WHERE workspace_id = @workspace_id AND private_kref <> @keep;

-- name: ConnectSessionSetBinding :exec
UPDATE connect_sessions SET binding = @binding WHERE workspace_id = @workspace_id AND id = @id AND state = 'created';

-- name: ConnectSessionDue :many
SELECT id FROM connect_sessions WHERE workspace_id = @workspace_id AND action <> ''
 AND retry_at <= @now AND lease_until <= @now ORDER BY retry_at, id;

-- name: ConnectSessionFailing :one
SELECT EXISTS (SELECT 1 FROM connect_sessions WHERE workspace_id = @workspace_id AND action <> '' AND failures > 0);

-- name: RewrapConnectTransient :many
SELECT id, transient_wdek, transient_kref FROM connect_sessions
WHERE workspace_id = @workspace_id AND transient_kref <> @keep AND id > @after ORDER BY id LIMIT @lim;

-- name: RewrapConnectTransientSwap :execrows
UPDATE connect_sessions SET transient_wdek = @wdek, transient_kref = @kref
WHERE workspace_id = @workspace_id AND id = @id AND transient_wdek = @old_wdek AND transient_kref = @old_kref;

-- name: RewrapConnectTransientLeft :one
SELECT count(*) FROM connect_sessions WHERE workspace_id = @workspace_id AND transient_kref <> @keep;

-- name: ConnectSessionByBinding :many
SELECT id FROM connect_sessions WHERE workspace_id = @workspace_id
 AND binding ->> 'broker' = @broker_id::text AND binding ->> 'connection' = @connection_id::text;

-- name: ConnectConnectionActivated :execrows
-- The session and its accepted account become visible in the same transaction. The caller holds its connection lock.
UPDATE connections SET account_id = @account_id::text, account_label = @account_label::text,
 account_id_steady = sqlc.narg(steady)::boolean, steady_account_id = @account_id::text, status = CASE WHEN status = 'pending' THEN 'active' ELSE status END,
 health = 'ok', health_code = '', health_checked_at = @now, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND owner_user_id = @owner::text AND broker_id = @broker::text
 AND scope = 'personal' AND status IN ('pending', 'active') AND end_stop IS NULL;

-- name: ConnectSessionNext :many
SELECT min(at)::timestamptz AS at FROM (
 SELECT c.deadline AS at FROM connect_sessions c WHERE c.workspace_id = @workspace_id AND c.ended_at IS NULL
 UNION ALL
 SELECT greatest(c.retry_at, c.lease_until) FROM connect_sessions c WHERE c.workspace_id = @workspace_id AND c.action <> ''
 UNION ALL
 SELECT greatest(c.ended_at + interval '7 days', c.lease_until) FROM connect_sessions c
 WHERE c.workspace_id = @workspace_id AND c.ended_at IS NOT NULL AND c.action = ''
) due HAVING min(at) IS NOT NULL;

-- name: ConnectProposalAbandon :many
-- Only the original still-pending proposal can be abandoned. A published canonical account is never changed.
UPDATE connections SET status = 'removed', label = id, updated_at = @now,
 stops = stops + CASE WHEN @told::boolean THEN 1 ELSE 0 END,
 account_id = NULL, account_label = NULL, account_kind = NULL, account_context = NULL, account_admin = false,
 account_acts_as = NULL, account_id_steady = NULL, steady_account_id = NULL, app_client_id = NULL, credential_scopes = NULL
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending'
RETURNING id;
