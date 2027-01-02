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

-- name: SetManagedFamily :execrows
-- The act key the assertion was signed with, and the piece of work it named (NULL without a key).
UPDATE token_families SET managed_kid = @kid::text, managed_work = sqlc.narg(work)
WHERE workspace_id = @workspace_id AND id = @id AND parent_family_id IS NULL;

-- Work keys (37 Which work session a token has). Locks are taken in this order everywhere: the user's row
-- (managed_work_users), the work without a key, the work of a key, the shared own session, the other sessions.

-- name: LockManagedWorkUser :one
-- Makes the user's row, or locks it.
INSERT INTO managed_work_users (workspace_id, user_id, app_id) VALUES (@workspace_id, @user_id, @app_id)
ON CONFLICT (workspace_id, user_id, app_id) DO UPDATE SET unknown_until = managed_work_users.unknown_until
RETURNING *;

-- name: LockManagedWork :one
-- Makes a piece of work, which then begins with the taint begins, or locks the one that is there, whose taint stays. The later
-- of two clocks counts as its last use: one that is slow makes no key look old.
INSERT INTO managed_work (workspace_id, user_id, app_id, work_key, own_taint, agents_taint, last_used_at)
VALUES (@workspace_id, @user_id, @app_id, @work_key, @begins, @begins, greatest(clock_timestamp(), @now::timestamptz))
ON CONFLICT (workspace_id, user_id, app_id, work_key) DO UPDATE
  SET last_used_at = greatest(managed_work.last_used_at, clock_timestamp(), @now::timestamptz)
RETURNING *;

-- name: SetManagedOwnSession :exec
UPDATE managed_work SET own_session = @session_id::text
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND work_key = @work_key;

-- name: SetManagedAgentsSession :exec
-- An agent's token is derived in it, so the work is continued from now on.
UPDATE managed_work SET agents_session = @session_id::text, agents_begun = true
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND work_key = @work_key;

-- name: ContinueManagedWorkSession :execrows
-- A new assertion is the product's order, even after a close. Old tokens stay dead; late reads still taint the new work.
UPDATE work_sessions SET continued_by = @next::text
WHERE workspace_id = @workspace_id AND id = @id AND continued_by IS NULL;

-- name: MergeManagedSessionState :one
UPDATE work_sessions SET taint = kelso_taint_max(taint, @taint), conf_max = kelso_conf_max(conf_max, @conf_max)
WHERE workspace_id = @workspace_id AND id = @id
RETURNING *;

-- name: RaiseSharedWork :many
-- The user's own token read under the session of a key after its app became automated: the session that such an app's own tokens
-- share takes the taint too. Returns that session, NULL when there is none yet; no row for every other session.
INSERT INTO managed_work (workspace_id, user_id, app_id, work_key, own_taint)
SELECT k.workspace_id, k.user_id, k.app_id, ''::bytea, @taint FROM managed_work k
WHERE k.workspace_id = @workspace_id AND k.own_session = @session_id::text AND octet_length(k.work_key) = 32
ON CONFLICT (workspace_id, user_id, app_id, work_key) DO UPDATE SET own_taint = kelso_taint_max(managed_work.own_taint, EXCLUDED.own_taint)
RETURNING own_session;

-- The sweep. A time has passed only when it has by the database's clock and by this process's (@now): one that is fast forgets
-- nothing.

-- name: DeleteWorkOfLeftUsers :execrows
DELETE FROM managed_work m WHERE m.workspace_id = @workspace_id AND (m.user_id, m.app_id, m.work_key) IN (
  SELECT w.user_id, w.app_id, w.work_key FROM managed_work w JOIN users u ON u.workspace_id = w.workspace_id AND u.id = w.user_id
  WHERE w.workspace_id = @workspace_id AND u.status = 'left' ORDER BY w.user_id, w.app_id, w.work_key LIMIT @lim);

-- name: DeleteLeftWorkUsers :exec
DELETE FROM managed_work_users p USING users u
WHERE p.workspace_id = @workspace_id AND u.workspace_id = p.workspace_id AND u.id = p.user_id AND u.status = 'left'
  AND NOT EXISTS (SELECT 1 FROM managed_work w WHERE w.workspace_id = p.workspace_id AND w.user_id = p.user_id AND w.app_id = p.app_id);

-- name: EndedWorkSessions :many
-- Sessions that ended @keep_s ago or earlier (closed, past their age, or idle for @idle_s), and that nothing needs: no session went
-- on in one, no queue reads under it, and every token made for it is dead just as long. among narrows to these (none: all).
SELECT s.id FROM work_sessions s
WHERE s.workspace_id = @workspace_id AND (cardinality(@among::text[]) = 0 OR s.id = ANY (@among::text[]))
  AND s.last_active_at < least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @keep_s::integer)
  AND least(s.closed_at, s.expires_at, s.last_active_at + make_interval(secs => @idle_s::integer))
      < least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @keep_s::integer)
  AND NOT EXISTS (SELECT 1 FROM work_sessions p WHERE p.workspace_id = s.workspace_id AND p.continued_by = s.id)
  AND NOT EXISTS (SELECT 1 FROM subscriptions q WHERE q.workspace_id = s.workspace_id AND q.reader_session_id = s.id)
  AND NOT EXISTS (SELECT 1 FROM token_families f WHERE f.workspace_id = s.workspace_id AND f.wsid = s.id
    AND coalesce(least(f.revoked_at, f.not_after), 'infinity') >= least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @keep_s::integer))
ORDER BY s.last_active_at, s.id LIMIT @lim;

-- name: LockWorkOfSessions :exec
SELECT 1 FROM managed_work WHERE workspace_id = @workspace_id AND (own_session = ANY (@sessions::text[]) OR agents_session = ANY (@sessions::text[]))
ORDER BY user_id, app_id, work_key FOR UPDATE;

-- name: LockSessions :exec
SELECT 1 FROM work_sessions WHERE workspace_id = @workspace_id AND id = ANY (@sessions::text[]) ORDER BY id FOR UPDATE;

-- name: KeepOwnSessionState :exec
-- What an own session had read stays with its work once its row goes.
UPDATE managed_work m SET own_session = NULL, own_taint = kelso_taint_max(m.own_taint, s.taint), own_conf = kelso_conf_max(m.own_conf, s.conf_max),
  last_used_at = greatest(m.last_used_at, s.last_active_at)
FROM work_sessions s
WHERE m.workspace_id = @workspace_id AND m.own_session = ANY (@sessions::text[]) AND s.workspace_id = m.workspace_id AND s.id = m.own_session;

-- name: KeepAgentsSessionState :exec
UPDATE managed_work m SET agents_session = NULL, agents_taint = kelso_taint_max(m.agents_taint, s.taint), agents_conf = kelso_conf_max(m.agents_conf, s.conf_max),
  last_used_at = greatest(m.last_used_at, s.last_active_at)
FROM work_sessions s
WHERE m.workspace_id = @workspace_id AND m.agents_session = ANY (@sessions::text[]) AND s.workspace_id = m.workspace_id AND s.id = m.agents_session;

-- name: LeaveSessions :exec
-- Dead tokens no longer name the session.
UPDATE token_families SET wsid = NULL WHERE workspace_id = @workspace_id AND wsid = ANY (@sessions::text[]);

-- name: DeleteWithheldOfSessions :exec
DELETE FROM withheld_items WHERE workspace_id = @workspace_id AND session_id = ANY (@sessions::text[]);

-- name: DeleteSessions :execrows
DELETE FROM work_sessions WHERE workspace_id = @workspace_id AND id = ANY (@sessions::text[]);

-- name: WorkUsersToSweep :many
-- The users some of whose keys may have to be forgotten, by user and app. The limits are looked at with one key more than they allow.
SELECT p.user_id, p.app_id FROM managed_work_users p
WHERE p.workspace_id = @workspace_id AND (p.user_id, p.app_id) > (@after_user::text, @after_app::text) AND (
  p.unknown_until < least(clock_timestamp(), @now::timestamptz)
  OR EXISTS (SELECT 1 FROM managed_work w WHERE w.workspace_id = p.workspace_id AND w.user_id = p.user_id AND w.app_id = p.app_id
    AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
    AND w.last_used_at < least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @keep_s::integer))
  OR EXISTS (SELECT 1 FROM managed_work w WHERE w.workspace_id = p.workspace_id AND w.user_id = p.user_id AND w.app_id = p.app_id
    AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
    AND w.own_taint = 'none' AND w.agents_taint = 'none' OFFSET @clean::integer)
  OR EXISTS (SELECT 1 FROM managed_work w WHERE w.workspace_id = p.workspace_id AND w.user_id = p.user_id AND w.app_id = p.app_id
    AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
    AND NOT (w.own_taint = 'none' AND w.agents_taint = 'none') OFFSET @tainted::integer))
ORDER BY p.user_id, p.app_id LIMIT @lim;

-- name: ForgetOldWork :execrows
DELETE FROM managed_work m WHERE m.workspace_id = @workspace_id AND m.user_id = @user_id AND m.app_id = @app_id AND m.work_key IN (
  SELECT w.work_key FROM managed_work w WHERE w.workspace_id = @workspace_id AND w.user_id = @user_id AND w.app_id = @app_id
    AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
    AND w.last_used_at < least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @keep_s::integer)
  ORDER BY w.last_used_at LIMIT @lim);

-- name: ForgetCleanWork :execrows
-- Of the keys without taint the newest @most stay.
DELETE FROM managed_work m WHERE m.workspace_id = @workspace_id AND m.user_id = @user_id AND m.app_id = @app_id AND m.work_key IN (
  SELECT w.work_key FROM managed_work w WHERE w.workspace_id = @workspace_id AND w.user_id = @user_id AND w.app_id = @app_id
    AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
    AND w.own_taint = 'none' AND w.agents_taint = 'none'
  ORDER BY w.last_used_at DESC, w.work_key OFFSET @most::integer LIMIT @lim);

-- name: ForgetTaintedWork :one
-- Of the keys with taint the oldest @most stay, so that those who add more push out none. Returns how many went and the last use of one.
WITH gone AS (
  DELETE FROM managed_work m WHERE m.workspace_id = @workspace_id AND m.user_id = @user_id AND m.app_id = @app_id AND m.work_key IN (
    SELECT w.work_key FROM managed_work w WHERE w.workspace_id = @workspace_id AND w.user_id = @user_id AND w.app_id = @app_id
      AND w.own_session IS NULL AND w.agents_session IS NULL AND octet_length(w.work_key) = 32
      AND NOT (w.own_taint = 'none' AND w.agents_taint = 'none')
    ORDER BY w.last_used_at, w.work_key OFFSET @most::integer LIMIT @lim)
  RETURNING m.last_used_at)
SELECT count(*)::bigint AS n, coalesce(max(last_used_at), 'epoch')::timestamptz AS last_used_at FROM gone;

-- name: UnknownWorkIsTainted :exec
-- A key that kelso doesn't know may be one of those just forgotten: it begins at high until they would have been forgotten anyway.
UPDATE managed_work_users SET unknown_until = greatest(unknown_until, @until::timestamptz)
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id;

-- name: EndUnknownWork :execrows
UPDATE managed_work_users SET unknown_until = NULL
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND unknown_until < least(clock_timestamp(), @now::timestamptz);

-- What the operator clears.

-- name: EndUnknownWorkNow :execrows
UPDATE managed_work_users SET unknown_until = NULL
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND unknown_until IS NOT NULL;

-- name: ForgetEndedWork :execrows
-- A user's keys whose sessions have ended @margin_s ago or earlier. The time is for calls that began in them: they still read, and
-- what they read would be lost with the key.
DELETE FROM managed_work m WHERE m.workspace_id = @workspace_id AND m.user_id = @user_id AND m.app_id = @app_id AND m.work_key IN (
  SELECT w.work_key FROM managed_work w WHERE w.workspace_id = @workspace_id AND w.user_id = @user_id AND w.app_id = @app_id
    AND octet_length(w.work_key) = 32 AND NOT EXISTS (
      SELECT 1 FROM work_sessions s WHERE s.workspace_id = w.workspace_id AND s.id IN (w.own_session, w.agents_session)
        AND least(s.closed_at, s.expires_at, s.last_active_at + make_interval(secs => @idle_s::integer))
            >= least(clock_timestamp(), @now::timestamptz) - make_interval(secs => @margin_s::integer))
  LIMIT @lim);

-- name: CountWork :one
-- The user's keys that kelso remembers.
SELECT count(*)::bigint FROM managed_work
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND octet_length(work_key) = 32;

-- name: ClearOwnWork :exec
-- The work without a key forgets what the own tokens had read. Its session is set with SetManagedOwnSession.
UPDATE managed_work SET own_session = NULL, own_taint = 'none', own_conf = 'public'
WHERE workspace_id = @workspace_id AND user_id = @user_id AND app_id = @app_id AND work_key = ''::bytea;
