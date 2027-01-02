-- Token service records (05 Identity, authentication and tokens; 11 Tables: devices, agents, work_sessions,
-- token_families, refresh_tokens, device_authorizations, authorization_codes). Every query filters by workspace_id
-- explicitly; row-level security is the second line of defence. Secrets are stored only as SHA-256 hashes; no query
-- returns or takes a secret in the clear.

-- ---------------------------------------------------------------------------------------------------------------
-- Token families
-- ---------------------------------------------------------------------------------------------------------------

-- name: InsertTokenFamily :one
-- reach follows from the list, so that no caller can write a word that contradicts it; follows makes it 'bundles', which the
-- database takes only with a list, an empty one too.
INSERT INTO token_families (
  workspace_id, id, principal_id, parent_family_id, root_principal_id, level, scopes, constraints, wsid, dpop_jkt,
  client_id, depth, not_after, auth_time, refreshable, resource, app_id, idle_lifted, reach)
VALUES (
  @workspace_id, @id, @principal_id, sqlc.narg(parent_family_id), @root_principal_id, @level, @scopes, @constraints,
  sqlc.narg(wsid), sqlc.narg(dpop_jkt), sqlc.narg(client_id), @depth, @not_after, sqlc.narg(auth_time),
  @refreshable, sqlc.narg(resource), sqlc.narg(app_id), @idle_lifted,
  CASE WHEN @follows::boolean THEN 'bundles' WHEN jsonb_typeof(@constraints::jsonb->'connections') = 'array' THEN 'fixed' WHEN @constraints::jsonb->>'personal_only' = 'true' THEN 'personal' ELSE 'all' END)
RETURNING coalesce(extract(epoch FROM nullif(kelso_family_end(token_families,
  (SELECT w FROM workspaces w WHERE w.workspace_id = @workspace_id), true), 'infinity')), 0)::bigint AS access_end,
          clock_timestamp()::timestamptz AS now;

-- name: GetTokenFamily :one
SELECT * FROM token_families WHERE workspace_id = @workspace_id AND id = @id;

-- name: GetTokenFamilyChain :many
-- A family and its ancestors, leaf first (hop 0), each with the status of its principal and of the chain root. The
-- walk stops after 16 hops, so a corrupted parent cycle can't loop; callers fail closed when the chain doesn't end
-- at a root family. history and manager are this side's part of the live check (37), the same in every row. use_due
-- tells whether a use would be recorded now (RecordAccessUse), so that most requests need no further statement for it. followed
-- are the connections in the bundles the family follows, of the same moment.
WITH RECURSIVE chain AS (
  SELECT f.workspace_id, f.id, f.parent_family_id, 0 AS hop
  FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.id = @id
  UNION ALL
  SELECT p.workspace_id, p.id, p.parent_family_id, c.hop + 1
  FROM token_families p
  JOIN chain c ON p.workspace_id = c.workspace_id AND p.id = c.parent_family_id
  WHERE c.hop < 16
)
SELECT f.id, f.principal_id, f.parent_family_id, f.root_principal_id, f.level, f.scopes, f.constraints,
       f.constraints_version, f.wsid, f.dpop_jkt, f.client_id, f.depth, f.created_at, f.not_after,
       f.auth_time, f.refreshable, f.resource, f.revoked_at, f.app_id, f.managed_kid, c.hop::integer AS hop,
       clock_timestamp()::timestamptz AS now,
       coalesce(f.revoked_reason, '')::text AS revoked_reason,
       (kelso_family_end(f, w) <= clock_timestamp())::boolean AS ended,
       (kelso_family_end(f, w, true) <= clock_timestamp())::boolean AS access_ended,
       coalesce(kelso_fixed_end(f, w) <= clock_timestamp(), false)::boolean AS past_ceiling,
       coalesce(extract(epoch FROM nullif(kelso_family_end(f, w, true), 'infinity')), 0)::bigint AS access_end,
       coalesce(f.counts_for, '')::text AS counts_for, f.awaits_key,
       coalesce(clock_timestamp() > acc.last_used_at + make_interval(secs => least(acc.use_lag_s, kelso_use_lag(acc, w))), false)::boolean AS use_due,
       f.reach,
       (CASE WHEN f.reach = 'bundles' THEN ARRAY(
          SELECT fb.bundle_id FROM token_family_bundles fb
          WHERE fb.workspace_id = f.workspace_id AND fb.family_id = f.id ORDER BY 1) ELSE '{}' END)::text[] AS follows,
       (CASE WHEN f.reach = 'bundles' THEN ARRAY(
          SELECT DISTINCT e.connection_id FROM token_family_bundles fb
          JOIN access_bundles b ON b.workspace_id = fb.workspace_id AND b.id = fb.bundle_id AND b.owner_user_id = f.root_principal_id
          JOIN access_bundle_entries e ON e.workspace_id = b.workspace_id AND e.bundle_id = b.id
          WHERE fb.workspace_id = f.workspace_id AND fb.family_id = f.id ORDER BY 1) ELSE '{}' END)::text[] AS followed,
       kelso_history()::text AS history, coalesce(m.app_id, '')::text AS manager,
       coalesce(u.status, d.status, a.status, '')::text AS principal_status,
       coalesce(ru.status, CASE ra.status WHEN 'active' THEN 'active' END, '')::text AS root_status,
       coalesce(ru.external_id, '')::text AS root_external_id,
       (a.id IS NULL OR a.owner_user_id IS NOT DISTINCT FROM ru.id)::boolean AS agent_of_root,
       (CASE WHEN f.app_id IS NULL THEN d.without_agent_at IS NOT NULL
             ELSE oc.without_agent_at IS NOT NULL AND coalesce(oc.automation = 'interactive', false) END)::boolean AS without_agent
FROM chain c
JOIN token_families f ON f.workspace_id = c.workspace_id AND f.id = c.id
JOIN workspaces w ON w.workspace_id = f.workspace_id
LEFT JOIN users u ON u.workspace_id = f.workspace_id AND u.id = f.principal_id
LEFT JOIN devices d ON d.workspace_id = f.workspace_id AND d.id = f.principal_id
LEFT JOIN agents a ON a.workspace_id = f.workspace_id AND a.id = f.principal_id
LEFT JOIN users ru ON ru.workspace_id = f.workspace_id AND ru.id = f.root_principal_id
LEFT JOIN agents ra ON ra.workspace_id = f.workspace_id AND ra.id = f.root_principal_id
  AND ra.owner_user_id IS NULL AND ra.parent_id = ra.workspace_id
LEFT JOIN workspace_manager m ON m.workspace_id = f.workspace_id
LEFT JOIN token_families acc ON acc.workspace_id = f.workspace_id AND acc.id = f.counts_for
LEFT JOIN oauth_clients oc ON oc.workspace_id = f.workspace_id AND oc.app_id = f.app_id
ORDER BY c.hop;

-- name: RecordAccessUse :execrows
-- Records a use of a living access (05 The clock), by the database's clock, unless the last one is recent enough. The
-- clock is read once the row is locked: an update that waited for the row evaluates its conditions again.
UPDATE token_families f SET last_used_at = clock_timestamp(), use_lag_s = kelso_use_lag(f, w)
FROM workspaces w
WHERE f.workspace_id = @workspace_id AND f.id = @id AND f.revoked_at IS NULL AND w.workspace_id = f.workspace_id
  AND kelso_family_end(f, w, true) > clock_timestamp()
  AND clock_timestamp() > f.last_used_at + make_interval(secs => least(f.use_lag_s, kelso_use_lag(f, w)));

-- name: RecordUseByWatches :exec
-- RecordAccessUse for every access that a round of its watches uses now. A watch whose source no broker works on does
-- nothing, nor does that of a login that was stopped, and that of an agent lent by a sign-in counts for nobody (counts_for).
-- A row that somebody holds is left to the next round: waiting for each could take longer than the round has.
UPDATE token_families t SET last_used_at = clock_timestamp(), use_lag_s = kelso_use_lag(t, l)
FROM workspaces l
WHERE t.workspace_id = @workspace_id AND l.workspace_id = t.workspace_id AND t.id IN (
  SELECT a.id FROM token_families a
  JOIN workspaces aw ON aw.workspace_id = a.workspace_id
  WHERE a.workspace_id = @workspace_id AND a.revoked_at IS NULL AND kelso_family_end(a, aw, true) > clock_timestamp()
    AND clock_timestamp() > a.last_used_at + make_interval(secs => least(a.use_lag_s, kelso_use_lag(a, aw)))
    AND a.id IN (
      SELECT f.counts_for
      FROM watches w
      JOIN sources s ON s.workspace_id = w.workspace_id AND s.id = w.source_id
      JOIN token_families f ON f.workspace_id = w.workspace_id AND f.id = w.principal->>'family'
      WHERE w.workspace_id = @workspace_id AND w.status = 'active' AND f.revoked_at IS NULL
        AND NOT kelso_session_closed(f.workspace_id, f.wsid)
        AND s.status IN ('active', 'degraded') AND s.exp > clock_timestamp())
  FOR NO KEY UPDATE OF a SKIP LOCKED);

-- name: FamilyRenewed :one
-- Records a renewal: what was exchanged, lent or isn't bound to a key ends without one (kelso_family_end). It returns the end that
-- was chosen for the family, as it is under the lock.
UPDATE token_families SET renewed_at = clock_timestamp()
WHERE workspace_id = @workspace_id AND id = @id
RETURNING not_after;

-- name: NarrowTokenFamily :execrows
-- Replaces a family's own constraints and scopes (the caller checked they only narrow) and bumps the constraints
-- version, so tokens carrying the old cv are recognisable. One that gets its first list of connections reaches no later one
-- from then on.
UPDATE token_families
SET constraints = @constraints, scopes = @scopes, constraints_version = constraints_version + 1,
    reach = CASE WHEN reach <> 'bundles' AND jsonb_typeof(@constraints::jsonb->'connections') = 'array' THEN 'fixed' ELSE reach END
WHERE workspace_id = @workspace_id AND id = @id AND revoked_at IS NULL;

-- name: SetFamilyLimits :execrows
-- Replaces a living family's own constraints and scopes. Unlike NarrowTokenFamily it may also widen them, so the caller has checked
-- that the person may give that, and a family without a list reaches later connections again. follows: it goes on following its
-- bundles, and the constraints have its own list and what was taken from it.
UPDATE token_families
SET constraints = @constraints, scopes = @scopes, constraints_version = constraints_version + 1,
    reach = CASE WHEN @follows::boolean THEN reach WHEN jsonb_typeof(@constraints::jsonb->'connections') = 'array' THEN 'fixed' WHEN @constraints::jsonb->>'personal_only' = 'true' THEN 'personal' ELSE 'all' END
WHERE workspace_id = @workspace_id AND id = @id AND revoked_at IS NULL;

-- name: RevokeTokenFamilyTree :many
-- Revokes a family and every descendant that isn't revoked yet (05 Act chains, rule 3) and returns their ids.
-- Whatever locks or changes several families takes them by depth and then id, so parents before children: two that meet would else
-- wait for each other, Postgres would end one, and a stop that is ended leaves the access alive.
WITH RECURSIVE tree AS (
  SELECT f.id, 0 AS hop FROM token_families f WHERE f.workspace_id = @workspace_id AND f.id = @id
  UNION ALL
  SELECT f.id, t.hop + 1
  FROM token_families f
  JOIN tree t ON f.parent_family_id = t.id
  WHERE f.workspace_id = @workspace_id AND t.hop < 16
), locked AS (
  SELECT tf.id FROM token_families tf
  WHERE tf.workspace_id = @workspace_id AND tf.id IN (SELECT tree.id FROM tree) AND tf.revoked_at IS NULL
  ORDER BY tf.depth, tf.id
  FOR NO KEY UPDATE
)
UPDATE token_families tf SET revoked_at = @revoked_at, revoked_reason = @reason
WHERE tf.workspace_id = @workspace_id AND tf.id IN (SELECT locked.id FROM locked)
RETURNING tf.id;

-- name: RevokePrincipalFamilyTrees :many
-- Revokes every family held by a principal (an agent or device being removed) and their descendants.
WITH RECURSIVE tree AS (
  SELECT f.id, 0 AS hop FROM token_families f WHERE f.workspace_id = @workspace_id AND f.principal_id = @principal_id
  UNION ALL
  SELECT f.id, t.hop + 1
  FROM token_families f
  JOIN tree t ON f.parent_family_id = t.id
  WHERE f.workspace_id = @workspace_id AND t.hop < 16
), locked AS (
  SELECT tf.id FROM token_families tf
  WHERE tf.workspace_id = @workspace_id AND tf.id IN (SELECT tree.id FROM tree) AND tf.revoked_at IS NULL
  ORDER BY tf.depth, tf.id
  FOR NO KEY UPDATE
)
UPDATE token_families tf SET revoked_at = @revoked_at, revoked_reason = @reason
WHERE tf.workspace_id = @workspace_id AND tf.id IN (SELECT locked.id FROM locked)
RETURNING tf.id;

-- name: ListTokenFamiliesByRoot :many
-- Families rooted at a user, by id (keyset pagination: ids are random, so the order is stable, not chronological).
SELECT sqlc.embed(f), coalesce(extract(epoch FROM nullif(kelso_family_end(f, w), 'infinity')), 0)::bigint AS ends_at FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.root_principal_id = @root_principal_id AND f.id > @after
ORDER BY f.id
LIMIT @lim;

-- name: ListTokenFamilyTree :many
-- A family and its descendants, by id.
WITH RECURSIVE tree AS (
  SELECT f.id, 0 AS hop FROM token_families f WHERE f.workspace_id = @workspace_id AND f.id = @id
  UNION ALL
  SELECT f.id, t.hop + 1
  FROM token_families f
  JOIN tree t ON f.parent_family_id = t.id
  WHERE f.workspace_id = @workspace_id AND t.hop < 16
)
SELECT sqlc.embed(f), coalesce(extract(epoch FROM nullif(kelso_family_end(f, w), 'infinity')), 0)::bigint AS ends_at FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.id IN (SELECT tree.id FROM tree) AND f.id > @after
ORDER BY f.id
LIMIT @lim;

-- ---------------------------------------------------------------------------------------------------------------
-- Refresh tokens
-- ---------------------------------------------------------------------------------------------------------------

-- name: InsertRefreshToken :one
INSERT INTO refresh_tokens (workspace_id, id, family_id, secret_hash, rotated_from)
VALUES (@workspace_id, @id, @family_id, @secret_hash, sqlc.narg(rotated_from))
RETURNING *;

-- name: GetRefreshToken :one
SELECT * FROM refresh_tokens WHERE workspace_id = @workspace_id AND id = @id;

-- name: UseRefreshToken :one
-- Marks a refresh token used exactly once: of two concurrent uses only one gets the row back (the other is reuse).
UPDATE refresh_tokens SET used_at = @used_at
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL
RETURNING *;

-- ---------------------------------------------------------------------------------------------------------------
-- Devices and agents
-- ---------------------------------------------------------------------------------------------------------------

-- name: InsertDevice :one
INSERT INTO devices (workspace_id, id, user_id, name, dpop_jkt)
VALUES (@workspace_id, @id, @user_id, @name, sqlc.narg(dpop_jkt))
RETURNING *;

-- name: GetDevice :one
SELECT * FROM devices WHERE workspace_id = @workspace_id AND id = @id;

-- A user's signed-in device with this DPoP key: active, with a live token family of its own (the code flow binds
-- a loopback consent to it).
-- name: GetSignedInDeviceByKey :one
SELECT d.* FROM devices d
WHERE d.workspace_id = @workspace_id AND d.user_id = @user_id AND d.dpop_jkt = @jkt AND d.status = 'active'
  AND EXISTS (SELECT 1 FROM token_families f JOIN workspaces w ON w.workspace_id = f.workspace_id
              WHERE f.workspace_id = d.workspace_id AND f.principal_id = d.id AND f.dpop_jkt = @jkt
                AND f.revoked_at IS NULL AND kelso_family_end(f, w) > clock_timestamp())
ORDER BY d.created_at DESC
LIMIT 1;

-- name: InsertAgent :one
INSERT INTO agents (workspace_id, id, parent_id, app_id, owner_user_id, name, jkt)
VALUES (@workspace_id, @id, @parent_id, @app_id, sqlc.narg(owner_user_id), @name, @jkt)
RETURNING *;

-- name: GetAgent :one
SELECT * FROM agents WHERE workspace_id = @workspace_id AND id = @id;

-- name: SpendActorJTI :one
-- Records an actor token's jti; no row means it was used before. Two exchanges with one token at the same time take
-- turns on the row, and the second is refused once the first commits. It returns the database's time, read once the row
-- is there: the caller checks the token's expiry and prunes by it, so the gateways' own clocks don't matter.
INSERT INTO agent_actor_jtis (workspace_id, agent_id, jti_hash, expires_at)
VALUES (@workspace_id, @agent_id, @jti_hash, @expires_at)
ON CONFLICT (workspace_id, agent_id, jti_hash) DO NOTHING
RETURNING clock_timestamp()::timestamptz AS now;

-- name: PruneActorJTIs :exec
-- Forgets the workspace's actor tokens that expired before @before, a time of the database's clock. Rows another
-- exchange is deleting are skipped, so exchanges never wait for each other here.
DELETE FROM agent_actor_jtis t
USING (
  SELECT o.agent_id, o.jti_hash FROM agent_actor_jtis o
  WHERE o.workspace_id = @workspace_id AND o.expires_at < @before
  LIMIT 100
  FOR UPDATE SKIP LOCKED
) old
WHERE t.workspace_id = @workspace_id AND t.agent_id = old.agent_id AND t.jti_hash = old.jti_hash;

-- name: ListAgentsByOwner :many
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND owner_user_id = @owner_user_id::text AND status = 'active' AND id > @after
ORDER BY id
LIMIT @lim;

-- name: ListAgentsByParent :many
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND parent_id = @parent_id AND status = 'active' AND id > @after
ORDER BY id
LIMIT @lim;

-- name: ListAgentsForDevice :many
-- Those that a device registered, and those with an access of their own, which belong to its person. None of an app.
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND (parent_id = @device OR parent_id = owner_user_id AND app_id IS NULL)
  AND owner_user_id = @owner_user_id::text AND status = 'active' AND id > @after
ORDER BY id
LIMIT @lim;

-- name: AgentToOwner :execrows
-- The agent gets an access of its own: from now on it belongs to its person, and not to the device that registered it.
UPDATE agents SET parent_id = owner_user_id
WHERE workspace_id = @workspace_id AND id = @id AND parent_id = @parent_id AND owner_user_id IS NOT NULL AND status = 'active';

-- name: HasOwnAgentNamed :one
-- Whether a person has another active agent of that name that belongs to them.
SELECT EXISTS (SELECT 1 FROM agents
WHERE workspace_id = @workspace_id AND parent_id = @owner_user_id AND app_id IS NULL AND name = @name AND id <> @id AND status = 'active');

-- name: ListAgentsByApp :many
-- Those that an app registered for one person.
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND parent_id = @parent_id AND app_id = @app_id AND status = 'active' AND id > @after
ORDER BY id
LIMIT @lim;

-- name: RevokeAgent :execrows
UPDATE agents SET status = 'revoked' WHERE workspace_id = @workspace_id AND id = @id AND status = 'active';

-- ---------------------------------------------------------------------------------------------------------------
-- Work sessions
-- ---------------------------------------------------------------------------------------------------------------

-- name: InsertWorkSession :one
INSERT INTO work_sessions (
  workspace_id, id, root_principal_id, creator_family_id, creator_principal_id, parent_session_id, taint, conf_max,
  created_at, last_active_at, expires_at)
VALUES (
  @workspace_id, @id, @root_principal_id, sqlc.narg(creator_family_id), sqlc.narg(creator_principal_id),
  sqlc.narg(parent_session_id), @taint, @conf_max, @created_at, @created_at, @expires_at)
RETURNING *;

-- name: GetWorkSession :one
SELECT * FROM work_sessions WHERE workspace_id = @workspace_id AND id = @id;

-- name: LockWorkSession :one
-- The session, with its row locked for the transaction: two renewals that would continue it do so one after the other,
-- and a concurrent taint raise is either in the row read here or follows continued_by.
SELECT * FROM work_sessions WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ContinueWorkSession :execrows
-- Records that a session goes on in another one, once, and never for a closed session.
UPDATE work_sessions SET continued_by = @continued_by::text
WHERE workspace_id = @workspace_id AND id = @id AND continued_by IS NULL AND closed_at IS NULL;

-- name: SessionWentOnIn :one
-- Whether the session now is one that the session held went on in, with none closed from there on.
WITH RECURSIVE s AS (
  SELECT h.id, h.closed_at, h.continued_by FROM work_sessions h WHERE h.workspace_id = @workspace_id AND h.id = @held
  UNION ALL
  SELECT w.id, w.closed_at, w.continued_by FROM s JOIN work_sessions w ON w.workspace_id = @workspace_id AND w.id = s.continued_by
)
SELECT (EXISTS (SELECT 1 FROM s WHERE s.id = @now::text) AND NOT EXISTS (SELECT 1 FROM s WHERE s.closed_at IS NOT NULL))::boolean AS went_on;

-- name: MoveFamilySession :execrows
UPDATE token_families SET wsid = @wsid::text
WHERE workspace_id = @workspace_id AND id = @id AND revoked_at IS NULL;

-- name: TouchWorkSession :exec
-- Records activity at most once per interval: only rows last touched before @before are written.
UPDATE work_sessions SET last_active_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND closed_at IS NULL AND last_active_at < @before;

-- name: RaiseWorkSessionTaint :one
-- Taint never decreases within a session (05 Work sessions): the new value is the higher of the two.
UPDATE work_sessions
SET taint = CASE
  WHEN @taint::text = 'high' OR taint = 'high' THEN 'high'
  WHEN @taint::text = 'base' OR taint = 'base' THEN 'base'
  ELSE 'none' END
WHERE workspace_id = @workspace_id AND id = @id
RETURNING *;

-- name: CloseWorkSession :one
UPDATE work_sessions SET closed_at = @closed_at
WHERE workspace_id = @workspace_id AND id = @id AND closed_at IS NULL
RETURNING *;

-- name: CloseWorkSessionsOfFamilies :exec
-- A session ends when the family that created it is revoked (05 Work sessions).
UPDATE work_sessions SET closed_at = @closed_at
WHERE workspace_id = @workspace_id AND creator_family_id = ANY(@family_ids::text[]) AND closed_at IS NULL;

-- ---------------------------------------------------------------------------------------------------------------
-- Device authorizations (RFC 8628)
-- ---------------------------------------------------------------------------------------------------------------

-- name: PurgeDeviceAuthorizations :exec
-- Removes requests that expired before @before, so their user codes can be issued again.
DELETE FROM device_authorizations WHERE workspace_id = @workspace_id AND expires_at < @before;

-- name: CountDeviceAuthorizations :one
-- Open requests (pending or approved and not expired) of the workspace; and of one DPoP key, or without a key of one
-- client address, the open ones and those started since @since: the start limits. And when the first of each stops
-- counting: the expiry of an open one (@now if there is none), and the start of a recent one (@since).
SELECT
  count(*) FILTER (WHERE status IN ('pending', 'approved') AND expires_at > @now)::integer AS open,
  count(*) FILTER (WHERE status IN ('pending', 'approved') AND expires_at > @now
                   AND dpop_jkt IS NOT DISTINCT FROM sqlc.narg(jkt)::text
                   AND (dpop_jkt IS NOT NULL OR client_address = @client_address))::integer AS key_open,
  count(*) FILTER (WHERE created_at > @since AND dpop_jkt IS NOT DISTINCT FROM sqlc.narg(jkt)::text
                   AND (dpop_jkt IS NOT NULL OR client_address = @client_address))::integer AS key_recent,
  coalesce(min(expires_at) FILTER (WHERE status IN ('pending', 'approved') AND expires_at > @now
                   AND dpop_jkt IS NOT DISTINCT FROM sqlc.narg(jkt)::text
                   AND (dpop_jkt IS NOT NULL OR client_address = @client_address)), @now)::timestamptz AS key_open_until,
  coalesce(min(created_at) FILTER (WHERE created_at > @since AND dpop_jkt IS NOT DISTINCT FROM sqlc.narg(jkt)::text
                   AND (dpop_jkt IS NOT NULL OR client_address = @client_address)), @since)::timestamptz AS key_recent_since
FROM device_authorizations
WHERE workspace_id = @workspace_id;

-- name: ListPendingDeviceAuthorizations :many
-- The undecided requests, oldest first.
SELECT id, client_address FROM device_authorizations
WHERE workspace_id = @workspace_id AND status = 'pending' AND expires_at > @now
ORDER BY created_at, id;

-- name: DeleteDeviceAuthorizations :exec
-- Only undecided ones: a request approved meanwhile stays.
DELETE FROM device_authorizations
WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) AND status = 'pending';

-- name: InsertDeviceAuthorization :one
INSERT INTO device_authorizations (
  workspace_id, id, device_code_hash, user_code, client_id, scopes, dpop_jkt, poll_interval, expires_at, created_at,
  client_address, agent_pairing)
VALUES (
  @workspace_id, @id, @device_code_hash, @user_code, @client_id, @scopes, sqlc.narg(dpop_jkt), @poll_interval,
  @expires_at, @created_at, @client_address, sqlc.narg(agent_pairing))
RETURNING *;

-- name: GetDeviceAuthorizationByCode :one
SELECT * FROM device_authorizations WHERE workspace_id = @workspace_id AND device_code_hash = @device_code_hash;

-- name: GetDeviceAuthorizationByUserCode :one
SELECT * FROM device_authorizations WHERE workspace_id = @workspace_id AND user_code = @user_code;

-- name: PollDeviceAuthorization :exec
UPDATE device_authorizations SET last_polled_at = @polled_at, poll_interval = @poll_interval
WHERE workspace_id = @workspace_id AND id = @id;

-- name: DecideDeviceAuthorization :one
-- pending → approved or denied, once: of two concurrent decisions only one gets the row back. A non-null @scopes
-- narrows what the device asked for (the caller checked it is a subset).
UPDATE device_authorizations
SET status = @status, user_id = @user_id, device_name = @device_name,
    scopes = coalesce(sqlc.narg(scopes)::text[], scopes)
WHERE workspace_id = @workspace_id AND user_code = @user_code AND status = 'pending' AND expires_at > @now
RETURNING *;

-- name: ConsumeDeviceAuthorization :one
-- approved → consumed, once, recording the family issued for it.
UPDATE device_authorizations SET status = 'consumed', family_id = @family_id, device_id = @device_id
WHERE workspace_id = @workspace_id AND id = @id AND status = 'approved' AND expires_at > @now
RETURNING *;

-- ---------------------------------------------------------------------------------------------------------------
-- Authorization codes
-- ---------------------------------------------------------------------------------------------------------------

-- name: InsertAuthorizationCode :one
INSERT INTO authorization_codes (
  workspace_id, id, code_hash, client_id, redirect_uri, code_challenge, user_id, scopes, level, resource, passkey_at,
  expires_at, created_at, dpop_jkt, session_ttl_s)
VALUES (
  @workspace_id, @id, @code_hash, @client_id, @redirect_uri, @code_challenge, @user_id, @scopes, @level, @resource,
  sqlc.narg(passkey_at), @expires_at, @created_at, sqlc.narg(dpop_jkt), sqlc.narg(session_ttl_s))
RETURNING *;

-- name: GetAuthorizationCode :one
SELECT * FROM authorization_codes WHERE workspace_id = @workspace_id AND code_hash = @code_hash;

-- name: UseAuthorizationCode :one
-- Marks a code used exactly once and records the family issued for it.
UPDATE authorization_codes SET used_at = @used_at, family_id = @family_id
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL
RETURNING *;

-- ---------------------------------------------------------------------------------------------------------------
-- Signed-in devices and agents (22 Screens: Account)
-- ---------------------------------------------------------------------------------------------------------------

-- name: ListUserDevices :many
-- A user's active devices, newest first.
SELECT * FROM devices
WHERE workspace_id = @workspace_id AND user_id = @user_id AND status = 'active'
ORDER BY created_at DESC
LIMIT 500;

-- name: SetDeviceWithoutAgent :execrows
-- States of an active device that no AI agent is behind it, or takes that back. Stated again, it keeps its time.
UPDATE devices SET without_agent_at = CASE WHEN @stated::boolean THEN coalesce(without_agent_at, clock_timestamp()) END
WHERE workspace_id = @workspace_id AND id = @id AND user_id = @user_id AND status = 'active';

-- name: ListUserAgents :many
-- The active agents owned by a user, newest first.
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND owner_user_id = @owner_user_id::text AND status = 'active'
ORDER BY created_at DESC
LIMIT 500;

-- name: ListLiveTokenFamiliesByRoot :many
-- The unrevoked, unexpired families rooted at a user.
SELECT sqlc.embed(f), coalesce(extract(epoch FROM nullif(kelso_family_end(f, w), 'infinity')), 0)::bigint AS ends_at FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.root_principal_id = @root_principal_id AND f.revoked_at IS NULL
  AND kelso_family_end(f, w) > clock_timestamp()
ORDER BY f.created_at DESC
LIMIT 2000;

-- name: ListStoppedFamilies :many
-- The unrevoked families rooted at one of these whose work session was closed, or one that it went on in: they can't be used or
-- renewed any more.
SELECT id FROM token_families
WHERE workspace_id = @workspace_id AND root_principal_id = ANY(@roots::text[]) AND revoked_at IS NULL
  AND kelso_session_closed(workspace_id, wsid);

-- name: GetDeviceAuthorizationByDevice :one
-- The device authorization a device signed in with (its client and the address it asked from).
SELECT * FROM device_authorizations WHERE workspace_id = @workspace_id AND device_id = @device_id LIMIT 1;

-- name: TouchDevice :exec
-- Records a sign-in or refresh by a device, at most once per interval: rows seen after @before are left alone.
UPDATE devices SET last_seen_at = @now, last_seen_address = @address
WHERE workspace_id = @workspace_id AND id = @id AND (last_seen_at IS NULL OR last_seen_at < @before);

-- name: TouchAgent :exec
UPDATE agents SET last_seen_at = @now, last_seen_address = @address
WHERE workspace_id = @workspace_id AND id = @id AND (last_seen_at IS NULL OR last_seen_at < @before);

-- name: RevokeDevice :execrows
UPDATE devices SET status = 'revoked' WHERE workspace_id = @workspace_id AND id = @id AND status = 'active';

-- name: ListLapsedDevices :many
-- Active devices that held no live token family of their own as the statement began, from a device id on: their sign-in
-- lapsed (idle expiry or ceiling) or was revoked before a holder's revocation signed the device out. These are
-- candidates only: a refresh may be sliding a family's expiry in a transaction this read can't see, so the sweep
-- (SweepSignedOut) checks each again on rows it locks (LockPrincipalFamilies, LockActiveDevice).
SELECT d.* FROM devices d
WHERE d.workspace_id = @workspace_id AND d.status = 'active' AND d.id > @after
  AND NOT EXISTS (SELECT 1 FROM token_families f JOIN workspaces w ON w.workspace_id = f.workspace_id
                  WHERE f.workspace_id = d.workspace_id AND f.principal_id = d.id AND f.revoked_at IS NULL
                    AND kelso_family_end(f, w) > clock_timestamp())
ORDER BY d.id
LIMIT @lim;

-- name: LockPrincipalFamilies :many
-- A principal's unrevoked families, locked, as committed: a refresh in flight is waited for and its renewal read.
-- Families before the principal's row, the order a refresh takes them in (renewed, then touch), so the two can't
-- deadlock; in the order of RevokeTokenFamilyTree.
SELECT f.id, (kelso_family_end(f, w) > clock_timestamp())::boolean AS live FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.principal_id = @principal_id AND f.revoked_at IS NULL
ORDER BY f.depth, f.id
FOR UPDATE OF f;

-- name: ListEndedAccesses :many
-- Accesses that are over and not marked yet. A top-level session has an end of its own and needs no mark.
SELECT f.id FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.parent_family_id IS NULL AND f.refreshable AND f.revoked_at IS NULL AND f.id > @after
  AND kelso_family_end(f, w, true) <= clock_timestamp()
ORDER BY f.id
LIMIT @lim;

-- name: LockEndedAccess :one
-- One of them, locked and judged again, since a use may have come first; and whether a fixed end was the cause.
SELECT coalesce(kelso_fixed_end(f, w) <= clock_timestamp(), false)::boolean AS by_ceiling FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.id = @id AND f.revoked_at IS NULL
  AND kelso_family_end(f, w, true) <= clock_timestamp()
FOR UPDATE OF f;

-- name: LockAccessLimits :one
-- The limits of a workspace's accesses and those last asked for, locked against another change; and whether it has had an access.
SELECT w.access_idle_default_s, w.access_idle_max_s, w.access_age_max_s, w.access_limits_asked, w.access_own_idle_max_s,
  w.access_own_age_max_s,
  EXISTS (SELECT 1 FROM token_families f WHERE f.workspace_id = w.workspace_id AND f.refreshable AND f.parent_family_id IS NULL) AS used
FROM workspaces w WHERE w.workspace_id = @workspace_id
FOR NO KEY UPDATE OF w;

-- name: AllowForPause :execrows
-- Adds the time in which kelso was off, if it was longer than a day, to the lag of the last use of each access: nobody could use it
-- then. One that was over when the pause began stays over, since its end moves by the pause and no further. The next use sets the lag
-- anew. The sum ends at five years, so that the end can't overflow. Only RecordAlive may follow: until then kelso_pause adds it too.
UPDATE token_families f SET use_lag_s = least(157680000, f.use_lag_s + extract(epoch FROM kelso_pause(f, w)))::integer
FROM workspaces w
WHERE w.workspace_id = @workspace_id AND f.workspace_id = w.workspace_id AND f.id IN (
  SELECT a.id FROM token_families a
  JOIN workspaces aw ON aw.workspace_id = a.workspace_id
  WHERE a.workspace_id = @workspace_id AND a.counts_for = a.id AND a.revoked_at IS NULL AND kelso_pause(a, aw) > interval '0'
  ORDER BY a.depth, a.id
  FOR NO KEY UPDATE OF a);

-- name: LockAlive :exec
SELECT 1 FROM workspaces WHERE workspace_id = @workspace_id FOR NO KEY UPDATE;

-- name: RecordAlive :exec
-- Never goes back: a machine that starts with an old clock would else count the time in which kelso ran as a pause, at each start.
UPDATE workspaces SET alive_at = greatest(alive_at, clock_timestamp()) WHERE workspace_id = @workspace_id;

-- name: SetAccessLimits :exec
UPDATE workspaces SET access_idle_default_s = sqlc.narg(idle_default_s), access_idle_max_s = sqlc.narg(idle_max_s),
  access_age_max_s = sqlc.narg(age_max_s), access_limits_asked = @asked
WHERE workspace_id = @workspace_id;

-- name: SetOwnAccessLimits :exec
UPDATE workspaces SET access_own_idle_max_s = sqlc.narg(idle_max_s), access_own_age_max_s = sqlc.narg(age_max_s)
WHERE workspace_id = @workspace_id;

-- name: HoldAccessesOff :many
-- Before the workspace's limits change to these: the living accesses that would end sooner by them, and within the notice, get
-- the notice, but never longer than they had. In the order of RevokeTokenFamilyTree; each is a root.
WITH reached AS (
  SELECT f.id FROM token_families f
  JOIN workspaces w ON w.workspace_id = f.workspace_id
  WHERE f.workspace_id = @workspace_id AND f.parent_family_id IS NULL AND f.refreshable AND f.revoked_at IS NULL
    AND kelso_family_end(f, w, true) > clock_timestamp()
    AND kelso_access_end_under(f, w, sqlc.narg(idle_max_s), sqlc.narg(age_max_s))
      < least(kelso_family_end(f, w, true), clock_timestamp() + make_interval(secs => @notice_s::integer))
  ORDER BY f.id
  FOR NO KEY UPDATE OF f
)
UPDATE token_families f
SET not_before = greatest(f.not_before, least(kelso_family_end(f, w, true), clock_timestamp() + make_interval(secs => @notice_s::integer))),
  held_since = clock_timestamp()
FROM workspaces w
WHERE w.workspace_id = @workspace_id AND f.workspace_id = w.workspace_id AND f.id IN (SELECT reached.id FROM reached)
RETURNING f.id, f.root_principal_id, coalesce(f.app_id, f.principal_id)::text AS holder;

-- name: ListLivingAccesses :many
-- The accesses given by @roots, a user or agents of the workspace themselves, that still live: who holds each, when it ends if nothing more happens and by what (05 The clock). Times
-- in seconds since 1970, and 0 where there is none.
SELECT f.id, f.principal_id, coalesce(f.app_id, '')::text AS app_id, f.idle_lifted,
       coalesce(extract(epoch FROM nullif(kelso_family_end(f, w, true), 'infinity')), 0)::bigint AS ends_at,
       coalesce(extract(epoch FROM kelso_fixed_end(f, w)), 0)::bigint AS fixed_end,
       coalesce(extract(epoch FROM f.not_after), 0)::bigint AS chosen_end, coalesce(kelso_idle_s(f, w), 0)::bigint AS idle_s, coalesce(extract(epoch FROM f.told_end), 0)::bigint AS told_end,
       extract(epoch FROM f.created_at)::bigint AS given_at, extract(epoch FROM clock_timestamp())::bigint AS now,
       kelso_access_end_by(f, w)::text AS ended_by, coalesce(extract(epoch FROM f.last_used_at), 0)::bigint AS last_used,
       coalesce(extract(epoch FROM f.not_before), 0)::bigint AS not_before,
       coalesce(extract(epoch FROM f.held_since), 0)::bigint AS held_since, coalesce(f.told_idle_s, 0)::bigint AS told_idle_s, f.told_count
FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.root_principal_id = ANY(@roots::text[]) AND f.parent_family_id IS NULL AND f.refreshable
  AND f.revoked_at IS NULL AND kelso_family_end(f, w, true) > clock_timestamp()
ORDER BY f.id
LIMIT 2000;

-- name: GetLivingAccess :one
-- One of them by its id, if this holder has it itself: ListLivingAccesses is cut, and long for one row.
SELECT f.id, f.principal_id, coalesce(f.app_id, '')::text AS app_id, f.idle_lifted,
       coalesce(extract(epoch FROM nullif(kelso_family_end(f, w, true), 'infinity')), 0)::bigint AS ends_at,
       coalesce(extract(epoch FROM kelso_fixed_end(f, w)), 0)::bigint AS fixed_end,
       coalesce(extract(epoch FROM f.not_after), 0)::bigint AS chosen_end, coalesce(kelso_idle_s(f, w), 0)::bigint AS idle_s, coalesce(extract(epoch FROM f.told_end), 0)::bigint AS told_end,
       extract(epoch FROM f.created_at)::bigint AS given_at, extract(epoch FROM clock_timestamp())::bigint AS now,
       kelso_access_end_by(f, w)::text AS ended_by, coalesce(extract(epoch FROM f.last_used_at), 0)::bigint AS last_used,
       coalesce(extract(epoch FROM f.not_before), 0)::bigint AS not_before,
       coalesce(extract(epoch FROM f.held_since), 0)::bigint AS held_since, coalesce(f.told_idle_s, 0)::bigint AS told_idle_s, f.told_count
FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.id = @id AND f.root_principal_id = @root_principal_id AND f.principal_id = @principal_id
  AND coalesce(f.app_id, '') = @app_id::text AND f.parent_family_id IS NULL AND f.refreshable
  AND f.revoked_at IS NULL AND kelso_family_end(f, w, true) > clock_timestamp();

-- name: ToldAccessEnd :exec
-- The person was told that this access ends then (seconds since 1970), and of this time without use of the workspace.
UPDATE token_families SET told_end = to_timestamp(@ends_at::bigint), told_idle_s = sqlc.narg(idle_s), told_count = told_count + 1
WHERE workspace_id = @workspace_id AND id = @id;

-- name: ListEndedUnseen :many
-- The accesses of @roots (as in ListLivingAccesses) that ended by themselves and that they haven't seen as ended, the latest first. None whose end they
-- chose for less than a day (a day has a minute of play, as in accessEnd), none whose holder got a later one or still has
-- another, and none whose agent or app they removed since.
SELECT f.principal_id, coalesce(f.app_id, '')::text AS app_id, f.revoked_reason, f.revoked_at
FROM token_families f
WHERE f.workspace_id = @workspace_id AND f.root_principal_id = ANY(@roots::text[]) AND f.parent_family_id IS NULL AND f.refreshable
  AND f.end_seen_at IS NULL AND f.revoked_reason IN ('authorization_inactive', 'authorization_expired')
  AND NOT (f.revoked_reason = 'authorization_expired' AND coalesce(f.not_after - f.created_at < interval '1439 minutes', false))
  AND NOT EXISTS (SELECT 1 FROM token_families n
    WHERE n.workspace_id = f.workspace_id AND n.principal_id = f.principal_id AND n.root_principal_id = f.root_principal_id
      AND n.app_id IS NOT DISTINCT FROM f.app_id AND n.parent_family_id IS NULL AND n.refreshable
      AND (n.created_at > f.created_at OR n.revoked_at IS NULL))
  AND NOT EXISTS (SELECT 1 FROM agents g
    WHERE g.workspace_id = f.workspace_id AND g.id = f.principal_id AND g.status <> 'active')
  AND (f.app_id IS NULL OR EXISTS (SELECT 1 FROM app_consents c
    WHERE c.workspace_id = f.workspace_id AND c.user_id = f.root_principal_id AND c.app_id = f.app_id))
ORDER BY f.revoked_at DESC, f.id
LIMIT 200;

-- name: SeeEndedAccesses :exec
-- The user has seen that the accesses of this holder ended.
UPDATE token_families SET end_seen_at = clock_timestamp()
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND parent_family_id IS NULL AND end_seen_at IS NULL
  AND revoked_reason IN ('authorization_inactive', 'authorization_expired')
  AND CASE WHEN app_id IS NULL THEN principal_id = @holder::text ELSE app_id = @holder::text END;

-- name: LockLivingAccesses :many
-- The living accesses that a user gave to a holder: a device, an agent or an app.
SELECT f.id FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.root_principal_id = @root_principal_id AND f.parent_family_id IS NULL AND f.refreshable
  AND f.revoked_at IS NULL AND kelso_family_end(f, w, true) > clock_timestamp()
  AND CASE WHEN f.app_id IS NULL THEN f.principal_id = @holder::text ELSE f.app_id = @holder::text END
ORDER BY f.id
FOR NO KEY UPDATE OF f;

-- name: LiftIdleLimit :exec
-- Whether the default limit without use ends these accesses, with what was exchanged from them or lent.
UPDATE token_families tf SET idle_lifted = @lifted
WHERE tf.workspace_id = @workspace_id AND tf.id IN (
  SELECT f.id FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.counts_for = ANY(@ids::text[]) AND f.revoked_at IS NULL
  ORDER BY f.depth, f.id
  FOR NO KEY UPDATE);

-- name: LiftChosenEnd :execrows
-- Takes the end that a person chose off these accesses, and off what was exchanged from them or lent for as long as they last. What
-- was lent for less keeps its own.
UPDATE token_families tf SET not_after = NULL
WHERE tf.workspace_id = @workspace_id AND tf.id IN (
  SELECT f.id FROM token_families f
  JOIN token_families a ON a.workspace_id = f.workspace_id AND a.id = f.counts_for
  WHERE a.workspace_id = @workspace_id AND a.id = ANY(@ids::text[])
    AND f.not_after = a.not_after AND f.refreshable AND f.revoked_at IS NULL
  ORDER BY f.depth, f.id
  FOR NO KEY UPDATE OF f);

-- name: AccessChosenEnd :one
-- The end that was chosen for an access. Until the transaction ends nobody takes it off.
SELECT not_after FROM token_families WHERE workspace_id = @workspace_id AND id = @id FOR SHARE;

-- name: ListUnusedRefreshTokens :many
-- The refresh tokens that a user's accesses of a holder go on with, and what was exchanged from them or lent.
SELECT r.id FROM refresh_tokens r
JOIN token_families f ON f.workspace_id = r.workspace_id AND f.id = r.family_id
JOIN token_families a ON a.workspace_id = f.workspace_id AND a.id = f.counts_for
WHERE r.workspace_id = @workspace_id AND r.used_at IS NULL AND f.revoked_at IS NULL AND a.revoked_at IS NULL
  AND a.root_principal_id = @root_principal_id AND a.principal_id = @holder::text;

-- name: UseAccesses :exec
-- Counts as a use now of accesses that LockLivingAccesses found, however recent the last one is: their person asked for it. It
-- doesn't ask again whether they live: one whose default limit was just put back may be long over by its last use.
UPDATE token_families f SET last_used_at = clock_timestamp(), use_lag_s = kelso_use_lag(f, w)
FROM workspaces w
WHERE f.workspace_id = @workspace_id AND f.id = ANY(@ids::text[]) AND w.workspace_id = f.workspace_id;

-- name: CountLivingAccesses :one
SELECT count(*) FROM token_families f
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.parent_family_id IS NULL AND f.refreshable AND f.revoked_at IS NULL
  AND kelso_family_end(f, w, true) > clock_timestamp();

-- name: LockActiveDevice :one
-- An active device, locked; no row when it is signed out already or another transaction holds it (a sign-out, a
-- touch, another gateway's sweep), so the sweep never waits on a device row while it holds its families.
SELECT * FROM devices
WHERE workspace_id = @workspace_id AND id = @id AND status = 'active'
FOR UPDATE SKIP LOCKED;

-- name: ListUsableConnections :many
-- The connections that a user or an agent of the workspace (@root) can use, of refs (ids or labels) or, with NULL, all of them, in
-- label order, by the rule of MemberVisibility. A disabled one too, since it may be enabled again, and a removed one with
-- @removed.
SELECT c.id, c.label, c.connector, c.status FROM connections c
WHERE c.workspace_id = @workspace_id AND (c.status <> 'removed' OR @removed::bool)
  AND (sqlc.narg('refs')::text[] IS NULL OR c.id = ANY(sqlc.narg('refs')::text[]) OR c.label = ANY(sqlc.narg('refs')::text[]))
  AND CASE WHEN c.scope = 'personal' THEN c.owner_user_id = @root::text
             AND EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = c.workspace_id AND u.id = @root::text AND u.status = 'active')
           ELSE (@root::text NOT LIKE 'agt\_%' OR kelso_agent_has(c.workspace_id, @root::text, c.id))
             AND (NOT EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)
                  OR EXISTS (SELECT 1 FROM connection_members m
                             WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id
                               AND (m.principal_id = @root::text
                                    OR m.role_id IN (SELECT b.role_id FROM role_bindings b
                                                     WHERE b.workspace_id = c.workspace_id AND b.user_id = @root::text
                                                       AND b.scope = 'workspace')))
                     AND (@root::text LIKE 'agt\_%'
                          OR EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = c.workspace_id AND u.id = @root::text AND u.status = 'active'))) END
ORDER BY c.label, c.id;

-- name: LockAgent :one
-- An agent, locked: a reset, the binding of its new key and a new login of it wait for each other.
SELECT * FROM agents WHERE workspace_id = @workspace_id AND id = @id FOR NO KEY UPDATE;

-- name: AgentAwaitsKey :one
SELECT EXISTS (SELECT 1 FROM token_families
  WHERE workspace_id = @workspace_id AND principal_id = @agent_id AND awaits_key AND revoked_at IS NULL)::boolean AS awaits;

-- name: ListAgentAccessFamilies :many
-- The living families of an agent's own accesses, the accesses first, each kind by the last use or the newest: what a reset lets go
-- on, and what a new key is bound to. What was lent to the agent isn't its own.
SELECT f.id, f.parent_family_id, f.wsid, f.resource, f.not_after, f.idle_lifted, f.awaits_key FROM token_families f
JOIN token_families a ON a.workspace_id = f.workspace_id AND a.id = f.counts_for
JOIN workspaces w ON w.workspace_id = f.workspace_id
WHERE f.workspace_id = @workspace_id AND f.principal_id = @agent_id AND a.principal_id = f.principal_id
  AND f.refreshable AND f.revoked_at IS NULL AND a.revoked_at IS NULL
  AND kelso_family_end(f, w, true) > clock_timestamp() AND kelso_family_end(a, w, true) > clock_timestamp()
  AND NOT kelso_session_closed(f.workspace_id, f.wsid)
ORDER BY f.depth, f.last_used_at DESC NULLS LAST, f.created_at DESC, f.id;

-- name: FollowFamily :execrows
-- The family @id goes on for @was, as it is, and waits for a key. It keeps the key of the one before until then: without one it would
-- be a family of bearer tokens.
INSERT INTO token_families (
  workspace_id, id, principal_id, parent_family_id, root_principal_id, level, scopes, constraints, constraints_version, wsid,
  dpop_jkt, client_id, depth, created_at, renewed_at, not_before, not_after, auth_time, refreshable, resource, app_id, managed_kid,
  idle_lifted, told_end, held_since, told_idle_s, told_count, reach, awaits_key)
SELECT o.workspace_id, @id::text, principal_id, sqlc.narg(parent)::text, root_principal_id, level, scopes, constraints,
  constraints_version, wsid, dpop_jkt, client_id, depth, created_at, renewed_at, not_before, not_after, auth_time, refreshable,
  resource, app_id, managed_kid, idle_lifted, told_end, held_since, told_idle_s, told_count, reach, true
FROM token_families o WHERE o.workspace_id = @workspace_id AND o.id = @was::text;

-- name: FollowUse :exec
-- A reset is no use of the access: its last one stays what it was (a new family counts as used when it is made).
UPDATE token_families n SET last_used_at = o.last_used_at, use_lag_s = o.use_lag_s
FROM token_families o
WHERE n.workspace_id = @workspace_id AND n.id = @id::text AND o.workspace_id = n.workspace_id AND o.id = @was::text;

-- name: BindFamilyKey :execrows
UPDATE token_families SET dpop_jkt = @jkt::text, awaits_key = false, renewed_at = clock_timestamp()
WHERE workspace_id = @workspace_id AND id = @id AND awaits_key AND revoked_at IS NULL;

-- name: SetAgentKey :exec
UPDATE agents SET jkt = @jkt WHERE workspace_id = @workspace_id AND id = @id;

-- name: PutAgentKeyCode :one
INSERT INTO agent_key_codes (workspace_id, agent_id, code_hash, expires_at)
VALUES (@workspace_id, @agent_id, @code_hash, clock_timestamp() + make_interval(secs => @ttl_s::integer))
ON CONFLICT (workspace_id, agent_id) DO UPDATE SET code_hash = excluded.code_hash, attempts = 0, expires_at = excluded.expires_at
RETURNING expires_at;

-- name: LockAgentKeyCode :one
SELECT code_hash, attempts, (expires_at > clock_timestamp())::boolean AS in_time FROM agent_key_codes
WHERE workspace_id = @workspace_id AND agent_id = @agent_id
FOR UPDATE;

-- name: MissAgentKeyCode :exec
UPDATE agent_key_codes SET attempts = attempts + 1 WHERE workspace_id = @workspace_id AND agent_id = @agent_id;

-- name: DropAgentKeyCode :exec
DELETE FROM agent_key_codes WHERE workspace_id = @workspace_id AND agent_id = @agent_id;

-- name: SetAgentPairingChoice :execrows
-- The choice is stored only with the decision that this transaction approved.
UPDATE device_authorizations SET agent_pairing = @agent_pairing
WHERE workspace_id = @workspace_id AND id = @id AND status = 'approved';

-- name: PersonalConnectionIDs :many
SELECT id FROM connections
WHERE workspace_id = @workspace_id AND scope = 'personal' AND owner_user_id = @owner_user_id::text
ORDER BY id;
