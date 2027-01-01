-- Browser sessions (gateway/internal/browsers; docs/design/38-browser-sessions.md). Whoever changes a profile's session or
-- wanted state holds the lock of BrowserProfileLock, so everything about one profile happens one after the other.

-- name: BrowserProfileLock :many
SELECT * FROM browser_profiles WHERE workspace_id = @workspace_id AND connection_id = @connection_id FOR UPDATE;

-- name: BrowserProfileGet :many
SELECT * FROM browser_profiles WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileNumbers :many
SELECT connection_id, number FROM browser_profiles
WHERE workspace_id = @workspace_id AND connection_id = ANY(@connection_ids::text[]);

-- name: BrowserProfileInsert :exec
INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes)
VALUES (@workspace_id, @connection_id, @hosts, @max_file_bytes);

-- name: BrowserProfileInsertAtProvider :exec
INSERT INTO browser_profiles (workspace_id, connection_id, hosts, every_site, max_file_bytes, provider, provider_account, provider_profile)
VALUES (@workspace_id, @connection_id, '{}', true, 0, @provider::text, @provider_account::text, @provider_profile::text);

-- name: BrowserProfileRelease :exec
-- Lets the provider's profile be connected again, unless a browser may still be able to write it.
UPDATE browser_profiles b SET released_at = @now::timestamptz WHERE b.workspace_id = @workspace_id AND b.connection_id = @connection_id
  AND NOT EXISTS (SELECT 1 FROM browser_runs r WHERE r.workspace_id = b.workspace_id AND r.connection_id = b.connection_id
    AND kelso_browser_keeps(r.holds, r.state, r.freed_by));

-- name: BrowserProfilesLeft :many
-- Connections to a provider's profile that were removed, or whose creation broke off, but that still keep it from being
-- connected again. The provider keeps the sign-ins, so a personal one comes back to its same owner alone.
SELECT b.connection_id FROM browser_profiles b
JOIN connections c ON c.workspace_id = b.workspace_id AND c.id = b.connection_id
WHERE b.workspace_id = @workspace_id AND b.provider = @provider::text AND b.provider_account = @provider_account::text
  AND b.provider_profile = @provider_profile::text AND b.released_at IS NULL
  AND (c.status = 'removed' OR c.status = 'pending' AND c.created_at < @before::timestamptz)
  AND (c.owner_user_id IS NULL OR c.owner_user_id = @by::text)
FOR NO KEY UPDATE OF b, c;

-- name: BrowserProfileActivate :execrows
UPDATE connections SET status = 'active', updated_at = @now WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: BrowserProfileOwnerThere :one
-- 1 while a profile's owner hasn't left the workspace, 0 afterwards.
SELECT count(*) FROM users WHERE workspace_id = @workspace_id AND id = @id AND status NOT IN ('left', 'deleted');

-- name: BrowserProfileSet :exec
-- The wanted state with its number, the session that has the profile and its lease, in one step.
UPDATE browser_profiles SET number = @number, want = sqlc.narg(want), session_id = sqlc.narg(session_id), lease_end = sqlc.narg(lease_end),
  uncertain_since = sqlc.narg(uncertain_since)
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileConnection :many
-- The profile's connection, the status of its browser host or provider, and whether the workspace is being deleted.
SELECT sqlc.embed(c), coalesce(h.status, v.status, '')::text AS holder_status, coalesce(h.connection, 0)::bigint AS host_connection,
       v.owner_user_id AS provider_owner,
       EXISTS (SELECT 1 FROM workspace_fences f WHERE f.workspace_id = c.workspace_id AND f.state <> 'open')::boolean AS closed
FROM connections c
LEFT JOIN browser_hosts h ON h.workspace_id = c.workspace_id AND h.id = c.browser_host_id
LEFT JOIN connections v ON v.workspace_id = c.workspace_id AND v.id = c.browser_provider_id
WHERE c.workspace_id = @workspace_id AND (c.id = @ref OR c.label = @ref) AND c.connector = 'browser';

-- name: BrowserProfileLabels :many
-- Every profile that is in use, whoever may see it.
SELECT id, label FROM connections
WHERE workspace_id = @workspace_id AND connector = 'browser' AND status = 'active' ORDER BY label;

-- name: BrowserConnectionHost :many
-- The browser host of any connection, null for one of a broker.
SELECT browser_host_id FROM connections WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserProfilesOfHost :many
SELECT p.connection_id FROM browser_profiles p
JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
WHERE p.workspace_id = @workspace_id AND c.browser_host_id = @host_id::text ORDER BY p.connection_id;

-- name: BrowserHostPersonalProfiles :many
-- The personal profiles on a host that aren't removed, with their owners.
SELECT id, owner_user_id FROM connections
WHERE workspace_id = @workspace_id AND browser_host_id = @host_id::text AND scope = 'personal' AND status <> 'removed'
ORDER BY id;

-- name: BrowserProfilesDue :many
-- Profiles whose lease has run out, with a session that has waited too long, or taken on a browser host that was given up.
SELECT p.connection_id FROM browser_profiles p
WHERE p.workspace_id = @workspace_id AND (p.lease_end <= @now::timestamptz OR EXISTS (
  SELECT 1 FROM browser_sessions s WHERE s.workspace_id = p.workspace_id AND s.connection_id = p.connection_id
    AND s.state = 'waiting' AND s.turn_at IS NULL AND s.queued_at <= @queued_before::timestamptz)
  OR EXISTS (SELECT 1 FROM browser_person_sessions x JOIN browser_sessions s
    ON s.workspace_id = x.workspace_id AND s.id = x.session_id
    WHERE x.workspace_id = p.workspace_id AND x.session_id = p.session_id
      AND s.state NOT IN ('ending', 'ended') AND x.ends_at <= @now::timestamptz)
  OR (p.session_id IS NOT NULL OR p.uncertain_since IS NOT NULL) AND EXISTS (
    SELECT 1 FROM connections c JOIN browser_hosts h ON h.workspace_id = c.workspace_id AND h.id = c.browser_host_id
    WHERE c.workspace_id = p.workspace_id AND c.id = p.connection_id AND h.status = 'gone'))
ORDER BY p.connection_id;

-- name: BrowserHostGet :many
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserHostConnected :many
-- A new connection's number, for an active host only. A pause or a withdrawal raises the number under the same row
-- lock, so a connection either gets its number before it, and counts for nothing after it, or gets none.
UPDATE browser_hosts SET connection = connection + 1, last_connection = connection + 1
WHERE workspace_id = @workspace_id AND id = @id AND status = 'active'
RETURNING connection;

-- name: BrowserHostLock :many
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: BrowserHostSetEvents :exec
UPDATE browser_hosts SET events_stored = @events_stored WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserHostByKey :many
-- The host whose present key this is. An older key of a host that came back finds nothing.
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND key_id = @key_id::text;

-- name: BrowserHostByKeyForUpdate :many
-- BrowserHostByKey, locked until the transaction ends: a registration checks who may manage the host that it changes.
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND key_id = @key_id::text FOR UPDATE;

-- name: BrowserHostByName :many
SELECT * FROM browser_hosts WHERE workspace_id = @workspace_id AND name = @name AND status <> 'gone';

-- name: BrowserHostList :many
-- Hosts with the machine that their local token named, if any. pick, if given, picks one; owner, if given, keeps only
-- that user's personal hosts. Withdrawn hosts and those that don't come back only with removed.
SELECT sqlc.embed(h), t.local_machine,
  (SELECT count(*) FROM browser_sessions s JOIN connections c
   ON c.workspace_id = s.workspace_id AND c.id = s.connection_id
   WHERE c.workspace_id = h.workspace_id AND c.browser_host_id = h.id
     AND s.person_id IS NOT NULL AND s.state <> 'ended') AS person_sign_ins
FROM browser_hosts h
  LEFT JOIN broker_join_tokens t ON t.workspace_id = h.workspace_id AND t.id = h.join_token_id
WHERE h.workspace_id = @workspace_id AND (sqlc.narg(pick)::text IS NULL OR h.id = sqlc.narg(pick))
  AND (sqlc.narg(owner)::text IS NULL OR h.scope = 'personal' AND h.owner_user_id = sqlc.narg(owner))
  AND (@removed::boolean OR h.status NOT IN ('removed', 'gone'))
ORDER BY h.name, h.id LIMIT @max;

-- name: BrowserHostCutNotify :exec
-- Tells every gateway process on the database to cut a host's connection, or that one has, at the commit
-- (browsers.CutChannel).
SELECT pg_notify('browser_host_cut', @kind::text || ' ' || @workspace_id::text || ' ' || @rest::text);

-- name: GatewayInstancesSeen :many
SELECT instance FROM gateway_instances WHERE workspace_id = @workspace_id AND seen_at >= @since ORDER BY instance;

-- name: BrowserHostInsert :one
INSERT INTO browser_hosts (workspace_id, id, name, status, scope, owner_user_id, key_id, identity_pub, join_token_id, join_gid,
                           sas, version, registered_from, approved_by, approved_at, created_at)
VALUES (@workspace_id, @id, @name, @status, @scope, sqlc.narg(owner_user_id), @key_id, @identity_pub, @join_token_id,
        @join_gid, @sas, @version, @registered_from, sqlc.narg(approved_by), sqlc.narg(approved_at), @now)
RETURNING *;

-- name: BrowserHostRetoken :many
-- A host that waits for its code, or never got its certificate, comes with a new token: the record takes what the token
-- says, and its code.
UPDATE browser_hosts SET name = @name, status = @status, scope = @scope, owner_user_id = sqlc.narg(owner_user_id),
  join_token_id = @join_token_id, sas = @sas, version = @version, registered_from = @registered_from,
  approved_by = sqlc.narg(approved_by), approved_at = sqlc.narg(approved_at)
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('pending', 'active')
RETURNING *;

-- name: BrowserHostApprove :many
-- A person compared the code: a pending host becomes active, if the code is still its own.
UPDATE browser_hosts SET status = 'active', approved_by = @by::text, approved_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending' AND sas = @sas
RETURNING *;

-- name: BrowserHostPause :many
-- Pausing and resuming change nothing but whether the host is let in. A pause, a withdrawal and giving up raise the
-- number of the host's connection, so that whatever its connection of before says counts for nothing on any gateway.
UPDATE browser_hosts SET status = CASE WHEN @pause::boolean THEN 'paused' ELSE 'active' END,
  connection = connection + CASE WHEN @pause::boolean THEN 1 ELSE 0 END
WHERE workspace_id = @workspace_id AND id = @id AND status IN ('active', 'paused')
RETURNING *;

-- name: BrowserHostWithdraw :many
-- Its certificates and renewals are refused from now on. Its row and its profiles stay.
UPDATE browser_hosts SET status = 'removed', withdrawn_by = @by::text, withdrawn_at = @now::timestamptz,
  connection = connection + 1
WHERE workspace_id = @workspace_id AND id = @id AND status NOT IN ('removed', 'gone')
RETURNING *;

-- name: BrowserHostGiveUp :many
-- Final: the host doesn't come back. Its key is never let in again.
UPDATE browser_hosts SET status = 'gone', connection = connection + 1, withdrawn_by = COALESCE(withdrawn_by, @by::text),
  withdrawn_at = COALESCE(withdrawn_at, @now::timestamptz)
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'gone'
RETURNING *;

-- name: BrowserHostProfilesDeleted :exec
UPDATE browser_hosts SET profiles_deleted_at = coalesce(profiles_deleted_at, @now::timestamptz) WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserHostCertificateIssued :exec
UPDATE browser_hosts SET cert_not_after = @cert_not_after::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionInsert :exec
INSERT INTO browser_sessions (workspace_id, id, connection_id, family_id, work_session_id, purpose, start_url, length_s, state,
                              created_at)
VALUES (@workspace_id, @id, @connection_id, @family_id, @work_session_id, @purpose, @start_url, @length_s, 'asked',
        @now);

-- name: BrowserSessionGet :many
SELECT * FROM browser_sessions WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionSame :many
-- The session that was opened by the same request before, if it hasn't ended.
SELECT id FROM browser_sessions
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND family_id = @family_id AND work_session_id = @work_session_id
  AND purpose = @purpose AND start_url = @start_url AND length_s = @length_s AND state NOT IN ('asked', 'ending', 'ended')
ORDER BY created_at DESC LIMIT 1;

-- name: BrowserSessionSameAsked :many
-- Lock these approvals before the profile, then recheck whether their sessions opened meanwhile.
SELECT approval_id FROM browser_sessions
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND family_id = @family_id AND work_session_id = @work_session_id
  AND purpose = @purpose AND start_url = @start_url AND length_s = @length_s AND state = 'asked' AND approval_id IS NOT NULL
ORDER BY approval_id;

-- name: BrowserSessionsQueued :many
-- The queue, without the session that has the profile.
SELECT s.* FROM browser_sessions s
JOIN browser_profiles p ON p.workspace_id = s.workspace_id AND p.connection_id = s.connection_id
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.state = 'waiting'
  AND s.id IS DISTINCT FROM p.session_id
ORDER BY s.queued_at, s.place;

-- name: BrowserSessionsQueuedBy :one
-- How many in the queue are of the person who is at the root of a token family, with any of their agents.
SELECT count(*) FROM browser_sessions s
JOIN browser_profiles p ON p.workspace_id = s.workspace_id AND p.connection_id = s.connection_id
JOIN token_families f ON f.workspace_id = s.workspace_id AND f.id = s.family_id
JOIN token_families own ON own.workspace_id = f.workspace_id AND own.root_principal_id = f.root_principal_id
WHERE s.workspace_id = @workspace_id AND s.connection_id = @connection_id AND s.state = 'waiting'
  AND s.id IS DISTINCT FROM p.session_id AND own.id = @family_id;

-- name: BrowserSessionQueue :execrows
UPDATE browser_sessions SET state = 'waiting', queued_at = @now::timestamptz, approval_id = sqlc.narg(approval_id)
WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked';

-- name: BrowserSessionAsked :exec
-- The approval that a session waits for.
UPDATE browser_sessions SET approval_id = @approval_id::text
WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked' AND approval_id IS NULL;

-- name: BrowserSessionsNotApproved :exec
-- Ends the sessions whose approval has ended without opening them, or only the one with this id.
UPDATE browser_sessions s SET state = 'ended', end_reason = 'approval_' || a.status, ended_at = @now::timestamptz
FROM approvals a
WHERE s.workspace_id = @workspace_id AND s.state = 'asked' AND (sqlc.narg(id)::text IS NULL OR s.id = sqlc.narg(id))
  AND a.workspace_id = s.workspace_id AND a.id = s.approval_id
  AND a.status IN ('denied', 'expired', 'cancelled', 'failed', 'unknown');

-- name: BrowserSessionSet :exec
UPDATE browser_sessions SET state = @state, turn_at = sqlc.narg(turn_at), active_at = sqlc.narg(active_at),
                            person_since = sqlc.narg(person_since), person_ms = @person_ms
WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionToken :exec
-- The hash of a new token for the session's agent, in place of the one before.
UPDATE browser_sessions SET agent_token = @token::bytea, agent_number = @number::bigint WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserSessionEnding :exec
UPDATE browser_sessions SET state = 'ending', end_reason = @reason::text
WHERE workspace_id = @workspace_id AND id = @id AND state NOT IN ('ending', 'ended');

-- name: BrowserSessionEnded :exec
-- The reason it was ending for stays.
UPDATE browser_sessions SET state = 'ended', end_reason = coalesce(end_reason, @reason::text), ended_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND state <> 'ended';

-- name: BrowserSessionForget :exec
-- One that was asked for and that nobody can approve any more.
DELETE FROM browser_sessions WHERE workspace_id = @workspace_id AND id = @id AND state = 'asked';

-- name: BrowserSessionsForgetAsked :exec
DELETE FROM browser_sessions WHERE workspace_id = @workspace_id AND state = 'asked' AND created_at < @before::timestamptz;

-- Browsers at a provider (browser_runs). Whoever changes one that has a profile holds the profile's lock first.

-- name: BrowserRunInsert :execrows
-- 0 for a browser that is stored already, by another gateway at the same moment for example.
INSERT INTO browser_runs (workspace_id, id, provider_id, connection_id, session_id, number, root, state, holds, limit_s, sent_at, next_try,
                          external_id, started_at, end_reason, over_at)
VALUES (@workspace_id, @id, @provider_id, sqlc.narg(connection_id), sqlc.narg(session_id), sqlc.narg(number), @root, @state, @holds,
        sqlc.narg(limit_s), @sent_at, @next_try::timestamptz, sqlc.narg(external_id), sqlc.narg(started_at), sqlc.narg(end_reason),
        sqlc.narg(over_at))
ON CONFLICT (workspace_id, provider_id, external_id) DO NOTHING;

-- name: BrowserRunConnection :many
SELECT connection_id FROM browser_runs WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserRunLock :many
SELECT * FROM browser_runs WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: BrowserRunHolding :many
-- The browser that keeps a profile from everybody else.
SELECT * FROM browser_runs WHERE workspace_id = @workspace_id AND connection_id = @connection_id::text
  AND kelso_browser_keeps(holds, state, freed_by) ORDER BY holds DESC, id LIMIT 1 FOR UPDATE;

-- name: BrowserRunReleased :many
-- The browsers that a person freed the profile from, and that aren't settled yet, or may still come: as long as the seal counts them
-- (kelso_browser_open), and those that aren't saved yet.
SELECT * FROM browser_runs WHERE workspace_id = @workspace_id AND connection_id = @connection_id::text
  AND freed_by IS NOT NULL AND (state = 'ended' OR kelso_browser_open(state, freed_by, gone_by, over_at, @now::timestamptz))
ORDER BY sent_at, id;

-- name: BrowserRunSet :exec
-- Whoever said that the browser is gone was wrong if it has to be ended after that.
UPDATE browser_runs SET external_id = sqlc.narg(external_id), state = @state, holds = @holds, started_at = sqlc.narg(started_at),
                        searched_at = sqlc.narg(searched_at), ended_at = sqlc.narg(ended_at), end_reason = sqlc.narg(end_reason),
                        freed_by = sqlc.narg(freed_by), tries = @tries, next_try = sqlc.narg(next_try),
                        uncertain_since = sqlc.narg(uncertain_since),
                        gone_by = CASE WHEN @state = 'ending' THEN NULL ELSE gone_by END
WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowserRunGone :execrows
-- Somebody's word that a browser is gone, which counts only in a workspace that is being deleted. The first word stands.
UPDATE browser_runs r SET gone_by = coalesce(r.gone_by, @gone_by::text) WHERE r.workspace_id = @workspace_id AND r.id = @id
  AND EXISTS (SELECT 1 FROM workspace_fences f WHERE f.workspace_id = r.workspace_id AND f.state = 'closed');

-- name: BrowserRunNeverCame :execrows
-- A person's word that nothing came of a start that they freed the profile from. Only where the provider guarantees nothing:
-- elsewhere it is over by itself, and until then a removed connection still needs its credential for it.
UPDATE browser_runs SET gone_by = @gone_by::text WHERE workspace_id = @workspace_id AND id = @id
  AND state = 'freed' AND freed_by IS NOT NULL AND over_at IS NULL AND gone_by IS NULL;

-- name: BrowserRunsClaim :many
-- Takes what is due, for as long as this gateway may work on it. If it stops, the next one takes it after that.
UPDATE browser_runs b SET next_try = @until::timestamptz
WHERE b.workspace_id = @workspace_id AND b.id IN (
  SELECT r.id FROM browser_runs r WHERE r.workspace_id = @workspace_id AND r.next_try <= @now::timestamptz
  ORDER BY r.next_try LIMIT @most FOR UPDATE SKIP LOCKED)
RETURNING b.*;

-- name: BrowserProfilesToStart :many
-- Profiles whose turn it is for a session that no browser has been asked for, or for which nothing was started.
SELECT p.connection_id FROM browser_profiles p
JOIN browser_sessions s ON s.workspace_id = p.workspace_id AND s.id = p.session_id AND s.state = 'waiting'
WHERE p.workspace_id = @workspace_id AND p.provider IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM browser_runs r WHERE r.workspace_id = p.workspace_id AND r.connection_id = p.connection_id
                  AND (kelso_browser_keeps(r.holds, r.state, r.freed_by) OR r.sent_at > @since::timestamptz))
ORDER BY p.connection_id;

-- name: BrowserUnclearStart :one
-- What an unclear start does to the profile: its own choice, else the workspace's.
SELECT coalesce(p.unclear_start, w.browser_unclear_start)::text FROM browser_profiles p JOIN workspaces w ON w.workspace_id = p.workspace_id
WHERE p.workspace_id = @workspace_id AND p.connection_id = @connection_id;

-- name: BrowserRunKnown :many
-- The run of a browser that a provider lists: by the mark of its start, through whichever connection it is seen, or by the id that
-- this connection got for it. Another connection can open another account, where the same id is something else. external_id is ''
-- for one that can't be used.
SELECT * FROM browser_runs WHERE workspace_id = @workspace_id
  AND (id = @id AND state <> 'refused' AND (external_id IS NULL OR @external_id::text IN ('', external_id))
       OR provider_id = @provider_id AND external_id = @external_id)
ORDER BY id = @id DESC LIMIT 1;

-- name: BrowserProfileAtProvider :many
SELECT p.connection_id FROM browser_profiles p JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
WHERE p.workspace_id = @workspace_id AND c.browser_provider_id = @provider_id::text AND p.provider_profile = @provider_profile::text
  AND p.released_at IS NULL;

-- name: BrowserProfilesAtProviders :many
SELECT connection_id FROM browser_profiles WHERE workspace_id = @workspace_id AND provider IS NOT NULL AND released_at IS NULL ORDER BY connection_id;

-- name: BrowserProviders :many
-- The connections that can have browsers: also one that was disabled or removed, while a browser runs there or may still come.
SELECT c.id FROM connections c WHERE c.workspace_id = @workspace_id AND c.connector = ANY (@connectors::text[])
  AND c.broker_group_id IS NOT NULL AND (c.status = 'active' OR kelso_browsers_left(c.workspace_id, c.id, @now::timestamptz))
ORDER BY c.id;

-- name: BrowsersUnknown :one
SELECT browsers_unknown FROM connections WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrowsersUnknownSet :execrows
UPDATE connections SET browsers_unknown = @n WHERE workspace_id = @workspace_id AND id = @id AND browsers_unknown = @was;

-- name: BrowserRunsLeft :many
-- What keeps the workspace from being sealed (kelso_seal_browsers), with the names that a person knows.
SELECT r.id, r.state, r.sent_at, c.label AS provider, coalesce(p.label, '')::text AS profile, coalesce(r.external_id, '')::text AS browser
FROM browser_runs r JOIN connections c ON c.workspace_id = r.workspace_id AND c.id = r.provider_id
LEFT JOIN connections p ON p.workspace_id = r.workspace_id AND p.id = r.connection_id
WHERE r.workspace_id = @workspace_id
  AND kelso_browser_open(r.state, r.freed_by, r.gone_by, r.over_at, @now::timestamptz) ORDER BY r.sent_at, r.id;

-- name: BrowserHostsLeft :many
-- The workers that hold the workspace's deletion up: all of their profiles until they have confirmed that they deleted them, and those
-- that may have a browser (open), which also keep the workspace from being sealed (kelso_seal_browser_profiles).
SELECT h.id, h.name, h.status, string_agg(c.label, ', ' ORDER BY c.label)::text AS profiles,
  coalesce(string_agg(c.label, ', ' ORDER BY c.label) FILTER (WHERE p.session_id IS NOT NULL OR p.uncertain_since IS NOT NULL), '')::text AS open
FROM browser_profiles p JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
JOIN browser_hosts h ON h.workspace_id = c.workspace_id AND h.id = c.browser_host_id
WHERE p.workspace_id = @workspace_id AND h.status <> 'gone'
  AND (h.profiles_deleted_at IS NULL OR p.session_id IS NOT NULL OR p.uncertain_since IS NOT NULL)
GROUP BY h.id, h.name, h.status ORDER BY h.id;

-- name: BrowsersHoldStop :one
-- KeptHoldsStop for browsers alone.
SELECT EXISTS (SELECT 1 FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @connection_id
  AND c.end_stop = c.stops AND c.stops_confirmed = c.stops - 1 AND kelso_browsers_left(c.workspace_id, c.id, now()));

-- name: BrowserProviderPerson :one
-- On whose authority a browser is found and ended that no session names: whose the provider is, who adopted it, whoever had a
-- browser there last, or an owner of the workspace.
SELECT coalesce(c.owner_user_id, c.adopted_by,
  (SELECT r.root FROM browser_runs r WHERE r.workspace_id = c.workspace_id AND r.provider_id = c.id ORDER BY r.sent_at DESC LIMIT 1),
  (SELECT min(u.id) FROM role_bindings b JOIN roles o ON o.workspace_id = b.workspace_id AND o.id = b.role_id
   JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
   WHERE b.workspace_id = c.workspace_id AND o.name = 'owner' AND b.scope = 'workspace' AND u.status = 'active'), '')::text
FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @id;

-- name: BrowserProfilesList :many
SELECT c.id FROM connections c JOIN browser_profiles p ON p.workspace_id=c.workspace_id AND p.connection_id=c.id
WHERE c.workspace_id = @workspace_id AND c.connector = 'browser' AND c.status <> 'pending'
  AND p.deleted_at IS NULL AND p.dismissed_at IS NULL
  AND NOT (c.status='removed' AND c.label=c.id)
ORDER BY c.label;

-- name: BrowserProfileWorkers :many
-- A personal worker never holds another person's profile, or a shared profile.
SELECT h.*, (CASE WHEN u.id IS NULL THEN '' WHEN u.display_name='' THEN u.handle ELSE u.display_name||' (@'||u.handle||')' END)::text AS operator_name
FROM browser_hosts h LEFT JOIN users u ON u.workspace_id=h.workspace_id AND u.id=coalesce(h.owner_user_id,h.approved_by)
WHERE h.workspace_id = @workspace_id AND h.status = 'active'
  AND (h.scope = 'shared' OR h.owner_user_id = @owner::text AND @personal::boolean)
ORDER BY h.name, h.id;

-- name: BrowserProfileSettings :exec
UPDATE browser_profiles SET hosts = @hosts, max_file_bytes = @max_file_bytes
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileStatus :exec
UPDATE connections SET status = @status, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'removed';

-- name: BrowserProfileDelete :exec
UPDATE browser_profiles SET deletion_requested_at = coalesce(deletion_requested_at, @now::timestamptz), deletion_failed = false
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: BrowserProfileDeleted :exec
UPDATE browser_profiles SET deleted_at = CASE WHEN @confirmed::boolean THEN @now::timestamptz ELSE NULL END,
  deletion_failed = NOT @confirmed::boolean
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND deletion_requested_at IS NOT NULL AND deleted_at IS NULL;

-- name: BrowserSessionsToEnd :many
-- Pending approvals are ended under the profile lock; their approvals are withdrawn after this transaction commits.
-- An ended request with a pending approval retries a withdrawal that failed after the earlier commit.
SELECT b.* FROM browser_sessions b LEFT JOIN approvals a ON a.workspace_id=b.workspace_id AND a.id=b.approval_id
WHERE b.workspace_id = @workspace_id AND b.connection_id = @connection_id
  AND (b.state IN ('asked','waiting') OR b.state='ended' AND b.end_reason IN ('profile_changed','profile_removed') AND a.status='pending')
ORDER BY b.created_at,b.id;

-- name: BrowserProfileDismiss :exec
UPDATE browser_profiles SET dismissed_at = coalesce(dismissed_at, @now::timestamptz)
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;
