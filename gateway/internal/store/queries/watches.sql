-- Watches, sources and watch intake (gateway/internal/events; docs/design/23-events-and-watches.md). Every query runs
-- inside store.WithWorkspace and also filters by @workspace_id. Lookups that may find nothing are :many (zero or one
-- row).

-- name: WatchInsert :exec
INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, status, cap_s,
                     max_latency_s, owner_principal_id, chain, root_principal_id, client, policy_decision, principal,
                     policy_version, managed_epoch, created_at, updated_at)
VALUES (@workspace_id, @id, @connection_id, @kind, @args, @events::text[], @subscription_id::text, @source_id, 'active',
        @cap_s, @max_latency_s, @owner_principal_id, @chain::text[], @root_principal_id, @client, @policy_decision,
        @principal, @policy_version::bytea, @managed_epoch, @now, @now);

-- name: WatchGet :many
SELECT * FROM watches WHERE workspace_id = @workspace_id AND id = @id;

-- name: WatchGetForUpdate :many
SELECT * FROM watches WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: WatchListByOwner :many
-- A chain's watches, by id, after a cursor; an empty subscription matches every one.
SELECT * FROM watches
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND client = @client AND id > @after
  AND (@subscription_id::text = '' OR subscription_id = @subscription_id::text)
ORDER BY id LIMIT @lim;

-- name: WatchListByRoot :many
-- Every watch rooted at a user, whichever of their apps or agents owns it, by id, after a cursor; an empty
-- subscription matches every one.
SELECT * FROM watches
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND id > @after
  AND (@subscription_id::text = '' OR subscription_id = @subscription_id::text)
ORDER BY id LIMIT @lim;

-- name: WatchListAll :many
-- Every watch of the workspace (admins see metadata), by id, after a cursor.
SELECT * FROM watches
WHERE workspace_id = @workspace_id AND id > @after AND (@subscription_id::text = '' OR subscription_id = @subscription_id::text)
ORDER BY id LIMIT @lim;

-- name: WatchUpdate :execrows
-- A watch's events, subscription, source, cap and accepted latency after an update, with the principal and decision
-- it was evaluated under. One from before a reset, which may have come since the caller looked, only @by_its_person, for whom it
-- isn't one any more. @anew says that it gets something else from now on, so WatchesTakeUp sets its time again.
UPDATE watches w SET events = @events::text[], subscription_id = @subscription_id::text, source_id = @source_id,
                   cap_s = @cap_s, max_latency_s = @max_latency_s, principal = @principal, policy_decision = @policy_decision,
                   policy_version = @policy_version::bytea, managed_epoch = @managed_epoch, before_reset = false, updated_at = @now,
                   active_since = CASE WHEN @anew::boolean THEN NULL ELSE w.active_since END
WHERE w.workspace_id = @workspace_id AND w.id = @id AND (@by_its_person::boolean OR NOT kelso_watch_before_reset(w));

-- name: WatchesTakeUp :exec
-- Active watches get what their sources find from @now on: the ids are WatchesToTakeUp's, @now is read after them.
-- updated_at stays, for whoever is changing the watch.
UPDATE watches SET active_since = @now::timestamptz WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]);

-- name: WatchesToTakeUp :many
-- The active watches whose time isn't set, locked. Only a watch whose own change is committed is here, and a batch taken in
-- before that commit has passed it by, so the time to set is one after this read. A row someone else is changing waits for
-- the next round.
SELECT id FROM watches WHERE workspace_id = @workspace_id AND status = 'active' AND active_since IS NULL
ORDER BY id FOR UPDATE SKIP LOCKED;

-- name: WatchSetStatus :exec
-- Pauses (paused_reason set) or resumes (NULL) a watch.
UPDATE watches SET status = @status, paused_reason = sqlc.narg(paused_reason), updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id;

-- name: WatchSetEvaluated :exec
-- The decision and policy version of a re-evaluation that kept the watch as it was.
UPDATE watches SET policy_decision = @policy_decision, policy_version = @policy_version::bytea, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id;

-- name: WatchDelete :exec
DELETE FROM watches WHERE workspace_id = @workspace_id AND id = @id;

-- name: WatchCountWorkspace :one
SELECT count(*) FROM watches WHERE workspace_id = @workspace_id;

-- name: WatchCountOwner :one
SELECT count(*) FROM watches WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND client = @client;

-- name: WatchCountSource :one
-- The active watches on a source (watches per source, 32).
SELECT count(*) FROM watches WHERE workspace_id = @workspace_id AND source_id = @source_id AND status = 'active';

-- name: WatchesOfSource :many
-- The active watches feeding from a source (at most 32), oldest first. A paused watch holds no source.
SELECT * FROM watches WHERE workspace_id = @workspace_id AND source_id = @source_id AND status = 'active'
ORDER BY created_at, id LIMIT 64;

-- name: WatchesForReevaluation :many
-- Active watches and, with @resume, those paused by policy since the last stop (@epoch) that were last evaluated under another policy version than @hash
-- (NULL: no active policy), by id, after a cursor. The stored version, not a scan position, says what is left. Also the active ones
-- that read by a source for the other use, of the connectors (id@major) whose service has a rule about agents (@ruled), and, with
-- @resume, those that wait for room, every time.
SELECT * FROM watches w
WHERE w.workspace_id = @workspace_id AND w.id > @after
  AND (w.status = 'active' OR @resume::boolean AND w.paused_reason IN ('policy', 'no_room') AND w.managed_epoch = @epoch)
  AND (w.paused_reason = 'no_room' OR w.policy_version IS DISTINCT FROM sqlc.narg(hash)::bytea
       OR w.status = 'active' AND cardinality(@ruled::text[]) > 0
          AND EXISTS (SELECT 1 FROM sources s JOIN connections c ON c.workspace_id = s.workspace_id AND c.id = s.connection_id
                      WHERE s.workspace_id = w.workspace_id AND s.id = w.source_id
                        AND s.without_agent <> coalesce((w.principal->>'without_agent')::boolean, false)
                        AND c.connector || '@' || c.connector_major = ANY(@ruled::text[])))
ORDER BY w.id LIMIT @lim;

-- name: WatchesOfChain :many
-- The active watches of a chain; an empty client matches every client of the root, no connections every connection.
SELECT * FROM watches
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND (@client::text = '' OR client = @client::text)
  AND (sqlc.narg(connections)::text[] IS NULL OR connection_id = ANY(sqlc.narg(connections)::text[]))
  AND status = 'active'
ORDER BY id LIMIT 5000;

-- name: WatchesOnInactiveConnections :many
-- Active watches whose connection is disabled or removed.
SELECT w.id FROM watches w JOIN connections c ON c.workspace_id = w.workspace_id AND c.id = w.connection_id
WHERE w.workspace_id = @workspace_id AND w.status = 'active' AND c.status IN ('disabled', 'removed')
ORDER BY w.id LIMIT 5000;

-- name: WatchesOfRevokedFamilies :many
-- Active watches whose owner's token family (principal.family) is revoked, gone, stopped by the close of its work session, or past
-- its absolute end (not_after): it can never be used again. One that ended alone, for lack of a renewal, doesn't count: the access
-- goes on. An access that ends by the clock is revoked with all its families (ListEndedAccesses). The end is a time of the
-- database's clock. by_reset: the agent got a new key, and its person decides on the watch.
SELECT w.id, kelso_watch_before_reset(w)::boolean AS by_reset
FROM watches w
WHERE w.workspace_id = @workspace_id AND w.status = 'active' AND coalesce(w.principal->>'family', '') <> ''
  AND NOT EXISTS (SELECT 1 FROM token_families f WHERE f.workspace_id = w.workspace_id AND f.id = w.principal->>'family'
                  AND f.revoked_at IS NULL AND (f.not_after IS NULL OR f.not_after > clock_timestamp())
                  AND NOT kelso_session_closed(f.workspace_id, f.wsid))
ORDER BY w.id LIMIT 5000;

-- name: WatchFromBeforeAReset :one
-- Whether a watch is from before its agent's new key, whatever else it is paused for.
SELECT EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = @workspace_id AND w.id = @id AND kelso_watch_before_reset(w))::boolean AS before;

-- name: WatchesOfAgentBeforeReset :exec
-- A reset marks all watches of the agent and of the helpers that it lent its access to, also those whose login had ended before. A
-- paused one waits for the person from now on, whatever it was paused for; Enforce pauses the active ones.
UPDATE watches SET before_reset = true, paused_reason = CASE WHEN status = 'paused' THEN 'reset' END, updated_at = @now
WHERE workspace_id = @workspace_id AND principal->'chain'->'ids' ? @agent::text;

-- name: WatchesPausedBeforeAReset :exec
-- Paused watches from before a reset that it didn't mark, since a request that made or paused one was under way, take it as their
-- reason, whatever it was: only the person lets them go on.
UPDATE watches w SET paused_reason = 'reset'
WHERE w.workspace_id = @workspace_id AND w.status = 'paused' AND w.paused_reason <> 'reset' AND kelso_watch_before_reset(w);

-- name: WatchesToHandOver :many
-- Watches whose owner's token family is over (WatchesOfRevokedFamilies) and whose subscription another living one read last:
-- the active ones, and those paused for that or by the policy, which may say yes to the other. None
-- from before a reset: whoever had the old key may have made it.
SELECT w.id, w.principal, s.read_by::text AS family FROM watches w
JOIN subscriptions s ON s.workspace_id = w.workspace_id AND s.id = w.subscription_id
JOIN token_families n ON n.workspace_id = s.workspace_id AND n.id = s.read_by
JOIN workspaces l ON l.workspace_id = n.workspace_id
WHERE w.workspace_id = @workspace_id AND (w.status = 'active' OR w.paused_reason IN ('revoked', 'policy'))
  AND NOT kelso_watch_before_reset(w)
  AND coalesce(w.principal->>'family', '') <> '' AND n.revoked_at IS NULL AND kelso_family_end(n, l) > clock_timestamp()
  AND NOT kelso_session_closed(n.workspace_id, n.wsid)
  AND NOT EXISTS (SELECT 1 FROM token_families f WHERE f.workspace_id = w.workspace_id AND f.id = w.principal->>'family'
                  AND f.revoked_at IS NULL AND (f.not_after IS NULL OR f.not_after > clock_timestamp())
                  AND NOT kelso_session_closed(f.workspace_id, f.wsid))
ORDER BY w.id LIMIT 5000;

-- name: WatchHandOver :execrows
-- Gives a watch to another access, unless it changed meanwhile. Without a policy version it is evaluated in the same round, for
-- its new owner; paused, it waits for that as one paused by policy. One from before a stop isn't taken up, nor one from before a
-- reset, which may have come since WatchesToHandOver.
UPDATE watches w SET principal = @principal, policy_version = NULL, updated_at = @now,
                   paused_reason = CASE WHEN status = 'paused' THEN 'policy' END
WHERE w.workspace_id = @workspace_id AND w.id = @id AND w.principal = @was::jsonb AND w.managed_epoch = @managed_epoch
  AND (w.status = 'active' OR w.paused_reason IN ('revoked', 'policy')) AND NOT kelso_watch_before_reset(w);

-- name: WatchOwners :many
-- The owners, each once, whose watches are active or paused by policy, by a service's rule about agents or for lack of room.
SELECT DISTINCT principal FROM watches
WHERE workspace_id = @workspace_id AND (status = 'active' OR paused_reason IN ('policy', 'provider_rule', 'no_room')) AND coalesce(principal->>'family', '') <> '';

-- name: WatchesOfOwner :many
SELECT id FROM watches WHERE workspace_id = @workspace_id AND status = 'active' AND principal = @principal::jsonb ORDER BY id LIMIT 5000;

-- name: WatchOwnerChanged :exec
-- What the access of these watches may do has changed: they are evaluated again in this round. None from before a reset. One that a
-- service's rule about agents had paused waits only for room, once no agent is behind it.
UPDATE watches w SET principal = @principal, policy_version = NULL, updated_at = @now,
                     paused_reason = CASE WHEN w.paused_reason = 'provider_rule' AND coalesce((@principal::jsonb->>'without_agent')::boolean, false)
                                          THEN 'no_room' ELSE w.paused_reason END
WHERE w.workspace_id = @workspace_id AND w.principal = @was::jsonb AND (w.status = 'active' OR w.paused_reason IN ('policy', 'provider_rule', 'no_room'))
  AND NOT kelso_watch_before_reset(w);

-- name: WatchesOfLostStanding :many
-- Active watches whose owner no longer stands: the root user or agent of the workspace is gone or not active, or the owner's (live) token
-- family no longer carries the events:watch scope (narrowed).
SELECT w.id FROM watches w
WHERE w.workspace_id = @workspace_id AND w.status = 'active'
  AND (NOT EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = w.workspace_id AND u.id = w.root_principal_id
                   AND u.status = 'active')
         AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.workspace_id = w.workspace_id AND a.id = w.root_principal_id
                   AND a.owner_user_id IS NULL AND a.status = 'active')
       OR EXISTS (SELECT 1 FROM token_families f WHERE f.workspace_id = w.workspace_id AND f.id = w.principal->>'family'
                  AND f.revoked_at IS NULL AND NOT ('events:watch' = ANY (f.scopes))))
ORDER BY w.id LIMIT 5000;

-- name: WatchesOfLostVisibility :many
-- Check each distinct root and connection once, even when many watches share them. Selection and member lists can change on
-- another gateway without changing the saved principal or policy version.
WITH pairs AS MATERIALIZED (
  SELECT DISTINCT workspace_id, root_principal_id, connection_id FROM watches
  WHERE workspace_id = @workspace_id AND status = 'active'
), lost AS MATERIALIZED (
  SELECT p.* FROM pairs p JOIN connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
  WHERE NOT (
    (p.root_principal_id LIKE 'usr\_%' AND
      (c.scope = 'personal' AND c.owner_user_id = p.root_principal_id OR c.scope = 'shared'))
    OR (p.root_principal_id LIKE 'agt\_%' AND c.scope = 'shared'
        AND kelso_agent_has(p.workspace_id, p.root_principal_id, p.connection_id))
  ) OR c.scope = 'shared' AND EXISTS (
    SELECT 1 FROM connection_members m WHERE m.workspace_id = p.workspace_id AND m.connection_id = p.connection_id
  ) AND NOT EXISTS (
    SELECT 1 FROM connection_members m WHERE m.workspace_id = p.workspace_id AND m.connection_id = p.connection_id
      AND (m.principal_id = p.root_principal_id OR p.root_principal_id LIKE 'usr\_%' AND m.role_id IN (
        SELECT b.role_id FROM role_bindings b WHERE b.workspace_id = p.workspace_id AND b.user_id = p.root_principal_id
          AND b.scope = 'workspace'))
  )
)
SELECT w.id FROM watches w JOIN lost p ON p.workspace_id = w.workspace_id AND p.root_principal_id = w.root_principal_id
  AND p.connection_id = w.connection_id
WHERE w.workspace_id = @workspace_id AND w.status = 'active'
ORDER BY w.id LIMIT 5000;

-- name: WatchesOnFailingSources :many
-- Active watches whose source has been failing since before @before (the grace period), and whether a service's rule about agents is
-- why. One without an agent that still shares an agent's source doesn't count then: it goes on once it gets its own.
SELECT w.id, s.state_reason = 'provider_rule' AS by_rule FROM watches w JOIN sources s ON s.workspace_id = w.workspace_id AND s.id = w.source_id
WHERE w.workspace_id = @workspace_id AND w.status = 'active' AND s.status = 'failing' AND s.failing_since < @before::timestamptz
  AND NOT (s.state_reason = 'provider_rule' AND NOT s.without_agent AND coalesce((w.principal->>'without_agent')::boolean, false))
ORDER BY w.id LIMIT 5000;

-- name: WatchesFromBeforeAStop :many
-- Active watches made or last resumed under an older number of stops than @epoch.
SELECT id FROM watches
WHERE workspace_id = @workspace_id AND status = 'active' AND managed_epoch < @epoch
ORDER BY id LIMIT 5000;

-- name: WatchesOfClosedWorkspace :many
-- All active watches of a workspace that is being deleted.
SELECT w.id FROM watches w
WHERE w.workspace_id = @workspace_id AND w.status = 'active'
  AND EXISTS (SELECT 1 FROM workspace_fences f WHERE f.workspace_id = w.workspace_id AND f.state <> 'open')
ORDER BY w.id LIMIT 5000;

-- name: WatchesDeleteForSubscription :many
-- Deletes the watches feeding a subscription about to be deleted, paused ones too, and returns them with their sources,
-- so the sources can be released (its foreign key would delete them, but release and audit nothing).
DELETE FROM watches WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id
RETURNING id, source_id, connection_id, kind, chain, client;

-- name: WatchSubscriptionOwner :many
-- The owning chain and content of a subscription (read here for ownership checks). FOR KEY SHARE (what the watch's
-- foreign key takes anyway) holds off a concurrent delete from the first statement, so a watch path locks the
-- subscription before its source, in the order subscription delete takes them (no deadlock), and a create that loses
-- the race to a delete sees not_found, not a foreign key error.
SELECT root_principal_id, client, content FROM subscriptions WHERE workspace_id = @workspace_id AND id = @id FOR KEY SHARE;

-- name: WatchSubscriptionOwners :many
-- The owning chain and content of the subscriptions a source feeds, without a lock: it is taken by
-- WatchSubscriptionsLock, over all of them at once.
SELECT id, root_principal_id, client, content FROM subscriptions WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]);

-- name: WatchSubscriptionsLock :many
-- Locks the subscriptions a batch may be queued for, in id order, as every path that locks several does. FOR UPDATE from
-- the start: a weaker lock made stronger by the enqueue would deadlock two sources that feed one subscription.
SELECT id, root_principal_id, client, content FROM subscriptions WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[])
ORDER BY id FOR UPDATE;

-- name: WatchActivePolicyHash :many
-- The hash of the workspace's active policy version.
SELECT v.hash FROM policy_active a JOIN policy_versions v ON v.workspace_id = a.workspace_id AND v.id = a.version_id
WHERE a.workspace_id = @workspace_id;

-- name: WatchConnection :many
-- The connection a source or watch is on: its connector, major, status and the broker holding its record.
SELECT id, connector, connector_major, status, broker_id, broker_group_id FROM connections
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourceInsert :exec
INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp,
                     status, rate_group, requests_per_poll, consumer, without_agent, sync, created_at, updated_at)
VALUES (@workspace_id, @id, @connection_id, @kind, @args, @args_hash, @root_principal_id, @cap_s, @min_s, @max_s, @exp,
        'pending', @rate_group, @requests_per_poll, @consumer, @without_agent, 'propose', @now, @now);

-- name: SourceGet :many
SELECT * FROM sources WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourceGetForUpdate :many
SELECT * FROM sources WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: SourceByKey :many
-- The live source of a key, locked: watches of one root, consumer and use with equal canonical arguments share it. With @any_use the
-- use doesn't count, and an agent's comes first.
SELECT * FROM sources
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND kind = @kind AND args_hash = @args_hash
  AND root_principal_id = @root_principal_id AND consumer = @consumer AND (@any_use::boolean OR without_agent = @without_agent)
  AND status <> 'removed'
ORDER BY without_agent LIMIT 1
FOR UPDATE;

-- name: SourceSetUse :execrows
-- Gives a source the other use where it is, so its poll goes on from its cursor: only if all its active watches have that use by
-- now and no other live source has the key. What kept it from the other use says nothing about this one: how long it has been failing
-- counts anew.
UPDATE sources s SET without_agent = @without_agent, sync = 'propose', updated_at = @now,
                     failing_since = CASE WHEN s.status = 'failing' THEN @now::timestamptz END
WHERE s.workspace_id = @workspace_id AND s.id = @id AND s.status <> 'removed'
  AND NOT EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = s.workspace_id AND w.source_id = s.id AND w.status = 'active'
                  AND coalesce((w.principal->>'without_agent')::boolean, false) <> @without_agent)
  AND NOT EXISTS (SELECT 1 FROM sources o WHERE o.workspace_id = s.workspace_id AND o.connection_id = s.connection_id AND o.kind = s.kind
                  AND o.args_hash = s.args_hash AND o.root_principal_id = s.root_principal_id AND o.consumer = s.consumer
                  AND o.id <> s.id AND o.status <> 'removed');

-- name: SourceForAgents :execrows
-- Makes a source count as an agent's whatever its other watches are, because an agent's watch reads by it. Not if the key has
-- another live source: that one is an agent's.
UPDATE sources s SET without_agent = false, sync = 'propose', updated_at = @now
WHERE s.workspace_id = @workspace_id AND s.id = @id AND s.status <> 'removed' AND s.without_agent
  AND NOT EXISTS (SELECT 1 FROM sources o WHERE o.workspace_id = s.workspace_id AND o.connection_id = s.connection_id AND o.kind = s.kind
                  AND o.args_hash = s.args_hash AND o.root_principal_id = s.root_principal_id AND o.consumer = s.consumer
                  AND o.id <> s.id AND o.status <> 'removed');

-- name: WatchSetSource :exec
-- Gives a watch another source. It gets what that one finds from a later time on, which WatchesTakeUp sets.
UPDATE watches SET source_id = @source_id, active_since = NULL, updated_at = @now WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourceLockConnection :exec
-- Serialises admission on one connection: the source count and the poll budget are checked under this lock.
SELECT pg_advisory_xact_lock(hashtextextended(workspace_id || '/' || id, 51)) FROM connections
WHERE workspace_id = @workspace_id AND id = @connection_id;

-- name: SourceCountConnection :one
SELECT count(*) FROM sources WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND status <> 'removed';

-- name: SourceBudgetOfGroup :many
-- The live sources of a rate group's poll budget with what admission weighs (kind, group, requests per poll, cap,
-- max_s): the connection's own, and, when it shares a service app's budget (share, connection_budget_shares), those
-- of every connection with the same share. Sources of other groups count too when their kind is one of also_kinds:
-- kinds whose fan-out's recency request is charged to this group (manifest.FirstRateGroup).
SELECT s.id, s.connection_id, s.kind, s.rate_group, s.requests_per_poll, s.cap_s, s.max_s FROM sources s
WHERE s.workspace_id = @workspace_id::text AND s.status <> 'removed'
  AND (s.rate_group = @rate_group::text OR s.kind = ANY(@also_kinds::text[]))
  AND (s.connection_id = @connection_id::text
       OR (@share::text <> '' AND s.connection_id IN (
             SELECT b.connection_id FROM connection_budget_shares b WHERE b.workspace_id = @workspace_id::text AND b.share = @share::text)));

-- name: SourceLockShare :exec
-- Serialises admission on one shared poll budget, after the connection's own lock (SourceLockConnection): two
-- connections of one app admit their sources one after the other.
SELECT pg_advisory_xact_lock(hashtextextended(workspace_id || '/share/' || share, 51)) FROM connection_budget_shares
WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: ConnectionBudgetShareOf :many
-- The shared poll budget a connection draws on (none: no row), and how many connections share it, itself included.
SELECT b.share, (SELECT count(*) FROM connection_budget_shares o WHERE o.workspace_id = b.workspace_id AND o.share = b.share)::int AS connections
FROM connection_budget_shares b WHERE b.workspace_id = @workspace_id AND b.connection_id = @connection_id;

-- name: ConnectionBudgetShareSet :execrows
-- A broker's report that a connection it holds draws on a shared poll budget (BudgetShare). Nothing for a connection
-- another broker holds (0 rows).
INSERT INTO connection_budget_shares (workspace_id, connection_id, share, broker_id, updated_at)
SELECT c.workspace_id, c.id, @share::text, @broker_id::text, @now FROM connections c
WHERE c.workspace_id = @workspace_id AND c.id = @connection_id AND c.broker_id = @broker_id::text
ON CONFLICT (workspace_id, connection_id) DO UPDATE SET share = excluded.share, broker_id = excluded.broker_id,
  updated_at = excluded.updated_at;

-- name: ConnectionBudgetShareClear :execrows
-- A broker's report that a connection it holds draws on its own budget again.
DELETE FROM connection_budget_shares b USING connections c
WHERE b.workspace_id = @workspace_id AND b.connection_id = @connection_id
  AND c.workspace_id = b.workspace_id AND c.id = b.connection_id AND c.broker_id = @broker_id::text;

-- name: SourceSetCadence :exec
-- A source's cap and cadence after its watches changed; the brokers are told again.
UPDATE sources SET cap_s = @cap_s, min_s = @min_s, max_s = @max_s, sync = 'propose', updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourceRemove :exec
-- The last watch went: the source is removed here and the brokers are told (exp 0).
UPDATE sources SET status = 'removed', sync = 'remove', updated_at = @now WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourcesToSync :many
-- Sources the brokers still have to be told about: the removed ones and, with @propose, the others that have a watch since the
-- last stop (@epoch), without those already tried. The removals go first, so that no broker that is away keeps one from going out.
SELECT * FROM sources s WHERE s.workspace_id = @workspace_id AND (s.sync = 'remove' OR @propose::boolean AND s.sync = 'propose'
  AND EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = s.workspace_id AND w.source_id = s.id AND w.status = 'active'
              AND w.managed_epoch = @epoch))
  AND s.id <> ALL(coalesce(@tried::text[], '{}'))
ORDER BY s.sync <> 'remove', s.updated_at, s.id LIMIT @lim;

-- name: SourceSynced :exec
-- A broker applied a proposal: who holds the source, its exp, and the status it has now. A row changed since it was
-- read (updated_at, sync or status moved) keeps its sync, so a newer change is proposed again. The broker starts the
-- source over unless it had it, so what another one said of covering goes.
UPDATE sources SET sync = 'none', broker_id = sqlc.narg(broker_id), exp = @exp, status = @status,
                   state_reason = CASE WHEN state_reason = 'broker_outdated' THEN '' ELSE state_reason END,
                   failing_since = CASE WHEN @status = 'failing' THEN failing_since END,
                   renewed_at = @now::timestamptz, updated_at = @now,
                   covering_since = CASE WHEN covering_by = sqlc.narg(broker_id) THEN covering_since END,
                   covering_by = CASE WHEN covering_by = sqlc.narg(broker_id) THEN covering_by END
WHERE workspace_id = @workspace_id AND id = @id AND updated_at = @was AND sync = @was_sync AND status = @was_status;

-- name: SourceAwaits :exec
-- The broker can't take the source before its update. One that no broker polls yet says so and doesn't count as failing, so
-- its watches aren't paused.
UPDATE sources SET sync = 'await', updated_at = @now,
                   status = CASE WHEN broker_id IS NULL THEN 'pending' ELSE status END,
                   failing_since = CASE WHEN broker_id IS NULL THEN NULL ELSE failing_since END,
                   state_reason = CASE WHEN broker_id IS NULL OR status = 'pending' THEN 'broker_outdated' ELSE state_reason END
WHERE workspace_id = @workspace_id AND id = @id AND updated_at = @was AND sync = 'propose';

-- name: SourceTakenAtBroker :one
-- Whether the broker still has another source under the key of this one (@id), because it wasn't told of the change yet: an app's
-- without its name, or, for one that is new to it, one that has got the other use since.
SELECT EXISTS (SELECT 1 FROM sources o JOIN sources s ON s.workspace_id = o.workspace_id AND s.connection_id = o.connection_id
    AND s.kind = o.kind AND s.args_hash = o.args_hash AND s.root_principal_id = o.root_principal_id
  WHERE s.workspace_id = @workspace_id AND s.id = @id AND o.id <> s.id AND o.sync <> 'none'
    AND (s.consumer = '' AND o.consumer <> ''
         OR o.consumer = s.consumer AND o.without_agent <> s.without_agent AND s.broker_id IS NULL)
    AND o.broker_id = @broker_id AND o.exp > @now::timestamptz);

-- name: SourceRefused :exec
-- A broker refused a proposal: the source fails and its reason is kept (a code).
UPDATE sources SET sync = 'none', status = 'failing', state_reason = @reason,
                   failing_since = coalesce(failing_since, @now), updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND updated_at = @was AND sync = @was_sync AND status = @was_status;

-- name: SourcesToRenew :many
-- Live sources a broker holds that end before @before and have a watch since the last stop (@epoch), for SourceRenew. An
-- app's may still wait to be proposed with its name, until its broker is updated, and so may one with its use.
SELECT * FROM sources s
WHERE s.workspace_id = @workspace_id AND s.status <> 'removed' AND (s.sync = 'none' OR s.consumer <> '' OR s.without_agent)
  AND s.broker_id IS NOT NULL
  AND (@broker_id::text = '' OR s.broker_id = @broker_id::text) AND s.exp <= @before::timestamptz
  AND EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = s.workspace_id AND w.source_id = s.id AND w.status = 'active'
              AND w.managed_epoch = @epoch)
ORDER BY s.id LIMIT 5000;

-- name: SourcesRetryFailing :execrows
-- Sources that a broker refused before @before, or that waited for its update since then, are proposed again: the ceiling
-- or the broker may have changed.
UPDATE sources SET sync = 'propose', updated_at = @now
WHERE workspace_id = @workspace_id AND status <> 'removed' AND (status = 'failing' AND sync = 'none' OR sync = 'await')
  AND updated_at < @before;

-- name: WatchLockWorkspace :exec
-- Serialises the watch-count limits of a workspace across concurrent creates and resumes.
SELECT pg_advisory_xact_lock(hashtextextended(workspace_id || '/watches', 52)) FROM workspaces WHERE workspace_id = @workspace_id;

-- name: SourceRenewed :exec
UPDATE sources SET exp = @exp, renewed_at = @now::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourcesOfBrokerConnections :exec
-- A broker connected: sources on the connections whose record it holds that no broker has yet, or that waited for its
-- update, are proposed again.
UPDATE sources s SET sync = 'propose', updated_at = @now
FROM connections c
WHERE s.workspace_id = @workspace_id AND c.workspace_id = s.workspace_id AND c.id = s.connection_id AND s.status <> 'removed'
  AND (c.broker_id = @broker_id AND s.broker_id IS NULL AND s.sync = 'none'
       OR (c.broker_id = @broker_id OR c.broker_id IS NULL) AND s.sync = 'await');

-- name: SourceSetEpoch :exec
-- The broker epoch of the newest batch accepted (never moves back), and when the newest batch and, for a gap batch, the
-- newest gap were accepted. A gap moves the time since when the source covers.
UPDATE sources SET epoch = greatest(epoch, @epoch), updated_at = @now, last_batch_at = @now,
                   last_gap_at = CASE WHEN @gap::boolean THEN @now ELSE last_gap_at END,
                   covering_since = CASE WHEN @gap::boolean AND covering_since IS NOT NULL THEN @now ELSE covering_since END
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SourceSetState :exec
-- The state a broker reported for a source (SourceStatus): status, reason code, expected latency. A source that lapsed
-- (pending) covers nothing.
UPDATE sources SET status = @status, state_reason = @reason, expected_latency_s = @expected_latency_s,
                   failing_since = CASE WHEN @status = 'failing' THEN coalesce(failing_since, @now) END,
                   sync = CASE WHEN @repropose::boolean THEN 'propose' ELSE sync END, updated_at = @now,
                   covering_since = CASE WHEN @status <> 'pending' THEN covering_since END,
                   covering_by = CASE WHEN @status <> 'pending' THEN covering_by END
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'removed';

-- name: SourceSetCovering :exec
-- Since when the source finds every change, and the broker that said so (SourceStatus.covering); NULL both: it doesn't.
-- updated_at stays, or a proposal on its way would be made again.
UPDATE sources SET covering_since = sqlc.narg(since), covering_by = sqlc.narg(broker_id)
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'removed';

-- name: WatchBatchGet :many
SELECT * FROM watch_batches WHERE workspace_id = @workspace_id AND source_id = @source_id AND epoch = @epoch AND seq = @seq;

-- name: WatchBatchLock :exec
-- Serialises the batches of a source for the rest of the transaction, before any subscription is locked: the second of two
-- identical batches then finds the first one's record. A lock of its own, since a source's row is locked after its
-- subscriptions.
SELECT pg_advisory_xact_lock(hashtextextended(workspace_id || '/batches/' || @source_id::text, 53)) FROM workspaces WHERE workspace_id = @workspace_id;

-- name: WatchBatchInsert :exec
INSERT INTO watch_batches (workspace_id, source_id, epoch, seq, batch_hash, items, gap, accepted_at)
VALUES (@workspace_id, @source_id, @epoch, @seq, @batch_hash, @items, @gap, @now)
ON CONFLICT (workspace_id, source_id, epoch, seq) DO NOTHING;

-- name: WatchBatchPrune :execrows
-- Dedupe records older than any batch a broker can still re-send.
DELETE FROM watch_batches WHERE workspace_id = @workspace_id AND accepted_at < @before;

-- name: WatchBatchLastAccepted :many
-- When the source's latest batch before @before was accepted: where a gap starts.
SELECT accepted_at FROM watch_batches
WHERE workspace_id = @workspace_id AND source_id = @source_id AND accepted_at < @before
ORDER BY accepted_at DESC LIMIT 1;

-- name: WatchArgsOfSource :many
-- The connection, kind and JSON arguments of a source, read from any of its watches (a source's watches share one
-- canonical argument set: the source key is its hash), for the delivery-time policy check of the event queue; whether a
-- subscription has a watch on it at all, and whether the policy has paused every one it has.
SELECT connection_id, kind, args,
       (SELECT s.consumer FROM sources s WHERE s.workspace_id = @workspace_id AND s.id = @source_id)::text AS consumer,
       EXISTS (SELECT 1 FROM watches o WHERE o.workspace_id = @workspace_id AND o.source_id = @source_id
               AND o.subscription_id = @subscription_id) AS watched,
       coalesce((SELECT bool_and(o.status = 'paused' AND o.paused_reason = 'policy') FROM watches o WHERE o.workspace_id = @workspace_id
                 AND o.source_id = @source_id AND o.subscription_id = @subscription_id), false)::boolean AS held
FROM watches WHERE workspace_id = @workspace_id AND source_id = @source_id
ORDER BY created_at, id LIMIT 1;

-- name: WatchOwnersTop :many
-- The 20 principals (chain root and client) holding the most watches: the admin's highlight of those near the
-- watches_per_principal setting. root, when not empty, keeps that chain root's alone: a caller who isn't a workspace
-- admin sees only their own.
SELECT root_principal_id, client, count(*)::int AS watches FROM watches WHERE workspace_id = @workspace_id
    AND (@root::text = '' OR root_principal_id = @root)
GROUP BY root_principal_id, client
ORDER BY watches DESC, root_principal_id, client LIMIT 20;
