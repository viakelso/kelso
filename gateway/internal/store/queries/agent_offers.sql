-- Handing a person's agent over to the workspace (05 Handing an agent over).

-- name: PutAgentOffer :one
-- The person's offer, in place of an earlier one of the same agent.
INSERT INTO agent_offers (workspace_id, agent_id, id, offered_by, every_shared, connections, expires_at)
VALUES (@workspace_id, @agent_id, @id, @offered_by, @every_shared, @connections, clock_timestamp() + make_interval(secs => @ttl_s::integer))
ON CONFLICT (workspace_id, agent_id) DO UPDATE SET id = excluded.id, offered_by = excluded.offered_by, every_shared = excluded.every_shared,
  connections = excluded.connections, created_at = now(), expires_at = excluded.expires_at
RETURNING *;

-- name: ListAgentOffers :many
-- The open offers, of everybody or of one person, by the agent's name.
SELECT sqlc.embed(o), a.name FROM agent_offers o
JOIN agents a ON a.workspace_id = o.workspace_id AND a.id = o.agent_id AND a.status = 'active' AND a.owner_user_id = o.offered_by
JOIN users u ON u.workspace_id = o.workspace_id AND u.id = o.offered_by AND u.status = 'active'
WHERE o.workspace_id = @workspace_id AND o.expires_at > clock_timestamp()
  AND (sqlc.narg(offered_by)::text IS NULL OR o.offered_by = sqlc.narg(offered_by)::text)
ORDER BY a.name, a.id;

-- name: GetAgentOffer :one
-- An open offer as it is now. A decision reads it again under the locks of the person and the agent.
SELECT * FROM agent_offers WHERE workspace_id = @workspace_id AND agent_id = @agent_id AND expires_at > clock_timestamp();

-- name: LockAgentOffer :one
-- Acceptance keeps the exact offer until it is consumed; withdrawal, decline and replacement wait for it.
SELECT * FROM agent_offers WHERE workspace_id = @workspace_id AND agent_id = @agent_id AND id = @id AND expires_at > clock_timestamp()
FOR UPDATE;

-- name: DropAgentOffer :execrows
DELETE FROM agent_offers WHERE workspace_id = @workspace_id AND agent_id = @agent_id AND (sqlc.narg(id)::text IS NULL OR id = sqlc.narg(id)::text);

-- name: MemberDropAgentOffers :many
-- What a person offered ends with their membership, and with disabling them: enabling brings none of it back.
DELETE FROM agent_offers WHERE workspace_id = @workspace_id AND offered_by = @user_id RETURNING agent_id;

-- name: AgentToWorkspace :one
UPDATE agents SET owner_user_id = NULL, parent_id = workspace_id, name = @name, responsible = @responsible::text, every_shared = @every_shared
WHERE workspace_id = @workspace_id AND id = @id AND owner_user_id = @was::text AND app_id IS NULL AND status = 'active'
RETURNING *;

-- name: SetAgentResponsible :one
-- Only an active member can be asked about it. Everybody replaced in the last 7 days stays noted, since two changes can come before
-- somebody looks. Whoever makes a change knows of it and isn't.
UPDATE agents a SET responsible = @responsible::text,
  responsible_was = CASE a.responsible WHEN @responsible::text THEN a.responsible_was ELSE (
    SELECT coalesce(jsonb_object_agg(w.key, w.value), '{}')
    FROM jsonb_each_text(a.responsible_was || CASE WHEN a.responsible IS NULL THEN '{}' ELSE jsonb_build_object(a.responsible, clock_timestamp()) END) w
    WHERE w.key NOT IN (@responsible::text, @by::text) AND w.value::timestamptz > clock_timestamp() - interval '7 days') END,
  responsible_since = CASE a.responsible WHEN @responsible::text THEN a.responsible_since ELSE clock_timestamp() END
WHERE a.workspace_id = @workspace_id AND a.id = @id AND a.owner_user_id IS NULL AND a.status = 'active'
  AND EXISTS (SELECT 1 FROM users u WHERE u.workspace_id = a.workspace_id AND u.id = @responsible::text AND u.status = 'active')
RETURNING *;

-- name: AgentsAskedAbout :many
-- The agents of the workspace about which somebody is asked, and for 7 days after a change those about which they no longer are, with
-- who is asked instead. changed_at is the epoch for what didn't change in that time.
SELECT a.id, a.name, coalesce(a.responsible = @user_id::text, false)::boolean AS asked,
  coalesce(nullif(u.display_name, ''), u.handle, a.responsible, '')::text AS now_named,
  coalesce(CASE WHEN c.at > clock_timestamp() - interval '7 days' THEN c.at END, 'epoch')::timestamptz AS changed_at
FROM agents a LEFT JOIN users u ON u.workspace_id = a.workspace_id AND u.id = a.responsible
CROSS JOIN LATERAL (SELECT CASE a.responsible WHEN @user_id::text THEN a.responsible_since ELSE (a.responsible_was->>(@user_id::text))::timestamptz END AS at) c
WHERE a.workspace_id = @workspace_id AND a.owner_user_id IS NULL AND a.status = 'active'
  AND (a.responsible = @user_id::text OR c.at > clock_timestamp() - interval '7 days')
ORDER BY a.name, a.id;

-- name: RevokeHelpersOf :many
-- The agents that an agent registered, and theirs: they belong to its person, so none goes over with it.
WITH RECURSIVE below AS (
  SELECT a.id, 1 AS hop FROM agents a WHERE a.workspace_id = @workspace_id AND a.parent_id = @agent_id::text
  UNION ALL
  SELECT a.id, b.hop + 1 FROM agents a JOIN below b ON a.parent_id = b.id WHERE a.workspace_id = @workspace_id AND b.hop < 16
)
UPDATE agents h SET status = 'revoked' WHERE h.workspace_id = @workspace_id AND h.id IN (SELECT below.id FROM below) AND h.status = 'active'
RETURNING h.id;

-- name: DropAgentBundles :exec
DELETE FROM agent_bundles WHERE workspace_id = @workspace_id AND agent_id = @agent_id;

-- name: MoveFamilyRoot :exec
-- A family waiting for its key owns the offer's choice, with its former action, op and address limits still applied.
UPDATE token_families SET root_principal_id = @root::text, scopes = @scopes, constraints = @constraints::jsonb,
  constraints_version = constraints_version + 1, reach = CASE WHEN jsonb_typeof(@constraints::jsonb->'connections') = 'array' THEN 'fixed' ELSE 'all' END, told_end = NULL, told_idle_s = NULL, told_count = 0
WHERE workspace_id = @workspace_id AND id = @id AND awaits_key AND revoked_at IS NULL;

-- name: DropFamilyBundles :exec
DELETE FROM token_family_bundles WHERE workspace_id = @workspace_id AND family_id = ANY(@family_ids::text[]);

-- name: MoveSessionsRoot :exec
-- The sessions that the agent's accesses go on in belong to the new root, and each has read what any session of the agent ever did.
WITH ever AS (
  SELECT s.taint, s.conf_max FROM work_sessions s WHERE s.workspace_id = @workspace_id AND EXISTS (SELECT 1 FROM token_families f
    WHERE f.workspace_id = s.workspace_id AND f.principal_id = @root::text AND (f.wsid = s.id OR f.id = s.creator_family_id))
)
UPDATE work_sessions n SET root_principal_id = @root::text,
  taint = (SELECT e.taint FROM ever e ORDER BY array_position(ARRAY['high', 'base', 'none'], e.taint) LIMIT 1),
  conf_max = (SELECT e.conf_max FROM ever e ORDER BY array_position(ARRAY['restricted', 'private', 'org', 'public'], e.conf_max) LIMIT 1)
WHERE n.workspace_id = @workspace_id AND n.creator_family_id = ANY(@family_ids::text[]);

-- name: LockSubscriptionsOfClients :exec
-- Before their watches and sources, and in id order, as whoever queues events for them takes them.
SELECT id FROM subscriptions WHERE workspace_id = @workspace_id AND client = ANY(@clients::text[]) ORDER BY id FOR UPDATE;

-- name: DropWatchesAtHandOver :many
-- Those of the agent on a connection that isn't shared, and all of its helpers.
DELETE FROM watches w WHERE w.workspace_id = @workspace_id AND w.principal->'chain'->'ids' ? @agent::text
  AND (w.owner_principal_id <> @agent::text
       OR NOT EXISTS (SELECT 1 FROM connections c WHERE c.workspace_id = w.workspace_id AND c.id = w.connection_id AND c.scope = 'shared'))
RETURNING w.source_id;

-- name: MoveWatchesRoot :many
-- The others pause at once, until whoever looks after the agent from now on lets each go on: then it takes a source of the new root.
UPDATE watches SET root_principal_id = @agent::text, chain = ARRAY[@agent::text],
  principal = jsonb_set(principal, '{chain,ids}', jsonb_build_array(@agent::text)), before_reset = true,
  status = 'paused', paused_reason = 'reset', updated_at = @now
WHERE workspace_id = @workspace_id AND owner_principal_id = @agent::text
RETURNING source_id;

-- name: LockSources :exec
SELECT id FROM sources WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) ORDER BY id FOR UPDATE;

-- name: RemoveUnwatchedSources :exec
-- SourceRemove for those of @ids that no active watch feeds from any more. The caller has locked them in a statement before, so that a
-- watch made meanwhile counts.
UPDATE sources s SET status = 'removed', sync = 'remove', updated_at = @now
WHERE s.workspace_id = @workspace_id AND s.id = ANY(@ids::text[]) AND s.status <> 'removed'
  AND NOT EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = s.workspace_id AND w.source_id = s.id AND w.status = 'active');

-- name: DropSubscriptionsOfClients :exec
DELETE FROM subscriptions WHERE workspace_id = @workspace_id AND client = ANY(@clients::text[]);

-- name: MoveSubscriptionsRoot :many
-- What is queued was found for the former root and isn't handed over.
UPDATE subscriptions SET root_principal_id = @agent::text, reader_session_id = NULL, delivered_through = next_position - 1, acked_through = next_position - 1,
  stream_epoch = stream_epoch + 1
WHERE workspace_id = @workspace_id AND client = @agent::text AND app = ''
RETURNING id;

-- name: DropQueued :exec
DELETE FROM event_queue WHERE workspace_id = @workspace_id AND subscription_id = ANY(@subscriptions::text[]);

-- name: DropDeadLettered :exec
DELETE FROM event_dead_letters WHERE workspace_id = @workspace_id AND subscription_id = ANY(@subscriptions::text[]);

-- name: AgentOfferConnections :many
-- The policy warning concerns only shared connections named in the offer, or all shared ones for every_shared.
SELECT id, label, connector, coalesce(env, '')::text AS env, scope FROM connections
WHERE workspace_id = @workspace_id AND scope = 'shared' AND status <> 'removed' AND (@every::boolean OR id = ANY(@ids::text[]))
ORDER BY id;
