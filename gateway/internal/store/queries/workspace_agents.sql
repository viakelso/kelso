-- Agents of the workspace (05 Agents of the workspace).

-- name: InsertWorkspaceAgent :one
INSERT INTO agents (workspace_id, id, parent_id, name, jkt, responsible, every_shared)
VALUES (@workspace_id, @id, @workspace_id, @name, @jkt, @responsible::text, @every_shared)
RETURNING *;

-- name: ListWorkspaceAgents :many
-- The workspace's own agents by name, without the helpers that they registered.
SELECT * FROM agents
WHERE workspace_id = @workspace_id AND parent_id = @workspace_id AND owner_user_id IS NULL AND status = 'active'
ORDER BY name, id;

-- name: HoldConnections :many
-- Holds connections as they are, with their names and member lists, until what somebody confirmed about them is stored.
SELECT id FROM connections WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) ORDER BY id FOR SHARE;

-- name: SharedConnectionsOf :many
-- The shared connections among ids.
SELECT id, label, connector FROM connections
WHERE workspace_id = @workspace_id AND scope = 'shared' AND status <> 'removed' AND id = ANY(@ids::text[])
ORDER BY id;

-- name: WorkspaceAgentConnections :many
-- What the workspace's own agents were given by name, and whether each can use it now: a member list has to name the agent too.
SELECT g.agent_id, c.id, c.label, c.connector, g.may, (c.status = 'active' AND (
    NOT EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)
    OR EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id AND m.principal_id = g.agent_id)
  ))::boolean AS usable
FROM agent_connections g JOIN connections c ON c.workspace_id = g.workspace_id AND c.id = g.connection_id AND c.status <> 'removed'
WHERE g.workspace_id = @workspace_id AND (sqlc.narg(agent_id)::text IS NULL OR g.agent_id = sqlc.narg(agent_id)::text)
ORDER BY g.agent_id, c.label, c.id;

-- name: ConnectionsLeavingOut :many
-- The shared connections that list who may use them without this agent; for an agent that is still to be made (''), all that have a list.
SELECT c.id, c.label, c.connector FROM connections c
WHERE c.workspace_id = @workspace_id AND c.scope = 'shared' AND c.status <> 'removed'
  AND EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id)
  AND NOT EXISTS (SELECT 1 FROM connection_members m WHERE m.workspace_id = c.workspace_id AND m.connection_id = c.id AND m.principal_id = @agent_id::text)
ORDER BY c.label, c.id;

-- name: SetEveryShared :exec
UPDATE agents SET every_shared = @every_shared WHERE workspace_id = @workspace_id AND id = @id AND owner_user_id IS NULL;

-- name: DropAgentConnections :exec
DELETE FROM agent_connections WHERE workspace_id = @workspace_id AND agent_id = @agent_id;

-- name: AddAgentConnection :exec
INSERT INTO agent_connections (workspace_id, agent_id, connection_id, may) VALUES (@workspace_id, @agent_id, @connection_id, sqlc.narg(may)::text[]);

-- name: WorkspaceAgentMay :many
-- The connections on which an agent of the workspace has a limit of what it may do.
SELECT connection_id, may FROM agent_connections WHERE workspace_id = @workspace_id AND agent_id = @agent_id AND may IS NOT NULL;

-- name: AgentEndsTold :many
-- The ends of accesses of agents of the workspace that this person was told of, in seconds as in ListLivingAccesses.
SELECT family_id, extract(epoch FROM told_end)::bigint AS told_end, coalesce(told_idle_s, 0)::bigint AS told_idle_s, told_count
FROM agent_ends_told WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: TellAgentEnd :exec
INSERT INTO agent_ends_told (workspace_id, family_id, user_id, told_end, told_idle_s)
VALUES (@workspace_id, @family_id, @user_id, to_timestamp(@ends_at::bigint), sqlc.narg(idle_s))
ON CONFLICT (workspace_id, family_id, user_id) DO UPDATE SET told_end = EXCLUDED.told_end, told_idle_s = EXCLUDED.told_idle_s,
  told_count = agent_ends_told.told_count + 1;

-- name: CarryEndsTold :exec
-- The family @id goes on for @was with the same end, so nobody is told of it once more.
INSERT INTO agent_ends_told (workspace_id, family_id, user_id, told_end, told_idle_s, told_count)
SELECT t.workspace_id, @id::text, t.user_id, t.told_end, t.told_idle_s, t.told_count
FROM agent_ends_told t WHERE t.workspace_id = @workspace_id AND t.family_id = @was::text;

-- name: LastAgentAccess :many
-- The access of its own that an agent of the workspace had last, ended or not, and then what it had for further resources, the newest
-- first.
WITH last AS (
  SELECT f.id FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.principal_id = @agent_id AND f.root_principal_id = @agent_id::text
    AND f.parent_family_id IS NULL AND f.refreshable
  ORDER BY f.revoked_at DESC NULLS FIRST, f.created_at DESC, f.id LIMIT 1
)
SELECT f.id, f.parent_family_id, f.resource FROM token_families f JOIN last ON f.id = last.id OR f.parent_family_id = last.id
WHERE f.workspace_id = @workspace_id AND f.principal_id = @agent_id AND f.refreshable
ORDER BY f.depth, f.created_at DESC, f.id;

-- name: AgentMarks :one
-- The highest marks of all sessions of an agent of the workspace: what it ever read stays with it.
SELECT coalesce((SELECT s.taint FROM work_sessions s WHERE s.workspace_id = @workspace_id AND s.root_principal_id = @agent_id
    ORDER BY array_position(ARRAY['high', 'base', 'none'], s.taint) LIMIT 1), 'none')::text AS taint,
  coalesce((SELECT s.conf_max FROM work_sessions s WHERE s.workspace_id = @workspace_id AND s.root_principal_id = @agent_id
    ORDER BY array_position(ARRAY['restricted', 'private', 'org', 'public'], s.conf_max) LIMIT 1), 'public')::text AS conf_max;

-- name: RenewAccess :execrows
-- A new access with the rights and the age rules of @was, which has ended: it starts now and lasts as long as that one was given. It
-- waits for a key.
INSERT INTO token_families (
  workspace_id, id, principal_id, parent_family_id, root_principal_id, level, scopes, constraints, constraints_version, wsid,
  dpop_jkt, client_id, depth, created_at, renewed_at, last_used_at, not_after, auth_time, refreshable, resource, idle_lifted, reach, awaits_key)
SELECT o.workspace_id, @id::text, principal_id, sqlc.narg(parent)::text, root_principal_id, level, scopes, constraints,
  constraints_version, @wsid::text, dpop_jkt, client_id, depth, now(), now(), now(), now() + (o.not_after - o.created_at), auth_time,
  refreshable, resource, idle_lifted, reach, true
FROM token_families o WHERE o.workspace_id = @workspace_id AND o.id = @was::text;

-- name: HoldFamily :exec
-- Holds a login as it is: whoever revokes it waits for what it is used for now, or came first.
SELECT id FROM token_families WHERE workspace_id = @workspace_id AND id = @id FOR SHARE;

-- name: AgentKeptItems :many
-- How many items kelso keeps alive (kept_items: drafts) that were made by the agents of the workspace or their helpers.
SELECT k.chain[1]::text AS agent_id, count(*)::int AS kept FROM kept_items k
WHERE k.workspace_id = @workspace_id AND k.chain[1] LIKE 'agt\_%' AND k.ending_since IS NULL AND k.left_code IS NULL
GROUP BY k.chain[1];
