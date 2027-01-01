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

-- name: SharedConnectionsOf :many
-- The shared connections that refs (ids or labels) name. A label can be that of somebody's personal connection too, which is left out.
SELECT id, label FROM connections
WHERE workspace_id = @workspace_id AND scope = 'shared' AND status <> 'removed' AND (id = ANY(@refs::text[]) OR label = ANY(@refs::text[]))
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
