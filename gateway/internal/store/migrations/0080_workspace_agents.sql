-- +goose Up
-- An agent of the workspace has no owner: its own id is the root of its chain. Its parent is then the workspace, or, for a helper
-- that one of them registered, that agent. An app registers agents for a person only.
--   responsible   the person to ask about it: who made it, until an owner or admin names somebody else. It gives no right. Who
--                 gave it a key is in the audit log.
--   every_shared  it was given every shared connection, also those made later. Otherwise agent_connections lists its own. Neither
--                 passes the member list of a connection.
ALTER TABLE agents
  ALTER COLUMN owner_user_id DROP NOT NULL,
  ADD COLUMN responsible text CHECK (responsible LIKE 'usr\_%'),
  ADD COLUMN every_shared boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT agents_of_workspace CHECK (CASE WHEN owner_user_id IS NULL
    THEN app_id IS NULL AND (parent_id = workspace_id OR parent_id LIKE 'agt\_%')
    ELSE parent_id <> workspace_id AND responsible IS NULL AND NOT every_shared END);

CREATE TABLE agent_connections (
  workspace_id  text        NOT NULL,
  agent_id      text        NOT NULL,
  connection_id text        NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, agent_id, connection_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
SELECT kelso_workspace_table('agent_connections');
CREATE INDEX agent_connections_connection ON agent_connections (workspace_id, connection_id);

-- Whether an agent of the workspace was given a connection: a living agent, and a shared connection.
CREATE FUNCTION kelso_agent_has(wsp text, agent text, con text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM agents a JOIN connections c ON c.workspace_id = a.workspace_id AND c.id = con AND c.scope = 'shared'
    WHERE a.workspace_id = wsp AND a.id = agent AND a.status = 'active' AND a.owner_user_id IS NULL AND a.parent_id = a.workspace_id
      AND (a.every_shared OR EXISTS (SELECT 1 FROM agent_connections g
        WHERE g.workspace_id = a.workspace_id AND g.agent_id = a.id AND g.connection_id = c.id)))
$$;
REVOKE ALL ON FUNCTION kelso_agent_has(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_agent_has(text, text, text) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
