-- +goose Up
-- A person offers an agent of theirs to the workspace (05 Handing an agent over). An offer is there while it is open: accepting,
-- declining, taking it back and the end of the person's membership delete it, and the audit log says which.
--   id            a confirmation names it, so that it holds for this offer only and not for a later one of the same agent.
--   connections   what the agent is to get: the id of each shared connection with what it may do there, null without a limit.
CREATE TABLE agent_offers (
  workspace_id text        NOT NULL,
  agent_id     text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'aof\_%'),
  offered_by   text        NOT NULL,
  every_shared boolean     NOT NULL,
  connections  jsonb       NOT NULL CHECK (jsonb_typeof(connections) = 'object'),
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, agent_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, offered_by) REFERENCES users (workspace_id, id),
  CHECK (every_shared = (connections = '{}'::jsonb))
);
SELECT kelso_workspace_table('agent_offers');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
