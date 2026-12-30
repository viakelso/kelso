-- +goose Up
-- An agent's actor token buys one exchange (05 Agent identity). Its jti is recorded in the transaction of that exchange,
-- so the rule holds for every process of a gateway and across a restart. Rows are deleted once the token has expired.
CREATE TABLE agent_actor_jtis (
  workspace_id text        NOT NULL,
  agent_id     text        NOT NULL,
  jti_hash     bytea       NOT NULL,  -- SHA-256 of the jti
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, agent_id, jti_hash),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('agent_actor_jtis');
CREATE INDEX agent_actor_jtis_expiry ON agent_actor_jtis (workspace_id, expires_at);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
