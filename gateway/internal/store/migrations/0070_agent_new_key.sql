-- +goose Up
-- A new key for an agent (05 Resetting an agent's credentials). The accesses of the old key are revoked, and each goes on in a family
-- that follows it and waits for the key: awaits_key. No token names such a family, and none is given for it before the key is bound.
ALTER TABLE token_families ADD COLUMN awaits_key boolean NOT NULL DEFAULT false;

-- The code with which the agent's machine binds the new key: one for each agent, so that only the last one works. attempts counts the
-- wrong ones.
CREATE TABLE agent_key_codes (
  workspace_id text        NOT NULL,
  agent_id     text        NOT NULL,
  code_hash    bytea       NOT NULL,
  attempts     integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, agent_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('agent_key_codes');

-- 'reset': the watch belongs to an access of the old key. Only the agent's person lets it go on.
ALTER TABLE watches
  DROP CONSTRAINT watches_paused_reason_check,
  ADD CONSTRAINT watches_paused_reason_check CHECK (paused_reason IN ('user', 'policy', 'revoked', 'connection', 'membership',
                                                                      'source_failing', 'consent', 'stopped', 'reset'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
