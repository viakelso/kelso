-- +goose Up
-- agent_connections.may: what an agent of the workspace may do on a connection that it was given, as the categories of operations.
-- NULL is no limit of its own. Every use reads it, so a change holds for the tokens that the agent and its helpers have.
ALTER TABLE agent_connections ADD COLUMN may text[] CHECK (cardinality(may) > 0);

-- Which end of an access of an agent of the workspace each owner and admin was told of. For a person's own accesses token_families
-- says it (told_end): there is one to tell.
CREATE TABLE agent_ends_told (
  workspace_id text        NOT NULL,
  family_id    text        NOT NULL,
  user_id      text        NOT NULL,
  told_end     timestamptz NOT NULL,
  told_idle_s  integer,
  told_count   integer     NOT NULL DEFAULT 1,
  PRIMARY KEY (workspace_id, family_id, user_id),
  FOREIGN KEY (workspace_id, family_id) REFERENCES token_families (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('agent_ends_told');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
