-- +goose Up
-- agent_connections.may: what an agent of the workspace may do on a connection that it was given, as the categories of operations.
-- NULL is no limit of its own. Every use reads it, so a change holds for the tokens that the agent and its helpers have.
ALTER TABLE agent_connections ADD COLUMN may text[] CHECK (cardinality(may) > 0);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
