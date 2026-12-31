-- +goose Up
-- The app that registered an agent for its person. An app acts as the person, so parent_id names the person for both, and the
-- app sees and removes only the agents that have its own id here. NULL: no app registered it, or it is from before this column.
-- An app's names are its own, so that a refused name doesn't tell it what its person or another app has.
ALTER TABLE agents ADD COLUMN app_id text;
DROP INDEX agents_active_name;
CREATE UNIQUE INDEX agents_active_name ON agents (workspace_id, parent_id, coalesce(app_id, ''), name) WHERE status = 'active';

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
