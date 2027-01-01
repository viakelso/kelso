-- +goose Up
-- The app's own name for a user of a managed workspace (docs/design/37-managed-workspaces.md, Lifecycle); NULL for everybody
-- else. A removed user keeps it, so that the app can repeat the removal, and a new one may take it.
ALTER TABLE users ADD COLUMN external_id text CHECK (external_id ~ '^[A-Za-z0-9_-][A-Za-z0-9._~:|-]{0,127}$');
CREATE UNIQUE INDEX users_external_id ON users (workspace_id, external_id) WHERE status IN ('active', 'disabled');
CREATE INDEX users_external_id_left ON users (workspace_id, external_id, left_at) WHERE status = 'left' AND external_id IS NOT NULL;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
