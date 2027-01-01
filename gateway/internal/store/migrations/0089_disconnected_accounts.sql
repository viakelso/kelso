-- +goose Up
-- What a managed workspace's disconnected accounts leave at their services: scheduled items, such as messages with a date, that
-- kelso couldn't delete before the credential went. For the app that manages the workspace (docs/design/37-managed-workspaces.md):
-- an item's own row goes once somebody was told of it, and the app may ask later. Nothing of the item is here but its
-- connection and time, and the row goes with the workspace.
CREATE TABLE scheduled_left (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  id            bigint      NOT NULL GENERATED ALWAYS AS IDENTITY,
  connection_id text        NOT NULL,
  acts_at       timestamptz, -- NULL: not known
  PRIMARY KEY (workspace_id, id)
);
CREATE INDEX scheduled_left_connection ON scheduled_left (workspace_id, connection_id, acts_at);
SELECT kelso_workspace_table('scheduled_left');

-- When the store of a pool first confirmed that everything of an ended connection is destroyed. A confirmation itself counts for
-- one connection of the pool only (credential_orders), and goes with the store. This time stays, because what the operator says of
-- their backups is counted from it.
CREATE TABLE destroyed_connections (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  connection_id text        NOT NULL,
  destroyed_at  timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, connection_id)
);
SELECT kelso_workspace_table('destroyed_connections');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
