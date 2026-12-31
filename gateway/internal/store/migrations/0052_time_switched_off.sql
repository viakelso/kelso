-- +goose Up
-- When kelso last ran for the workspace, written by the gateway about once an hour, by the database's clock. A gap of more than a day
-- is time in which it was off, and doesn't count as time without use (05 The clock).
ALTER TABLE workspaces ADD COLUMN alive_at timestamptz NOT NULL DEFAULT clock_timestamp();

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
