-- +goose Up
ALTER TABLE browser_hosts ADD COLUMN last_connection bigint NOT NULL DEFAULT 0
  CHECK (last_connection >= 0 AND last_connection <= connection);

-- +goose Down
SELECT 1;
