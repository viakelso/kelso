-- +goose Up
-- Every change and every record a broker answers with names its own place in the broker's order (record_run,
-- record_revision), so a record from after an unknown number of writes no longer exists.
ALTER TABLE connections DROP COLUMN record_ahead;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
