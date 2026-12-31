-- +goose Up
-- call_starts.access is the access the call was made with (12 Entry shape), so that the entry of a call whose gateway is gone
-- names it too. NULL: the caller has none, as a person in the web admin, or the record is of an earlier release.
ALTER TABLE call_starts ADD COLUMN access text;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
