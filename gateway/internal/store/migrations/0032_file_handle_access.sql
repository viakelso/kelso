-- +goose Up
-- file_handles.access_family_id: the access the link came from, as its root token family. NULL for a caller without one (a web
-- session) and for a link from a gateway that doesn't know the column: those are bound to the chain and the key alone.
ALTER TABLE file_handles ADD COLUMN access_family_id text;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
