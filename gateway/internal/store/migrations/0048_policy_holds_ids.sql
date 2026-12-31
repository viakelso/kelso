-- +goose Up
-- policy_versions.format 3: the document names connections by their ids (10 Connections in a policy). A version of format 2
-- names them by their labels: it is kept to be read, and doesn't load. `kelso-gateway init` stores the active version anew
-- in the transaction of this migration, or stops and changes nothing.
ALTER TABLE policy_versions DROP CONSTRAINT policy_versions_format_check;
ALTER TABLE policy_versions ADD CONSTRAINT policy_versions_format_check CHECK (format IN (1, 2, 3));
ALTER TABLE policy_versions ALTER COLUMN format SET DEFAULT 3;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
