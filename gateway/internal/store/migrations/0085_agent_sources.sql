-- +goose Up
-- The root of a source is a person, or an agent of the workspace, which is the root of its own chain.
ALTER TABLE sources DROP CONSTRAINT sources_root_principal_id_check;
ALTER TABLE sources ADD CONSTRAINT sources_root_principal_id_check
  CHECK (root_principal_id LIKE 'usr\_%' OR root_principal_id LIKE 'agt\_%');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
