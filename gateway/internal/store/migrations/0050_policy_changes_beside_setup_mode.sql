-- +goose Up
-- The policy versions made active while a setup mode is open, in their order: {version, previous, by, name, at, own}, own for
-- the mode's changes. Undo all goes back to the version before the mode, so it has to know what others changed meanwhile.
ALTER TABLE change_sets ADD COLUMN policy_log jsonb NOT NULL DEFAULT '[]'::jsonb;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
