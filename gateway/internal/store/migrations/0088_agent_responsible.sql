-- +goose Up
-- When an owner or admin last named another person to ask about an agent of the workspace, and whom it named before, so that both
-- are told (05 Agents of the workspace). Both are null until the first change. Who was asked before is null as well when they made the
-- change themselves.
ALTER TABLE agents
  ADD COLUMN responsible_since timestamptz,
  ADD COLUMN responsible_was text CHECK (responsible_was LIKE 'usr\_%');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
