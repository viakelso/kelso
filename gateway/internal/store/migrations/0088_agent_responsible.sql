-- +goose Up
-- When an owner or admin last named another person to ask about an agent of the workspace, and everybody who was replaced in the last
-- 7 days with the time, so that each of them is told (05 Agents of the workspace): {"usr_…": "2027-01-02T12:00:00+00:00"}.
ALTER TABLE agents
  ADD COLUMN responsible_since timestamptz,
  ADD COLUMN responsible_was jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(responsible_was) = 'object');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
