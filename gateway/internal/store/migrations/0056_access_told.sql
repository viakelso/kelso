-- +goose Up
-- What the person was told of the end of an access that they gave (05 The clock).
--   told_end     the end that they were told of ahead of time, through their own channel; a use that moves it makes a new one;
--   end_seen_at  when they saw that it ended by itself. NULL: not yet, or it didn't. Those that ended before this column count
--                as seen, so that the update brings no list of old ones.
ALTER TABLE token_families
  ADD COLUMN told_end    timestamptz,
  ADD COLUMN end_seen_at timestamptz;
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
UPDATE token_families SET end_seen_at = clock_timestamp()
WHERE parent_family_id IS NULL AND revoked_reason IN ('authorization_inactive', 'authorization_expired');
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
CREATE INDEX token_families_ended ON token_families (workspace_id, root_principal_id)
  WHERE parent_family_id IS NULL AND end_seen_at IS NULL AND revoked_reason IN ('authorization_inactive', 'authorization_expired');

-- The message about ends has a state of its own beside that of the messages about approvals (0001), so that a receiver that
-- refuses the one still gets the other: when the last was delivered, and the pause after failures.
ALTER TABLE notify_settings
  ADD COLUMN ends_sent_at  timestamptz,
  ADD COLUMN ends_failures integer NOT NULL DEFAULT 0 CHECK (ends_failures >= 0),
  ADD COLUMN ends_retry_at timestamptz;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
