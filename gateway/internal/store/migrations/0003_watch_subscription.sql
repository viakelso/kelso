-- +goose Up
-- A watch lives as long as its subscription (23 Subscriptions and delivery). Before, deleting a subscription left its
-- watches behind, paused and without one, where they counted against the watch limits for good. These go, and from now on
-- the foreign key takes the watches along. FORCE is lifted for the DELETE only: the owner is under row-level security too.
ALTER TABLE watches NO FORCE ROW LEVEL SECURITY;
DELETE FROM watches WHERE subscription_id IS NULL;
ALTER TABLE watches FORCE ROW LEVEL SECURITY;
ALTER TABLE watches
  DROP CONSTRAINT watches_workspace_id_subscription_id_fkey,
  DROP CONSTRAINT watches_check1,
  ALTER COLUMN subscription_id SET NOT NULL,
  ADD CONSTRAINT watches_workspace_id_subscription_id_fkey
    FOREIGN KEY (workspace_id, subscription_id) REFERENCES subscriptions (workspace_id, id) ON DELETE CASCADE;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
