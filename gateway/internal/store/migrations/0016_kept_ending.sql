-- +goose Up
-- Kept items whose connection ends (docs/design/09-connectors.md, Items kelso keeps alive).

-- acts_at is when the service does by itself what the item stands for (a Slack draft posts), unless it is renewed or
-- ended first; NULL when the record doesn't say. ending_since is set once the item is to be ended rather than renewed:
-- its connection is removed, or its owner has left. It moves on while the broker that holds the credential is away, so
-- the time to end the item counts from when it can be.
ALTER TABLE kept_items
  ADD COLUMN acts_at timestamptz,
  ADD COLUMN ending_since timestamptz;
-- FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE kept_items NO FORCE ROW LEVEL SECURITY;
UPDATE kept_items SET acts_at = (input->>'posts_at')::timestamptz
WHERE input->>'posts_at' ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$';
ALTER TABLE kept_items FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
