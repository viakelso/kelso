-- +goose Up
-- Kept items whose connection ends (docs/design/09-connectors.md, Items kelso keeps alive).

-- acts_at is when the service does by itself what the item stands for (a Slack draft posts), unless it is renewed or
-- ended first; NULL when the record doesn't say. ending_since is set once the item is to be ended rather than renewed:
-- its connection is removed, or its owner has left. It moves on while the broker that holds the credential is away, so
-- the time to end the item counts from when it can be. left_code is why ending it was given up: the row then stays only
-- until somebody who can end it at the service has been told. told are the users who have been, while others have not.
ALTER TABLE kept_items
  ADD COLUMN acts_at timestamptz,
  ADD COLUMN ending_since timestamptz,
  ADD COLUMN left_code text,
  ADD COLUMN told text[] NOT NULL DEFAULT '{}';
-- connections.end_stop is set once a connection ends for good (removed, or its owner has left): whatever kelso keeps with
-- it is to be ended, also what is recorded later. It is the stop (connections.stops) that ended it, which its broker isn't
-- told of while items are left to end; 0 when an earlier stop had disabled it.
ALTER TABLE connections ADD COLUMN end_stop bigint;
-- FORCE is lifted for the UPDATEs only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
UPDATE connections c SET end_stop = 0
WHERE c.status = 'removed' OR c.scope = 'personal' AND EXISTS (
  SELECT 1 FROM users u WHERE u.workspace_id = c.workspace_id AND u.id = c.owner_user_id AND u.status = 'left');
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;
ALTER TABLE kept_items NO FORCE ROW LEVEL SECURITY;
UPDATE kept_items SET acts_at = (input->>'posts_at')::timestamptz
WHERE input->>'posts_at' ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$';
ALTER TABLE kept_items FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
