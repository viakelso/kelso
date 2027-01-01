-- +goose Up
-- Agent pairing uses the device flow's expiry, key binding, rate limits and single-use collection.
ALTER TABLE device_authorizations ADD COLUMN agent_pairing jsonb;

-- Personal reach follows only the root person's own accounts, including later ones.
ALTER TABLE token_families DROP CONSTRAINT token_families_reach_check;
ALTER TABLE token_families ADD CONSTRAINT token_families_reach_check CHECK (reach IN ('fixed', 'all', 'bundles', 'personal'));
ALTER TABLE token_families DROP CONSTRAINT token_families_reach;
ALTER TABLE token_families ADD CONSTRAINT token_families_reach
 CHECK ((reach IN ('fixed', 'bundles')) = (coalesce(jsonb_typeof(constraints->'connections'), 'null') = 'array'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
