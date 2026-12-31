-- +goose Up
-- A login may follow access bundles (05 What a login reaches): 'bundles' reaches what is in them now, and the connections of its
-- own list. The list is there also when it is empty: a gateway that reads only the list gives such a login nothing, where a
-- missing one would give it everything.
ALTER TABLE token_families DROP CONSTRAINT token_families_reach_check;
ALTER TABLE token_families ADD CONSTRAINT token_families_reach_check CHECK (reach IN ('fixed', 'all', 'bundles'));
ALTER TABLE token_families DROP CONSTRAINT token_families_reach;
ALTER TABLE token_families ADD CONSTRAINT token_families_reach
  CHECK ((reach <> 'all') = (coalesce(jsonb_typeof(constraints->'connections'), 'null') = 'array'));

-- The bundles a login follows. Without a row left it reaches its own list only.
CREATE TABLE token_family_bundles (
  workspace_id text NOT NULL,
  family_id    text NOT NULL,
  bundle_id    text NOT NULL,
  PRIMARY KEY (workspace_id, family_id, bundle_id),
  FOREIGN KEY (workspace_id, family_id) REFERENCES token_families (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, bundle_id) REFERENCES access_bundles (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('token_family_bundles');
CREATE INDEX token_family_bundles_bundle ON token_family_bundles (workspace_id, bundle_id);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
