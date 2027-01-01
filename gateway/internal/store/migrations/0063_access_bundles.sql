-- +goose Up
-- What a login reaches is written with it (05 Act chains), so that a missing list no longer has to say it alone:
--   fixed   the connections in its list, no later one;
--   all     every connection its person can use, later ones too; for a login made from another one, all that one reaches.
-- Only a new authorization makes a login 'all'.
ALTER TABLE token_families ADD COLUMN reach text NOT NULL DEFAULT 'all' CHECK (reach IN ('fixed', 'all'));
-- FORCE is lifted for the statement only: the owner is under row-level security too.
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
UPDATE token_families SET reach = 'fixed' WHERE jsonb_typeof(constraints->'connections') = 'array';
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE token_families ADD CONSTRAINT token_families_reach
  CHECK ((reach = 'fixed') = (coalesce(jsonb_typeof(constraints->'connections'), 'null') = 'array'));

-- A person's saved selections of connections (05 Access bundles). They give no access: a login copies the list, and no check
-- of a request reads these tables. An entry stays when its connection can't be used any more, so that the person sees it.
CREATE TABLE access_bundles (
  workspace_id  text        NOT NULL,
  id            text        NOT NULL CHECK (id LIKE 'bdl\_%'),
  owner_user_id text        NOT NULL,
  name          text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  description   text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 200),
  version       integer     NOT NULL DEFAULT 1,
  created_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, owner_user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('access_bundles');
CREATE UNIQUE INDEX access_bundles_name ON access_bundles (workspace_id, owner_user_id, name);

CREATE TABLE access_bundle_entries (
  workspace_id  text NOT NULL,
  bundle_id     text NOT NULL,
  connection_id text NOT NULL,
  PRIMARY KEY (workspace_id, bundle_id, connection_id),
  FOREIGN KEY (workspace_id, bundle_id) REFERENCES access_bundles (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
SELECT kelso_workspace_table('access_bundle_entries');
CREATE INDEX access_bundle_entries_connection ON access_bundle_entries (workspace_id, connection_id);

-- Which bundles an agent was authorized from, as the page or the command line said. A note for its person only.
CREATE TABLE agent_bundles (
  workspace_id text NOT NULL,
  agent_id     text NOT NULL,
  bundle_id    text NOT NULL,
  PRIMARY KEY (workspace_id, agent_id, bundle_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, bundle_id) REFERENCES access_bundles (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('agent_bundles');
CREATE INDEX agent_bundles_bundle ON agent_bundles (workspace_id, bundle_id);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
