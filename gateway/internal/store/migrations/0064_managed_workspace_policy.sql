-- +goose Up
-- A managed workspace is made and given its policy by its app (37 Lifecycle, Policy within the ceiling). The identity side
-- takes the app's word first, so that whoever finds a creation or a change broken off can finish it.

-- The number of the choice of permissions that the workspace's own policy follows: a late writer puts no older one in its place.
ALTER TABLE workspace_manager ADD COLUMN policy_seq bigint NOT NULL DEFAULT 0 CHECK (policy_seq >= 0);

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- The four permissions as the app chose them, policy_seq the number of that choice. unsettled_since: the workspace doesn't
-- exist yet, or its own policy may not follow the choice yet. next_settle is when the job tries to finish that, settle_tries how
-- often it has: one that can't be finished must not keep its place before the others. Nothing could make a managed workspace before, so no row needs
-- a default.
ALTER TABLE managed_workspaces
  ADD COLUMN policy_read      text   NOT NULL CHECK (policy_read IN ('allow', 'ask', 'deny')),
  ADD COLUMN policy_write     text   NOT NULL CHECK (policy_write IN ('allow', 'ask', 'deny')),
  ADD COLUMN policy_outward   text   NOT NULL CHECK (policy_outward IN ('allow', 'ask', 'deny')),
  ADD COLUMN policy_high_risk text   NOT NULL CHECK (policy_high_risk IN ('allow', 'ask', 'deny')),
  ADD COLUMN policy_seq       bigint NOT NULL DEFAULT 1 CHECK (policy_seq >= 1),
  ADD COLUMN unsettled_since  timestamptz,
  ADD COLUMN next_settle      timestamptz,
  ADD COLUMN settle_tries     integer NOT NULL DEFAULT 0 CHECK (settle_tries >= 0),
  ADD CHECK ((next_settle IS NULL) = (unsettled_since IS NULL));
CREATE INDEX managed_workspaces_unsettled ON managed_workspaces (next_settle) WHERE next_settle IS NOT NULL;
CREATE INDEX managed_workspaces_of ON managed_workspaces (app_id, created_at, workspace_id);

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
