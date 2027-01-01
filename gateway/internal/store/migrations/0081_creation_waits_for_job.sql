-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- The background job that a workspace being created waits for, since when, and how often in a row it has failed there (37 Several
-- workspaces). The jobs run in the gateway, and the operator's commands beside it: they read it here.
ALTER TABLE managed_workspaces
  ADD COLUMN waits_for_job   text,
  ADD COLUMN job_waits_since timestamptz,
  ADD COLUMN job_failures    integer NOT NULL DEFAULT 0 CHECK (job_failures >= 0),
  ADD CHECK ((waits_for_job IS NULL) = (job_waits_since IS NULL));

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
