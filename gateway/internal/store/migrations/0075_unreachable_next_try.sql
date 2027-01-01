-- +goose Up
-- The next try for an account that can't be removed (docs/design/29-workspaces-and-teams.md, Accounts nobody can reach).
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

--   due_since  when a gateway first tried to remove the account, so when its time was over;
--   tries      how often one has;
--   next_try   put off before every try, so that an account that can't be removed doesn't keep its place before the others.
ALTER TABLE unreachable_accounts
  ADD COLUMN due_since timestamptz,
  ADD COLUMN tries     integer NOT NULL DEFAULT 0 CHECK (tries >= 0),
  ADD COLUMN next_try  timestamptz,
  ADD CHECK ((due_since IS NULL) = (tries = 0)),
  ADD CHECK ((next_try IS NULL) = (tries = 0));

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
