-- +goose Up
-- The end of a workspace's store in a pool (docs/design/37-managed-workspaces.md, Destroying a credential, Broker pool).
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

--   gone_at     when the pool said that nothing is left of the store. It counts only while gone_epoch is the pool's present epoch:
--               at a later connection a backup may have brought the store back;
--   missing_at  when the pool said that it doesn't have the store that it is ordered to remove. It counts only while missing_epoch is
--               the pool's present epoch, and until the pool says anything else of the store;
--   settled_at  when the operator took the store for gone without the pool's word.
ALTER TABLE pool_stores
  ADD COLUMN gone_epoch bigint CHECK (gone_epoch > 0),
  ADD COLUMN gone_at    timestamptz,
  ADD COLUMN missing_epoch bigint CHECK (missing_epoch > 0),
  ADD COLUMN missing_at timestamptz,
  ADD COLUMN settled_at timestamptz,
  ADD CHECK ((gone_epoch IS NULL) = (gone_at IS NULL)),
  ADD CHECK ((missing_epoch IS NULL) = (missing_at IS NULL)),
  ADD CHECK (state = 'removed' OR num_nonnulls(gone_at, settled_at) = 0),
  ADD CHECK (state = 'removing' OR missing_at IS NULL);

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
