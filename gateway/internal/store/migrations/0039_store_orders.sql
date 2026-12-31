-- +goose Up
-- Orders to destroy credentials in a pool's store, the sign-ins that they are for, and a workspace's next store
-- (docs/design/37-managed-workspaces.md, Destroying a credential, Broker pool).

-- A confirmation counts only while confirmed_epoch is the pool's present epoch: at a later connection the store or its keys
-- may have come back from a backup. A higher up_to is another order, which nobody confirmed. ordered is how many times somebody
-- ordered the slot destroyed, 0 when the store only reported that nothing up to there is left.
ALTER TABLE credential_orders
  ADD COLUMN ordered         bigint NOT NULL DEFAULT 0 CHECK (ordered >= 0),
  ADD COLUMN confirmed_epoch bigint CHECK (confirmed_epoch > 0),
  ADD COLUMN confirmed_at    timestamptz,
  ADD CHECK ((confirmed_epoch IS NULL) = (confirmed_at IS NULL));

-- The slots in which a sign-in began. Each keeps the place for its order, so that whatever a store holds can be ordered
-- destroyed. after is credential_orders.ordered when the gateway last numbered a sign-in there. While it is lower, everything
-- that the store holds in the slot is from before the newest order, or came without the gateway.
CREATE TABLE sign_in_places (
  workspace_id  text        NOT NULL,
  connection_id text        NOT NULL,
  slot          text        NOT NULL,
  after         bigint      NOT NULL DEFAULT 0 CHECK (after >= 0),
  PRIMARY KEY (workspace_id, connection_id, slot),
  FOREIGN KEY (workspace_id) REFERENCES store_standings (workspace_id)
);
SELECT kelso_workspace_table('sign_in_places');

-- The sign-ins that nobody has settled. ordered is credential_orders.ordered when the sign-in began. While that is still the slot's
-- newest order, the order isn't raised over what the store holds there, until the longest time is over that a sign-in may take. Each
-- has a row and a time of its own: so one that was lost runs out while others begin, and a late answer settles only its own.
CREATE TABLE sign_ins_under_way (
  workspace_id  text        NOT NULL,
  id            text        NOT NULL,
  connection_id text        NOT NULL,
  slot          text        NOT NULL,
  ordered       bigint      NOT NULL CHECK (ordered >= 0),
  begun_at      timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id, slot) REFERENCES sign_in_places (workspace_id, connection_id, slot) ON DELETE CASCADE
);
CREATE INDEX sign_ins_under_way_slot ON sign_ins_under_way (workspace_id, connection_id, slot);
SELECT kelso_workspace_table('sign_ins_under_way');

-- In a closed workspace no sign-in begins: that inserts, and an update isn't refused.
DROP TRIGGER kelso_fence ON sign_in_places;
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON sign_in_places FOR EACH STATEMENT EXECUTE FUNCTION kelso_fence('begins');
DROP TRIGGER kelso_fence ON sign_ins_under_way;
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON sign_ins_under_way FOR EACH STATEMENT EXECUTE FUNCTION kelso_fence('begins');

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- The enrolment that the workspace had at the same pool before: only for that one does the pool make another.
ALTER TABLE pool_stores ADD COLUMN follows text;

-- The stores that a workspace had before its present one. A row stays for good, as those of pool_stores do: such a store never
-- comes back. state: active, when its pool was revoked and nobody knows what became of it; else as in pool_stores.
CREATE TABLE former_pool_stores (
  enrolment_id text        NOT NULL,
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  pool_id      text        NOT NULL REFERENCES broker_pools (id),
  app_id       text        NOT NULL,
  broker_id    text        NOT NULL UNIQUE,
  state        text        NOT NULL CHECK (state IN ('active', 'removing', 'removed')),
  replaced_at  timestamptz NOT NULL,
  PRIMARY KEY (enrolment_id)
);
CREATE INDEX former_pool_stores_workspace ON former_pool_stores (workspace_id);
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON former_pool_stores FOR EACH ROW WHEN (NEW.state <> 'removed')
  EXECUTE FUNCTION kelso_fence('workspace_id');

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.former_pool_stores FROM PUBLIC, %I', sch, sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.former_pool_stores TO %I', sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
