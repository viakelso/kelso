-- +goose Up
-- Broker pools (docs/design/37-managed-workspaces.md, Broker pool): who the pools are, which workspace's store each holds, and
-- what a store must have heard before its tunnel is admitted.
--
-- No transaction spans both sides. So what decides on a permit is on the workspace side, all in one place: the numbers, the
-- orders and the permit. The identity side has the pool's epoch. It only goes up, and a permit of an older one counts no more.

-- One row for each workspace whose store a pool holds, from its enrolment on.
--   ordinary   no app runs the workspace: its store takes no order;
--   highest    the newest number of a sign-in that the gateway or the store has seen;
--   permit     what the store's tunnel must name, and epoch the pool's connection for which it was made.
CREATE TABLE store_standings (
  workspace_id text    NOT NULL,
  broker_id    text    NOT NULL,
  ordinary     boolean NOT NULL,
  highest      bigint  NOT NULL DEFAULT 0 CHECK (highest >= 0),
  permit       bytea   CHECK (length(permit) = 32),
  epoch        bigint  CHECK (epoch > 0),
  PRIMARY KEY (workspace_id),
  FOREIGN KEY (workspace_id, broker_id) REFERENCES brokers (workspace_id, id),
  CHECK ((permit IS NULL) = (epoch IS NULL))
);
SELECT kelso_workspace_table('store_standings');

-- "Destroy every sign-in of this slot up to this number." An order stays, also when it was carried out: a store may come back
-- from a backup. The connection may be one that only the store knows.
CREATE TABLE credential_orders (
  workspace_id  text        NOT NULL,
  connection_id text        NOT NULL,
  slot          text        NOT NULL,
  up_to         bigint      NOT NULL CHECK (up_to > 0),
  changed_at    timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, connection_id, slot),
  FOREIGN KEY (workspace_id) REFERENCES store_standings (workspace_id)
);
SELECT kelso_workspace_table('credential_orders');

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- A pool, from its join token on. It serves many workspaces, so it is a broker of none.
--   workspace_id  the one whose broker CA signs the pool's certificate. The pool has no rights there;
--   status        invited: nobody has used the token yet. pending: the operator hasn't compared the code yet;
--   epoch         counts the pool's connections;
--   run           what the pool's process called itself at the newest one.
CREATE TABLE broker_pools (
  join_token_id     text        NOT NULL CHECK (join_token_id LIKE 'join\_%'),
  workspace_id      text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  secret_hash       bytea       NOT NULL,
  trust_bundle_hash bytea       NOT NULL,
  expires_at        timestamptz NOT NULL,
  used_at           timestamptz,
  status            text        NOT NULL CHECK (status IN ('invited', 'pending', 'active', 'revoked')),
  id                text        UNIQUE CHECK (id LIKE 'brk\_%'),
  identity_pub      bytea,
  sealing_pub       bytea,
  sas               text,
  version           text        NOT NULL DEFAULT '',
  registered_from   text        NOT NULL DEFAULT '',
  cert_not_after    timestamptz,
  epoch             bigint      NOT NULL DEFAULT 0 CHECK (epoch >= 0),
  run               text        NOT NULL DEFAULT '',
  connected_at      timestamptz,
  created_at        timestamptz NOT NULL,
  PRIMARY KEY (join_token_id),
  CHECK (num_nonnulls(id, identity_pub, sealing_pub, sas) IN (0, 4)),
  CHECK (id IS NOT NULL OR status IN ('invited', 'revoked')),
  CHECK (id IS NULL OR status <> 'invited')
);

-- Which pool holds a workspace's store. A row stays for good: a store that is removed must stay so, whatever a backup brings
-- back, and the pool is still answered when the workspace is long gone.
--   app_id        the managing app, '' for an ordinary workspace;
--   state         wanted: the pool hasn't offered one yet. active: it is bound to the pool's first offer, for good.
--                 removing: ordered. removed: the pool said that nothing is left of it;
--   enrolment_id  the pool's name for the store, broker_id the store's own.
CREATE TABLE pool_stores (
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  pool_id      text        NOT NULL REFERENCES broker_pools (id),
  app_id       text        NOT NULL CHECK (app_id = '' OR app_id LIKE 'app\_%'),
  state        text        NOT NULL CHECK (state IN ('wanted', 'active', 'removing', 'removed')),
  enrolment_id text        UNIQUE,
  broker_id    text        UNIQUE,
  sealing_pub  bytea,
  created_at   timestamptz NOT NULL,
  changed_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id),
  CHECK (num_nonnulls(enrolment_id, broker_id, sealing_pub) IN (0, 3)),
  CHECK (state = 'removed' OR (enrolment_id IS NULL) = (state = 'wanted'))
);
CREATE INDEX pool_stores_open ON pool_stores (pool_id) WHERE state IN ('wanted', 'removing');
-- A closed workspace gets no store, and in a sealed one none is bound. That one is ordered away, or is gone, is written at any time.
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON pool_stores FOR EACH ROW WHEN (NEW.state IN ('wanted', 'active'))
  EXECUTE FUNCTION kelso_fence('workspace_id', 'begins');

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.broker_pools, %I.pool_stores FROM PUBLIC, %I', sch, sch, sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.broker_pools, %I.pool_stores TO %I', sch, sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
