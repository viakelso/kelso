-- +goose Up
-- Managed workspaces (37 The ceiling and the stop, Lifecycle): which app runs which workspace, in what state, and the
-- history of the database (37 When the history changes).

-- Both at once, in the order in which a running gateway uses them (NextDue, an approval and its family): locked one after the
-- other with a table scan between, they could deadlock with it.
LOCK TABLE approvals, token_families IN ACCESS EXCLUSIVE MODE;

-- A token of a managed app is good while the key it was issued with is: the kid stands on the first family of its chain,
-- so retiring a key needs no sweep, and what is derived from the token ends with it.
ALTER TABLE token_families ADD COLUMN managed_kid text CHECK (managed_kid IS NULL OR parent_family_id IS NULL);

-- The stops counted when the approval was asked for (managed_workspaces.stops and managing_apps.stops together); 0 in a
-- workspace no app runs. It never matches again after a stop, whether or not a start followed.
ALTER TABLE approvals ADD COLUMN managed_epoch bigint NOT NULL DEFAULT 0 CHECK (managed_epoch >= 0);

-- The app's narrowings when the approval was asked for (managing_apps.narrowings): one from before the latest ends, also when
-- the ceiling was widened again.
ALTER TABLE approvals ADD COLUMN managed_narrowings bigint NOT NULL DEFAULT 0 CHECK (managed_narrowings >= 0);

-- The workspace's own word on who runs it. The live check takes a workspace as managed only when this and
-- managed_workspaces name the same app, and as ordinary only when neither names one: a row lost on one side opens nothing.
CREATE TABLE workspace_manager (
  workspace_id text NOT NULL REFERENCES workspaces (workspace_id),
  app_id       text NOT NULL CHECK (app_id LIKE 'app\_%'),
  PRIMARY KEY (workspace_id)
);
SELECT kelso_workspace_table('workspace_manager');

-- kelso_history answers the database's history: a random id that is replaced on both sides after a restore. Each side has its
-- own copy, so that a side from before the last replacement shows. A function and not a row, because it belongs to no
-- workspace.
CREATE FUNCTION kelso_history() RETURNS text LANGUAGE sql STABLE AS 'SELECT NULL::text';
REVOKE ALL ON FUNCTION kelso_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_history() TO kelso_app;
-- +goose StatementBegin
DO $$
DECLARE
  main text := current_schema();
  idn  text := current_schema() || '_identity';
  raw  bytea := sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));
  hst  text := 'hst_';
BEGIN
  FOR i IN 0..25 LOOP
    hst := hst || substr('abcdefghijklmnopqrstuvwxyz234567', (get_byte(raw, i) & 31) + 1, 1);
  END LOOP;
  EXECUTE format('CREATE OR REPLACE FUNCTION %I.kelso_history() RETURNS text LANGUAGE sql STABLE AS %L', main, format('SELECT %L::text', hst));
  EXECUTE format('CREATE FUNCTION %I.kelso_history() RETURNS text LANGUAGE sql STABLE AS %L', idn, format('SELECT %L::text', hst));
  EXECUTE format('REVOKE ALL ON FUNCTION %I.kelso_history() FROM PUBLIC', idn);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %I.kelso_history() TO %I', idn, idn);
  PERFORM set_config('kelso.migrate_main_schema', main, true);
  PERFORM set_config('search_path', quote_ident(idn), true);
END
$$;
-- +goose StatementEnd

-- A row outlives its workspace, so that "deleted" can still be said, but not external_id: it is the app's own name for a
-- customer, who may be a person. Both the app and the operator can suspend, and each
-- lifts only its own. stops grows with each suspension and deletion and never goes back, as managing_apps.stops does.
CREATE TABLE managed_workspaces (
  workspace_id          text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  app_id                text        NOT NULL REFERENCES managing_apps (id),
  external_id           text,
  state                 text        NOT NULL CHECK (state IN ('creating', 'active', 'deleting', 'deleted')),
  suspended_by_app      boolean     NOT NULL DEFAULT false,
  suspended_by_operator boolean     NOT NULL DEFAULT false,
  deleted_by            text        CHECK (deleted_by IN ('by_app', 'by_operator')),
  restorable_until      timestamptz,
  stops                 bigint      NOT NULL DEFAULT 0 CHECK (stops >= 0),
  created_at            timestamptz NOT NULL,
  changed_at            timestamptz NOT NULL,
  PRIMARY KEY (workspace_id),
  CHECK ((external_id IS NULL) = (state = 'deleted')),
  CHECK ((deleted_by IS NOT NULL) = (state IN ('deleting', 'deleted'))),
  CHECK (restorable_until IS NULL OR state = 'deleting')
);
CREATE UNIQUE INDEX managed_workspaces_external_id ON managed_workspaces (app_id, external_id) WHERE state <> 'deleted';

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.managed_workspaces FROM PUBLIC, %I', sch, sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.managed_workspaces TO %I', sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
