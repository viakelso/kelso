-- +goose Up
-- Connect routes remain closed until the browser and pool integration is complete (37).
CREATE TABLE connect_sessions (
  workspace_id text NOT NULL REFERENCES workspaces (workspace_id),
  id text NOT NULL,
  app_id text NOT NULL,
  user_id text NOT NULL,
  external_user text NOT NULL,
  connector text NOT NULL,
  binding jsonb NOT NULL,
  state text NOT NULL CHECK (state IN ('created','started','awaiting_completion','completing','completed','failed','expired','cancelled')),
  reason text NOT NULL DEFAULT '',
  deadline timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  ended_at timestamptz,
  epoch bigint NOT NULL,
  narrowings bigint NOT NULL,
  -- Preserve the full unsigned broker generation; PostgreSQL bigint is signed.
  generation text NOT NULL DEFAULT '0' CHECK (generation ~ '^(0|[1-9][0-9]{0,19})$' AND generation::numeric <= 18446744073709551615),
  link_hash bytea NOT NULL,
  cookie_hash bytea,
  code_hash bytea,
  accepted_user text,
  canonical text NOT NULL DEFAULT '',
  account_hash bytea,
  action text NOT NULL DEFAULT '' CHECK (action IN ('','begin','stage','activate','drop')),
  lease_until timestamptz NOT NULL DEFAULT 'epoch',
  attempt bigint NOT NULL DEFAULT 0,
  retry_at timestamptz NOT NULL DEFAULT 'epoch',
  failures integer NOT NULL DEFAULT 0,
  private_enc bytea NOT NULL,
  private_wdek bytea NOT NULL,
  private_kref text NOT NULL,
  transient_enc bytea,
  transient_wdek bytea,
  transient_kref text,
  CHECK ((transient_enc IS NULL AND transient_wdek IS NULL AND transient_kref IS NULL) OR
         (transient_enc IS NOT NULL AND transient_wdek IS NOT NULL AND transient_kref IS NOT NULL)),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  CHECK ((ended_at IS NOT NULL) = (state IN ('completed','failed','expired','cancelled')))
);
SELECT kelso_workspace_table('connect_sessions');
CREATE INDEX connect_sessions_work ON connect_sessions (workspace_id, retry_at, id) WHERE action <> '';
CREATE INDEX connect_sessions_open ON connect_sessions (workspace_id, user_id) WHERE ended_at IS NULL;
CREATE INDEX connect_sessions_ended ON connect_sessions (workspace_id, ended_at) WHERE ended_at IS NOT NULL;

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd
CREATE TABLE managing_app_connect (
  app_id text PRIMARY KEY REFERENCES managing_apps (id),
  settings jsonb NOT NULL
);
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.managing_app_connect TO %I', sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
SELECT 1;
