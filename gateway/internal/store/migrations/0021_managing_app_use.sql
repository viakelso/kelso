-- +goose Up
-- What is remembered of a managing app's use, across all its workspaces (37 Keys): the signatures it has used, and whom and
-- what its hourly limits have counted.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- A signature is used once, whichever workspace it names. Each kind has its own record, so one can't use up another's.
CREATE TABLE managing_app_jtis (
  app_id     text        NOT NULL REFERENCES managing_apps (id),
  kind       text        NOT NULL CHECK (kind IN ('client', 'assertion')),
  jti_hash   bytea       NOT NULL,  -- SHA-256
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (app_id, kind, jti_hash)
);
CREATE INDEX managing_app_jtis_expiry ON managing_app_jtis (app_id, expires_at);

-- One row for each user or workspace counted within the last hour. counted is a hash and names neither.
CREATE TABLE managing_app_counts (
  app_id  text        NOT NULL REFERENCES managing_apps (id),
  limited text        NOT NULL CHECK (limited IN ('users', 'destructions')),
  counted bytea       NOT NULL,
  last_at timestamptz NOT NULL,
  PRIMARY KEY (app_id, limited, counted)
);
CREATE INDEX managing_app_counts_last ON managing_app_counts (app_id, limited, last_at);

-- When the operator was last told that a limit was reached.
ALTER TABLE managing_apps
  ADD COLUMN users_alerted_at timestamptz,
  ADD COLUMN destructions_alerted_at timestamptz;

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.managing_app_jtis, %I.managing_app_counts FROM PUBLIC, %I', sch, sch, sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.managing_app_jtis, %I.managing_app_counts TO %I', sch, sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
