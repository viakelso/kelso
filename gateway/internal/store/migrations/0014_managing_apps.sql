-- +goose Up
-- Managing apps (37 The ceiling and the stop, Keys): the apps the operator allows to run workspaces of their own. They
-- are kept once, outside any workspace, because their keys and their stop are needed before a workspace is known.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- Nothing here has a default that would widen: whoever writes a row states the attestations and both limits.
--   stops       grows with each stop and never goes back, not at a start either: what waits carries the number it began
--               under, so it stays refused after a start whether or not the clean-up of that stop has run;
--   narrowings  grows with each change that takes something away, so that a late clean-up knows what is older than it;
--   *_per_hour  -1 is "none", which the operator has to say; NULL would let a forgotten value mean the same.
CREATE TABLE managing_apps (
  id                    text        NOT NULL CHECK (id LIKE 'app\_%'),
  name                  text        NOT NULL,
  status                text        NOT NULL CHECK (status IN ('active', 'stopped')),
  automation            text        NOT NULL CHECK (automation IN ('interactive', 'automated')),
  mint_taint_floor      text        NOT NULL CHECK (mint_taint_floor IN ('none', 'base', 'high')),
  steering              text        NOT NULL CHECK (steering IN ('ask', 'off')),
  scopes                text[]      NOT NULL,
  connectors            text[]      NOT NULL,
  operations            text[]      NOT NULL,
  raw_http              boolean     NOT NULL,
  raw_graphql           boolean     NOT NULL,
  mcp_tools             boolean     NOT NULL,
  loosest_read          text        NOT NULL CHECK (loosest_read IN ('allow', 'ask', 'deny')),
  loosest_write         text        NOT NULL CHECK (loosest_write IN ('allow', 'ask', 'deny')),
  loosest_outward       text        NOT NULL CHECK (loosest_outward IN ('allow', 'ask', 'deny')),
  loosest_high_risk     text        NOT NULL CHECK (loosest_high_risk IN ('allow', 'ask', 'deny')),
  users_per_hour        integer     NOT NULL CHECK (users_per_hour = -1 OR users_per_hour > 0),
  destructions_per_hour integer     NOT NULL CHECK (destructions_per_hour = -1 OR destructions_per_hour > 0),
  without_grace         boolean     NOT NULL,
  stops                 bigint      NOT NULL DEFAULT 0 CHECK (stops >= 0),
  narrowings            bigint      NOT NULL DEFAULT 0 CHECK (narrowings >= 0),
  created_at            timestamptz NOT NULL,
  changed_at            timestamptz NOT NULL,
  PRIMARY KEY (id)
);

-- A row stays for good, also when its key is retired: a kid is never used again in its app, and a public key never
-- again anywhere, not in the app's other set either. At most two of a set work at a time (the writer holds the app's row).
CREATE TABLE managing_app_keys (
  app_id     text        NOT NULL REFERENCES managing_apps (id),
  kid        text        NOT NULL,
  key_set    text        NOT NULL CHECK (key_set IN ('manage', 'act')),
  jwk        jsonb       NOT NULL,
  thumbprint text        NOT NULL UNIQUE,  -- RFC 7638
  added_at   timestamptz NOT NULL,
  retired_at timestamptz,
  PRIMARY KEY (app_id, kid)
);

-- A key's row is what keeps the key from coming back, so it can't be removed or altered, only retired, once.
-- +goose StatementBegin
CREATE FUNCTION managing_app_keys_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.retired_at IS NULL
     AND (NEW.app_id, NEW.kid, NEW.key_set, NEW.jwk, NEW.thumbprint, NEW.added_at)
       = (OLD.app_id, OLD.kid, OLD.key_set, OLD.jwk, OLD.thumbprint, OLD.added_at) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a key of a managing app is only ever retired, once' USING ERRCODE = 'check_violation';
END
$$;
-- +goose StatementEnd
CREATE TRIGGER managing_app_keys_keep BEFORE UPDATE OR DELETE ON managing_app_keys
  FOR EACH ROW EXECUTE FUNCTION managing_app_keys_keep();

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.managing_apps, %I.managing_app_keys FROM PUBLIC, %I', sch, sch, sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.managing_apps, %I.managing_app_keys TO %I', sch, sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
