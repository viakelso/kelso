-- +goose Up
-- Accounts nobody can reach are removed after a time (docs/design/29-workspaces-and-teams.md, Accounts nobody can reach).

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- An account that belongs to no workspace and that nobody can sign in to, with how long that has been seen:
--   since    it has been so without a break;
--   waited   what counts of that time: only while a gateway ran and looked;
--   seen_at  when one looked last.
CREATE TABLE unreachable_accounts (
  account_id text        NOT NULL REFERENCES accounts (id),
  since      timestamptz NOT NULL,
  waited     interval    NOT NULL DEFAULT '0' CHECK (waited >= '0'),
  seen_at    timestamptz NOT NULL,
  PRIMARY KEY (account_id)
);

-- Everything that keeps an account, with when it ended or will end. A disabled account is kept: it can be enabled again. The
-- provider of a workspace isn't here, because it signs in only a member, whom the membership keeps already.
CREATE VIEW account_keepers AS
  SELECT id AS account_id, 'infinity'::timestamptz AS ends_at FROM accounts WHERE status <> 'active'
  UNION ALL
  SELECT account_id, coalesce(ended_at, 'infinity') FROM memberships
  UNION ALL
  SELECT account_id, coalesce(removed_at, 'infinity') FROM account_passkeys
  UNION ALL
  SELECT account_id, least(revoked_at, idle_expires_at, absolute_expires_at) FROM account_sessions
  UNION ALL
  SELECT account_id, least(used_at, expires_at) FROM webauthn_ceremonies WHERE account_id IS NOT NULL;

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %1$I.unreachable_accounts, %1$I.account_keepers FROM PUBLIC, %1$I', sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %1$I.unreachable_accounts TO %1$I', sch);
  EXECUTE format('GRANT SELECT ON %1$I.account_keepers TO %1$I', sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
