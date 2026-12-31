-- +goose Up
-- A browser host enrols as a broker does, with a join token, and gets a certificate of the workspace's broker CA (38
-- Enrolment). What a key may do follows from the records: a key of a browser host is in browser_hosts and in no broker's
-- or pool's record, so it opens neither the Tunnel nor the Pool, and a broker's key doesn't open the Link. Whether a key
-- is a browser host's or a broker's, key_roles on the identity side says, once and for good.

-- key_roles says what a key is: a browser host's, and of which host, or a broker's. A broker's key may also be a pool's
-- (in another workspace, or as the pool that won when both registered at once), so 'broker' stands for both. Every
-- registration claims its key here before it writes its record, a pool's in the same transaction, and goes on only if
-- the claim is its own. It is on the identity side because pools are, and a row stays when its record goes: a key that
-- was a host's never becomes a broker's or a pool's, and a host's older key, after the host got a new one, stays the key
-- of a record that no longer has it, which opens nothing.
--   record_id  the host's id for a browser host; the key id itself for a broker or a pool, which may be one of several
--              workspaces. It names no workspace, so the claim stays when the workspace is deleted.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd
CREATE TABLE key_roles (
  key_id       text        NOT NULL CHECK (key_id LIKE 'brk\_%'),
  role         text        NOT NULL CHECK (role IN ('broker', 'browser_host')),
  record_id    text        NOT NULL,
  created_at   timestamptz NOT NULL,
  PRIMARY KEY (key_id),
  CHECK (role = 'browser_host' OR record_id = key_id)
);
-- What is there already: pools, then brokers. A browser host has a key only from this migration on, so there are none.
INSERT INTO key_roles (key_id, role, record_id, created_at)
SELECT id, 'broker', id, created_at FROM broker_pools WHERE id IS NOT NULL;
-- Brokers are read one workspace at a time, under their row-level security: lifting it would lock brokers for the
-- rest of the migration, after connections, and a gateway that stores a broker's report locks them the other way round.
-- Only the list of workspaces is read with it lifted.
-- +goose StatementBegin
DO $$
DECLARE
  sch  text := current_schema();
  main text := current_setting('kelso.migrate_main_schema');
  was  text := current_setting('kelso.workspace', true);
  wsp  text;
  all_ text[];
BEGIN
  EXECUTE format('REVOKE ALL ON %I.key_roles FROM PUBLIC, %I', sch, sch);
  EXECUTE format('GRANT SELECT, INSERT ON %I.key_roles TO %I', sch, sch);
  EXECUTE format('ALTER TABLE %I.workspaces NO FORCE ROW LEVEL SECURITY', main);
  EXECUTE format('SELECT coalesce(array_agg(workspace_id ORDER BY workspace_id), ''{}'') FROM %I.workspaces', main) INTO all_;
  EXECUTE format('ALTER TABLE %I.workspaces FORCE ROW LEVEL SECURITY', main);
  FOREACH wsp IN ARRAY all_ LOOP
    PERFORM set_config('kelso.workspace', wsp, true);
    EXECUTE format($sql$
      INSERT INTO %1$I.key_roles (key_id, role, record_id, created_at)
      SELECT b.id, 'broker', b.id, b.created_at FROM %2$I.brokers b
      ON CONFLICT (key_id) DO NOTHING
    $sql$, sch, main);
  END LOOP;
  PERFORM set_config('kelso.workspace', coalesce(was, ''), true);
  PERFORM set_config('search_path', quote_ident(main), true);
END
$$;
-- +goose StatementEnd

--   key_id          brk_<hash of identity_pub>, the name in its certificate; NULL until it registered. A host that comes
--                   back from its own state gets a new key and keeps its row: the older key then opens nothing;
--   status          pending: registered, and waits until a person types the code it shows; leaving: withdrawn in order,
--                   so nothing new starts there, and its certificate ends once its browsers are confirmed gone; removed:
--                   withdrawn, and its certificate opens nothing; gone: whoever may manage it said that it doesn't come
--                   back, which is final: its key is never let in again, and its profiles may be closed;
--   scope,          a personal host holds only its owner's personal profiles, as a personal provider does; a shared one
--   owner_user_id   any profile;
--   join_token_id,  the token it registered with and the gateway identity hash that token carried, inputs of the code
--   join_gid,sas    (pkg/sas.DeriveHost); sas is for display only;
--   registered_from the address the first registration came from, as the gateway's listener saw it;
--   withdrawn_at    when a person withdrew it: its certificates and renewals are refused, its profiles stay.
ALTER TABLE browser_hosts
  ADD COLUMN key_id          text CHECK (key_id LIKE 'brk\_%'),
  ADD COLUMN identity_pub    bytea CHECK (octet_length(identity_pub) = 32),
  ADD COLUMN scope           text NOT NULL DEFAULT 'shared' CHECK (scope IN ('personal', 'shared')),
  ADD COLUMN owner_user_id   text,
  ADD COLUMN join_token_id   text,
  ADD COLUMN join_gid        bytea,
  ADD COLUMN sas             text NOT NULL DEFAULT '',
  ADD COLUMN version         text NOT NULL DEFAULT '',
  ADD COLUMN registered_from text NOT NULL DEFAULT '',
  ADD COLUMN cert_not_after  timestamptz,
  ADD COLUMN approved_by     text,
  ADD COLUMN approved_at     timestamptz,
  ADD COLUMN withdrawn_by    text,
  ADD COLUMN withdrawn_at    timestamptz,
  DROP CONSTRAINT browser_hosts_status_check,
  ADD CONSTRAINT browser_hosts_status_check CHECK (status IN ('pending', 'active', 'paused', 'leaving', 'removed', 'gone')),
  DROP CONSTRAINT browser_hosts_workspace_id_name_key,
  ADD CONSTRAINT browser_hosts_owner CHECK (scope = 'shared' OR owner_user_id IS NOT NULL),
  ADD CONSTRAINT browser_hosts_key CHECK ((key_id IS NULL) = (identity_pub IS NULL)),
  ADD CONSTRAINT browser_hosts_owner_user FOREIGN KEY (workspace_id, owner_user_id) REFERENCES users (workspace_id, id);
CREATE UNIQUE INDEX browser_hosts_key ON browser_hosts (workspace_id, key_id) WHERE key_id IS NOT NULL;
-- A name is one host's while it may still come back: a machine set up again after its host is gone may take it.
CREATE UNIQUE INDEX browser_hosts_name ON browser_hosts (workspace_id, name) WHERE status <> 'gone';

-- A personal host has only personal profiles of the same owner: anybody else's sign-ins would be on a machine that only
-- its owner manages.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_host_profile() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM 1 FROM browser_hosts h
    WHERE h.workspace_id = NEW.workspace_id AND h.id = NEW.browser_host_id
      AND (h.scope = 'shared' OR (NEW.scope = 'personal' AND NEW.owner_user_id = h.owner_user_id))
    FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the browser host can''t have this browser profile' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_host_profile() FROM PUBLIC;
CREATE TRIGGER connections_browser_host_profile BEFORE INSERT OR UPDATE OF browser_host_id, scope, owner_user_id ON connections
  FOR EACH ROW WHEN (NEW.browser_host_id IS NOT NULL) EXECUTE FUNCTION kelso_browser_host_profile();

-- The other side of the same rule: a host whose scope or owner changes holds no profile. The update holds the host's row,
-- and the trigger above waits for it, so a profile that is put on the host at the same moment is checked against the new
-- scope and owner.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_host_holds_none() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM 1 FROM connections c WHERE c.workspace_id = NEW.workspace_id AND c.browser_host_id = NEW.id LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'the browser host holds profiles, so whose it is can''t change' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_host_holds_none() FROM PUBLIC;
CREATE TRIGGER browser_hosts_holds_none BEFORE UPDATE OF scope, owner_user_id ON browser_hosts
  FOR EACH ROW WHEN (NEW.scope IS DISTINCT FROM OLD.scope OR NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id)
  EXECUTE FUNCTION kelso_browser_host_holds_none();

-- A join token is for a broker group or for a browser host. One for a host names the host, whose it is, and, if the
-- person who makes it starts the host on the same machine, that machine and the key id of the key the host made there:
-- such a token makes that key's host active at once, with nobody comparing a code, and is good for one registration.
--   used_by_broker_id is, for a host's token, the key id that registered with it.
ALTER TABLE broker_join_tokens
  ADD COLUMN kind          text NOT NULL DEFAULT 'broker' CHECK (kind IN ('broker', 'browser_host')),
  ADD COLUMN host_name     text,
  ADD COLUMN host_scope    text CHECK (host_scope IN ('personal', 'shared')),
  ADD COLUMN host_owner    text,
  ADD COLUMN local_machine text,
  ADD COLUMN local_key     text CHECK (local_key LIKE 'brk\_%'),
  ALTER COLUMN group_id DROP NOT NULL,
  ADD CONSTRAINT broker_join_tokens_kind CHECK (CASE kind
    WHEN 'broker' THEN group_id IS NOT NULL AND num_nonnulls(host_name, host_scope, host_owner, local_machine, local_key) = 0
    ELSE group_id IS NULL AND host_name IS NOT NULL AND host_scope IS NOT NULL
      AND (host_scope = 'personal') = (host_owner IS NOT NULL) AND (local_machine IS NULL) = (local_key IS NULL) END);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
