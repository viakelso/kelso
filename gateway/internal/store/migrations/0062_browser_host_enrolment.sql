-- +goose Up
-- A browser host enrols as a broker does, with a join token, and gets a certificate of the workspace's broker CA (38
-- Enrolment). What a key may do follows from the records: a key of a browser host is in browser_hosts and in no broker's
-- or pool's record, so it opens neither the Tunnel nor the Pool, and a broker's key doesn't open the Link.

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
