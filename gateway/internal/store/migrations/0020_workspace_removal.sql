-- +goose Up
-- Deleting a workspace for good (11 Deletion and crypto-shredding). Two marks stop writes to it, and the database itself
-- checks them, so that a gateway that was off or hung can't bring anything back:
--   closed  nothing new begins; what runs may finish and be tidied up. Restoring the workspace lifts it.
--   sealed  nothing is inserted or updated any more, and the rows may go. It is never lifted, and stays when they are gone.
-- The workspace's tables go by workspace_fences, those of the identity side by workspace_removals, because no login sees both.
--
-- Whoever writes takes the workspace's lock shared and then reads the mark; whoever changes the mark takes it alone. So a
-- write is committed before the mark, or refused. Every statement reads what was committed before it began, which holds only
-- under read committed, so the triggers refuse any other isolation.
--
-- Order of locks: who takes the lock alone has locked nothing before (kelso_fence_alone checks it), and locks no row after it
-- but the mark's own. A removal takes it shared, like any writer. So nobody who holds it alone waits for a row. Nor does
-- anybody queue for it for long: writers that come later wait behind whoever queues, and one of them may hold a row that an
-- earlier one needs. Once sealed, nobody asks for it alone any more.

CREATE TABLE workspace_fences (
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  generation   bigint      NOT NULL CHECK (generation > 0),  -- grows with each closing and each restore
  state        text        NOT NULL CHECK (state IN ('open', 'closed', 'sealed')),
  closed_at    timestamptz NOT NULL,
  rows_after   timestamptz NOT NULL,  -- the end of the grace period
  log_after    timestamptz NOT NULL,  -- until when the audit log stays
  outside_at   timestamptz,           -- what the workspace has at brokers and browser hosts is gone, or was given up
  outside_by   text,                  -- "confirmed", or who went on without the confirmation
  sealed_at    timestamptz,
  PRIMARY KEY (workspace_id),
  CHECK ((outside_at IS NULL) = (outside_by IS NULL)),
  CHECK ((state = 'sealed') = (sealed_at IS NOT NULL))
);
SELECT kelso_workspace_table('workspace_fences');
REVOKE INSERT, UPDATE, DELETE ON workspace_fences FROM kelso_app;  -- only the functions below change it

-- kelso_fence is the check, before each statement that inserts or updates. One statement is of one workspace: row-level
-- security lets it write no other rows than those of kelso.workspace, nor move one to another workspace. A statement that
-- changed kelso.workspace itself would be checked for the old one, so only the start of a transaction sets it. The tables'
-- owner is let through: foreign keys act as the owner, and so do the functions below. Neither login of the gateway can be the
-- owner (store.checkRole). The function runs with the caller's rights and pins no search path, which would cost as much as the
-- check itself on every write; so everything is named with its schema.
--
-- Reading the mark is nearly all it costs, so a transaction reads it once: it keeps the lock, and nobody can set a mark
-- before it ends. kelso.fence_open is the workspace found open. The setting ends with the transaction, and with a savepoint
-- that is rolled back, just as the lock does.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_fence() RETURNS trigger
    LANGUAGE plpgsql AS $body$
    DECLARE
      w    text := pg_catalog.current_setting('kelso.workspace', true);
      mark text;
    BEGIN
      IF coalesce(w, '') = '' OR pg_catalog.current_setting('kelso.fence_open', true) = w THEN
        RETURN NULL;
      END IF;
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'a workspace is written under read committed only' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      IF pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('kelso_fence:' || w, 0)) IS NULL THEN
        RETURN NULL; -- never: this only takes the lock, without the cost of a query
      END IF;
      SELECT f.state INTO mark FROM %1$I.workspace_fences f WHERE f.workspace_id = w;
      IF mark IS NULL OR mark = 'open' THEN
        PERFORM pg_catalog.set_config('kelso.fence_open', w, true);
        RETURN NULL;
      END IF;
      IF mark = 'closed' AND NOT (TG_OP = 'INSERT' AND TG_NARGS > 0) THEN
        RETURN NULL;
      END IF;
      IF current_user = (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RETURN NULL;
      END IF;
      RAISE EXCEPTION 'the workspace is being deleted' USING ERRCODE = 'KW001', TABLE = TG_TABLE_NAME;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_fence() FROM PUBLIC;

-- kelso_fence_alone takes the lock k alone. It gives up its place in the queue again and again, sooner than Postgres looks for
-- deadlocks (deadlock_timeout, 1 s), so that writers behind it get on.
-- +goose StatementBegin
CREATE FUNCTION kelso_fence_alone(k text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET lock_timeout = '400ms' AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' OR pg_current_xact_id_if_assigned() IS NOT NULL THEN
    RAISE EXCEPTION 'the mark of a workspace is changed in a transaction of its own, under read committed'
      USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
  PERFORM set_config('kelso.fence_open', '', true);  -- what this transaction found before no longer holds
  FOR i IN 1..40 LOOP
    BEGIN
      PERFORM pg_advisory_xact_lock(hashtextextended(k, 0));
      RETURN;
    EXCEPTION WHEN lock_not_available THEN
      PERFORM pg_sleep(0.05 + random() * 0.05);
    END;
  END LOOP;
  RAISE EXCEPTION 'the workspace is being written to all the time; try again' USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_fence_alone(text) FROM PUBLIC;

-- What begins something new, and is refused already when the workspace is closed. The record of a call (call_starts) isn't
-- among it: ending a kept item in a closed workspace is a call and needs one.
-- +goose StatementBegin
DO $$
DECLARE
  begins text[] := ARRAY['agents', 'approvals', 'authorization_codes', 'broker_join_tokens', 'browser_sessions', 'change_sets',
    'connections', 'device_authorizations', 'devices', 'enrol_codes', 'file_stages', 'invites', 'oauth_flows',
    'passkey_enrolments', 'pats', 'refresh_tokens', 'sources', 'subscriptions', 'token_families', 'users', 'watches',
    'work_sessions', 'workspace_manager'];
  t text;
BEGIN
  FOR t IN SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id'
           WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema())) AND c.relkind IN ('r', 'p') AND NOT c.relispartition
             AND c.relname <> 'workspace_fences' LOOP
    EXECUTE format('CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION kelso_fence(%s)',
      t, CASE WHEN t = ANY (begins) THEN '''begins''' ELSE '' END);
    begins := array_remove(begins, t);
  END LOOP;
  IF cardinality(begins) > 0 THEN
    RAISE EXCEPTION 'no such tables: %', begins;
  END IF;
END
$$;
-- +goose StatementEnd

-- From now on every new table of a workspace gets the fence with its row-level security.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_workspace_table(tbl regclass) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  EXECUTE format(
    'CREATE POLICY workspace_isolation ON %s
       USING (workspace_id = (SELECT current_setting(''kelso.workspace'', true)))
       WITH CHECK (workspace_id = (SELECT current_setting(''kelso.workspace'', true)))', tbl);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO kelso_app', tbl);
  EXECUTE format('CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION kelso_fence()', tbl);
END
$$;
-- +goose StatementEnd

-- An item kelso keeps at a service (a Slack draft) is recorded before the service is asked, and replaced when it has
-- answered. In a closed workspace the first is refused, so the service isn't asked; the second still has to be recorded, or
-- nobody would end the item. It is of a call, or an item, that is recorded already.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_fence_kept() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences f WHERE f.workspace_id = NEW.workspace_id AND f.state = 'closed')
         AND NOT EXISTS (SELECT 1 FROM %1$I.kept_items k WHERE k.workspace_id = NEW.workspace_id AND (k.call_id = NEW.call_id
           OR (k.connection_id, k.op, k.item) = (NEW.connection_id, NEW.op, NEW.item))) THEN
        RAISE EXCEPTION 'the workspace is being deleted' USING ERRCODE = 'KW001', TABLE = TG_TABLE_NAME;
      END IF;
      RETURN NEW;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_fence_kept() FROM PUBLIC;
CREATE TRIGGER kelso_fence_kept BEFORE INSERT ON kept_items FOR EACH ROW EXECUTE FUNCTION kelso_fence_kept();

-- The functions that move a workspace on. They run as the tables' owner, whom row-level security binds too (FORCE), so the
-- caller must have set kelso.workspace to the workspace it names. Names are written with their schema and the search path is
-- pinned, as in kelso_lease_live. Times are the database's.
-- +goose StatementBegin
DO $$
BEGIN
  -- kelso_close closes the workspace under a new generation. The same generation again changes nothing, except that the
  -- grace period may end sooner. The log stays seven days at least, whoever asks: it holds the traces of who did this.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_close(wsp text, gen bigint, grace interval, log_stays interval) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_fences;
      at timestamptz;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR grace IS NULL OR log_stays IS NULL
         OR grace < interval '0' THEN
        RAISE EXCEPTION 'kelso_close: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %2$I.instance i WHERE i.operator_workspace = wsp) THEN
        RAISE EXCEPTION 'the workspace of the install can''t be deleted' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace is sealed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM %1$I.kelso_fence_alone('kelso_fence:' || wsp);
      at := clock_timestamp();
      SELECT * INTO f FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp;
      IF f.state = 'closed' AND f.generation = gen THEN
        UPDATE %1$I.workspace_fences x SET rows_after = least(x.rows_after, at + grace) WHERE x.workspace_id = wsp;
        RETURN;
      END IF;
      IF f.state IN ('closed', 'sealed') OR gen <= f.generation THEN
        RAISE EXCEPTION 'the workspace is at generation %%, %%', f.generation, f.state USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      INSERT INTO %1$I.workspace_fences (workspace_id, generation, state, closed_at, rows_after, log_after)
      VALUES (wsp, gen, 'closed', at, at + grace, at + greatest(log_stays, interval '7 days'))
      ON CONFLICT (workspace_id) DO UPDATE SET generation = EXCLUDED.generation, state = 'closed', closed_at = EXCLUDED.closed_at,
        rows_after = EXCLUDED.rows_after, log_after = EXCLUDED.log_after, outside_at = NULL, outside_by = NULL;
    END
    $body$ $fn$, current_schema(), current_schema() || '_identity');

  -- kelso_reopen restores the workspace, under a higher generation, so that a late step of the deletion does nothing.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_reopen(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_fences;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_reopen: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace is sealed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM %1$I.kelso_fence_alone('kelso_fence:' || wsp);
      SELECT * INTO f FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp;
      IF f.state = 'open' AND f.generation = gen THEN
        RETURN;
      END IF;
      IF f.state IS DISTINCT FROM 'closed' OR gen <= f.generation OR f.outside_at IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be restored' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_fences x SET state = 'open', generation = gen WHERE x.workspace_id = wsp;
    END
    $body$ $fn$, current_schema());

  -- kelso_outside_done records that nothing is left at brokers and browser hosts ("confirmed"), or who went on without
  -- knowing it. There is no way back after it.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_outside_done(wsp text, gen bigint, who text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR coalesce(who, '') = '' THEN
        RAISE EXCEPTION 'kelso_outside_done: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace is sealed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM %1$I.kelso_fence_alone('kelso_fence:' || wsp);
      UPDATE %1$I.workspace_fences x SET outside_at = coalesce(x.outside_at, clock_timestamp()), outside_by = coalesce(x.outside_by, who)
      WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'closed' AND x.rows_after <= clock_timestamp();
      IF NOT FOUND THEN
        RAISE EXCEPTION 'the workspace isn''t closed at this generation, or can still be restored'
          USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
    END
    $body$ $fn$, current_schema());

  -- kelso_seal ends all writing. It looks for itself whether anything still has to be written or told; the message says
  -- what. It reads without locking a row (see the order of locks above).
  EXECUTE format($fn$
    CREATE FUNCTION kelso_seal(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_fences;
      at timestamptz;
      still text;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_seal: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.state = 'sealed' AND x.generation = gen) THEN
        RETURN;
      END IF;
      PERFORM %1$I.kelso_fence_alone('kelso_fence:' || wsp);
      at := clock_timestamp();
      SELECT * INTO f FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp;
      IF f.state = 'sealed' AND f.generation = gen THEN
        RETURN;
      END IF;
      still := CASE
        WHEN f.state IS DISTINCT FROM 'closed' OR f.generation <> gen THEN 'it isn''t closed at this generation'
        WHEN f.rows_after > at THEN 'it can still be restored'
        WHEN f.outside_at IS NULL THEN 'its brokers and browser hosts haven''t confirmed'
        WHEN EXISTS (SELECT 1 FROM %1$I.approvals x WHERE x.workspace_id = wsp AND x.status = 'executing') THEN 'an approved call runs'
        WHEN EXISTS (SELECT 1 FROM %1$I.call_starts x WHERE x.workspace_id = wsp) THEN 'a recorded call hasn''t ended'
        WHEN EXISTS (SELECT 1 FROM %1$I.notify_settings x WHERE x.workspace_id = wsp AND x.lease_until > at) THEN 'a notification is being sent'
        WHEN EXISTS (SELECT 1 FROM %1$I.kept_items x WHERE x.workspace_id = wsp AND x.left_code IS NULL) THEN 'an item kept at a service has no decision'
        WHEN EXISTS (SELECT 1 FROM %1$I.audit_entries x WHERE x.workspace_id = wsp AND x.seq IS NULL)
          OR EXISTS (SELECT 1 FROM %1$I.audit_heads h WHERE h.workspace_id = wsp AND h.tree_size > coalesce(
            (SELECT max(c.tree_size) FROM %1$I.audit_checkpoints c WHERE c.workspace_id = wsp), 0)) THEN 'its audit log isn''t signed to the end'
      END;
      IF still IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be sealed: %%', still USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_fences x SET state = 'sealed', sealed_at = at WHERE x.workspace_id = wsp;
    END
    $body$ $fn$, current_schema());

  -- kelso_end_key_material and kelso_end_keys move the keys of a sealed workspace on, to disabled or to destroyed, never
  -- back: the wrapped keys, and the records of them, which are of a key in whatever backend. kelso_app can't any more, the
  -- seal refuses its updates. They return how many they changed.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_end_key_material(wsp text, gen bigint, destroy boolean) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      n bigint;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR destroy IS NULL THEN
        RAISE EXCEPTION 'kelso_end_key_material: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      IF NOT EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_key_material x SET state = CASE WHEN destroy THEN 'destroyed' ELSE 'disabled' END,
        wrapped = CASE WHEN destroy THEN NULL ELSE x.wrapped END
      WHERE x.workspace_id = wsp AND (x.state = 'active' OR (destroy AND x.state = 'disabled'));
      GET DIAGNOSTICS n = ROW_COUNT;
      RETURN n;
    END
    $body$ $fn$, current_schema());

  EXECUTE format($fn$
    CREATE FUNCTION kelso_end_keys(wsp text, gen bigint, destroy boolean) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      n bigint;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR destroy IS NULL THEN
        RAISE EXCEPTION 'kelso_end_keys: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      IF NOT EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_keys x SET status = CASE WHEN destroy THEN 'destroyed' ELSE 'disabled' END,
        wrapped_private_key = CASE WHEN destroy THEN NULL ELSE x.wrapped_private_key END
      WHERE x.workspace_id = wsp AND (x.status IN ('next', 'active', 'retiring') OR (destroy AND x.status = 'disabled'));
      GET DIAGNOSTICS n = ROW_COUNT;
      RETURN n;
    END
    $body$ $fn$, current_schema());

  -- kelso_remove_rows removes at most lim rows of one table of a sealed workspace and returns how many. The lists are in the
  -- order of the foreign keys, children first (store.RemovalOrder). The audit log and the workspace's own row, to which the
  -- log refers, wait for the log's time, and keys for their destruction.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_remove_rows(wsp text, gen bigint, tbl text, lim integer) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_fences;
      n bigint;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR lim IS NULL OR lim NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'kelso_remove_rows: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      SELECT * INTO f FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp;
      IF f.state IS DISTINCT FROM 'sealed' OR f.generation <> gen THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      IF tbl = ANY ('{audit_cosignatures,audit_checkpoints,audit_tree_hashes,audit_entries,audit_heads,audit_outbox_delivered,workspaces}'::text[]) THEN
        IF f.log_after > clock_timestamp() THEN
          RAISE EXCEPTION 'the audit log stays until %%', f.log_after USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
      ELSIF tbl IS NULL OR tbl <> ALL ('{agent_actor_jtis,app_consents,approval_decisions,approval_statements,authorization_codes,broker_cas,
        broker_join_tokens,broker_keysets,broker_runs,broker_sessions,browser_profiles,call_starts,change_set_items,
        confirm_challenges,connection_activity,connection_budget_shares,connection_members,connection_policies,
        content_releases,content_session_events,credentials_sealed,device_authorizations,devices,enrol_codes,
        event_dead_letters,event_queue,file_handles,file_stage_chunks,gateway_instances,idempotency_keys,
        invites,kept_items,key_rewrap_jobs,notify_settings,notify_staged,oauth_client_jtis,oauth_clients,
        oauth_flows,oidc_links,owner_offers,passkey_enrolments,pats,policy_active,read_taints,refresh_tokens,
        role_bindings,services,setup_modes,taint_reader_sessions,upstream_consumed_tokens,upstream_events,
        upstream_keys,upstream_requests,upstream_sessions,watch_batches,watches,workspace_key_material,
        workspace_keys,workspace_manager,write_marks,agents,apps,browser_sessions,change_sets,file_stages,identity_providers,
        policy_versions,roles,sources,withheld_items,approvals,subscriptions,token_families,connections,
        work_sessions,brokers,browser_hosts,users,broker_groups}'::text[]) THEN
        RAISE EXCEPTION 'kelso_remove_rows: not a table of a workspace' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF tbl IN ('workspace_keys', 'workspace_key_material') AND (
          EXISTS (SELECT 1 FROM %1$I.workspace_keys x WHERE x.workspace_id = wsp AND x.status <> 'destroyed')
          OR EXISTS (SELECT 1 FROM %1$I.workspace_key_material x WHERE x.workspace_id = wsp AND x.state <> 'destroyed')) THEN
        RAISE EXCEPTION 'the workspace''s keys aren''t destroyed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      -- Two tables refer to themselves: rows nothing refers to go first.
      EXECUTE format('DELETE FROM %%1$I.%%2$I d WHERE d.workspace_id = $1 AND d.ctid = ANY (ARRAY(
          SELECT t.ctid FROM %%1$I.%%2$I t WHERE t.workspace_id = $1%%3$s LIMIT $2))', %1$L, tbl, CASE tbl
        WHEN 'token_families' THEN format(' AND NOT EXISTS (SELECT 1 FROM %%I.token_families c WHERE c.workspace_id = $1 AND c.parent_family_id = t.id)', %1$L)
        WHEN 'work_sessions' THEN format(' AND NOT EXISTS (SELECT 1 FROM %%I.work_sessions c WHERE c.workspace_id = $1 AND c.continued_by = t.id)', %1$L)
        ELSE '' END) USING wsp, lim;
      GET DIAGNOSTICS n = ROW_COUNT;
      RETURN n;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_close(text, bigint, interval, interval), kelso_reopen(text, bigint), kelso_outside_done(text, bigint, text),
  kelso_seal(text, bigint), kelso_end_key_material(text, bigint, boolean), kelso_end_keys(text, bigint, boolean),
  kelso_remove_rows(text, bigint, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_close(text, bigint, interval, interval), kelso_reopen(text, bigint), kelso_outside_done(text, bigint, text),
  kelso_seal(text, bigint), kelso_end_key_material(text, bigint, boolean), kelso_end_keys(text, bigint, boolean),
  kelso_remove_rows(text, bigint, text, integer) TO kelso_app;

-- Checkpoints and tree hashes stay append-only, with one exception: a DELETE by the tables' owner, as in kelso_remove_rows,
-- of a sealed workspace whose log's time is over.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_audit_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  over boolean := false;
BEGIN
  IF TG_OP = 'DELETE' AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.workspace_fences f WHERE f.workspace_id = $1 AND f.state = ''sealed''
      AND f.log_after <= clock_timestamp())', TG_TABLE_SCHEMA) INTO over USING OLD.workspace_id;
    IF over THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;
-- +goose StatementEnd

-- The identity side, with a fence of its own: its login sees nothing of the workspace schema. The fence is also the record of
-- the deletion, which stays when everything else is gone.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

CREATE TABLE workspace_removals (
  workspace_id             text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  generation               bigint      NOT NULL CHECK (generation > 0),
  state                    text        NOT NULL CHECK (state IN ('open', 'closed', 'sealed')),
  asked_by                 text        NOT NULL CHECK (asked_by <> ''),
  closed_at                timestamptz NOT NULL,
  rows_after               timestamptz NOT NULL,
  log_after                timestamptz NOT NULL,
  -- What was done, each written once. credentials_destroyed_at stays empty when an operator went on without the brokers.
  credentials_destroyed_at timestamptz,
  outside_at               timestamptz,
  sealed_at                timestamptz,
  keys_destroyed_at        timestamptz,
  rows_removed_at          timestamptz,
  log_removed_at           timestamptz,
  PRIMARY KEY (workspace_id),
  CHECK ((state = 'sealed') = (sealed_at IS NOT NULL))
);

-- A deletion finds the workspace's locators, and the check that none is left, by this.
CREATE INDEX credential_locators_workspace ON credential_locators (workspace_id);

-- kelso_fence is the same check for each row, since here a statement can touch rows of several workspaces. TG_ARGV[0] is the
-- column that names the workspace, TG_ARGV[1] whether a new row begins something. Only a broker's CA is still written in a
-- closed workspace: its tunnel is needed to the end.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_fence() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      r    jsonb := to_jsonb(NEW);
      w    text := substring(r ->> TG_ARGV[0] FROM 'wsp_[^/]*');
      mark text;
    BEGIN
      IF w IS NULL THEN
        RETURN NEW;
      END IF;
      -- Only the new workspace is checked below, so a row of a workspace stays with it. What only names one may change.
      IF TG_OP = 'UPDATE' AND TG_ARGV[0] = 'workspace_id' AND w IS DISTINCT FROM to_jsonb(OLD) ->> 'workspace_id' THEN
        RAISE EXCEPTION 'a row can''t move to another workspace' USING ERRCODE = 'insufficient_privilege', TABLE = TG_TABLE_NAME;
      END IF;
      IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'a workspace is written under read committed only' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence_identity:' || w, 0));
      SELECT x.state INTO mark FROM %1$I.workspace_removals x WHERE x.workspace_id = w;
      IF mark = 'sealed' OR (mark = 'closed' AND TG_OP = 'INSERT' AND TG_NARGS > 1 AND r ->> 'kind' IS DISTINCT FROM 'broker_ca') THEN
        RAISE EXCEPTION 'the workspace is being deleted' USING ERRCODE = 'KW001', TABLE = TG_TABLE_NAME;
      END IF;
      RETURN NEW;
    END
    $body$ $fn$, current_schema());

  -- The functions, as on the workspace side. kelso_removal_begin closes the workspace, kelso_removal_undo restores it.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_begin(wsp text, gen bigint, grace interval, log_stays interval, who text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
      at timestamptz;
    BEGIN
      IF wsp IS NULL OR gen IS NULL OR grace IS NULL OR log_stays IS NULL OR grace < interval '0' OR coalesce(who, '') = '' THEN
        RAISE EXCEPTION 'kelso_removal_begin: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.instance i WHERE i.operator_workspace = wsp)
         OR EXISTS (SELECT 1 FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace is the install''s own, or sealed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM %2$I.kelso_fence_alone('kelso_fence_identity:' || wsp);
      at := clock_timestamp();
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp;
      IF f.state = 'closed' AND f.generation = gen THEN
        UPDATE %1$I.workspace_removals x SET rows_after = least(x.rows_after, at + grace) WHERE x.workspace_id = wsp;
        RETURN;
      END IF;
      IF f.state IN ('closed', 'sealed') OR gen <= f.generation THEN
        RAISE EXCEPTION 'the workspace is at generation %%, %%', f.generation, f.state USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      INSERT INTO %1$I.workspace_removals (workspace_id, generation, state, asked_by, closed_at, rows_after, log_after)
      VALUES (wsp, gen, 'closed', who, at, at + grace, at + greatest(log_stays, interval '7 days'))
      ON CONFLICT (workspace_id) DO UPDATE SET generation = EXCLUDED.generation, state = 'closed', asked_by = EXCLUDED.asked_by,
        closed_at = EXCLUDED.closed_at, rows_after = EXCLUDED.rows_after, log_after = EXCLUDED.log_after,
        credentials_destroyed_at = NULL;
    END
    $body$ $fn$, current_schema(), current_setting('kelso.migrate_main_schema'));

  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_undo(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
    BEGIN
      IF wsp IS NULL OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_removal_undo: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace is sealed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      PERFORM %2$I.kelso_fence_alone('kelso_fence_identity:' || wsp);
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp;
      IF f.state = 'open' AND f.generation = gen THEN
        RETURN;
      END IF;
      IF f.state IS DISTINCT FROM 'closed' OR gen <= f.generation OR f.outside_at IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be restored' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_removals x SET state = 'open', generation = gen WHERE x.workspace_id = wsp;
    END
    $body$ $fn$, current_schema(), current_setting('kelso.migrate_main_schema'));

  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_seal(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
      at timestamptz;
      still text;
    BEGIN
      IF wsp IS NULL OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_removal_seal: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.state = 'sealed' AND x.generation = gen) THEN
        RETURN;
      END IF;
      PERFORM %2$I.kelso_fence_alone('kelso_fence_identity:' || wsp);
      at := clock_timestamp();
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp;
      IF f.state = 'sealed' AND f.generation = gen THEN
        RETURN;
      END IF;
      still := CASE
        WHEN f.state IS DISTINCT FROM 'closed' OR f.generation <> gen THEN 'it isn''t closed at this generation'
        WHEN f.rows_after > at THEN 'it can still be restored'
        WHEN f.outside_at IS NULL THEN 'its brokers and browser hosts haven''t confirmed'
        WHEN EXISTS (SELECT 1 FROM %1$I.audit_outbox x WHERE x.workspace_id = wsp) THEN 'entries for its audit log wait'
      END;
      IF still IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be sealed: %%', still USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_removals x SET state = 'sealed', sealed_at = at WHERE x.workspace_id = wsp;
    END
    $body$ $fn$, current_schema(), current_setting('kelso.migrate_main_schema'));

  -- kelso_removal_note writes down that a step is done, with the database's time, once, and none before the one it needs. It
  -- locks nothing but the record's row.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_note(wsp text, gen bigint, step text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      at timestamptz := clock_timestamp();
    BEGIN
      CASE step
      WHEN 'credentials_destroyed' THEN
        UPDATE %1$I.workspace_removals x SET credentials_destroyed_at = coalesce(x.credentials_destroyed_at, at)
        WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'closed';
      WHEN 'outside' THEN
        UPDATE %1$I.workspace_removals x SET outside_at = coalesce(x.outside_at, at)
        WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'closed' AND x.rows_after <= at;
      WHEN 'keys_destroyed' THEN
        UPDATE %1$I.workspace_removals x SET keys_destroyed_at = coalesce(x.keys_destroyed_at, at)
        WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'sealed';
      WHEN 'rows_removed' THEN
        UPDATE %1$I.workspace_removals x SET rows_removed_at = coalesce(x.rows_removed_at, at)
        WHERE x.workspace_id = wsp AND x.generation = gen AND x.keys_destroyed_at IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM %1$I.session_grants g WHERE g.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.memberships m WHERE m.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.credential_locators l WHERE l.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.account_passkeys p WHERE p.idp_workspace = wsp);
      WHEN 'log_removed' THEN
        UPDATE %1$I.workspace_removals x SET log_removed_at = coalesce(x.log_removed_at, at)
        WHERE x.workspace_id = wsp AND x.generation = gen AND x.rows_removed_at IS NOT NULL AND x.log_after <= at;
      ELSE
        RAISE EXCEPTION 'kelso_removal_note: no such step' USING ERRCODE = 'invalid_parameter_value';
      END CASE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'the deletion isn''t there yet, or is at another generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd

-- managed_workspaces has none: its row stays, and becomes "deleted" when the rest is gone.
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON session_grants FOR EACH ROW EXECUTE FUNCTION kelso_fence('workspace_id', 'begins');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON memberships FOR EACH ROW EXECUTE FUNCTION kelso_fence('workspace_id', 'begins');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON credential_locators FOR EACH ROW EXECUTE FUNCTION kelso_fence('workspace_id', 'begins');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON workspace_directory FOR EACH ROW EXECUTE FUNCTION kelso_fence('workspace_id', 'begins');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON audit_outbox FOR EACH ROW EXECUTE FUNCTION kelso_fence('workspace_id');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON account_passkeys FOR EACH ROW EXECUTE FUNCTION kelso_fence('idp_workspace', 'begins');
CREATE TRIGGER kelso_fence BEFORE INSERT OR UPDATE ON account_emails FOR EACH ROW EXECUTE FUNCTION kelso_fence('verified_by', 'begins');

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.workspace_removals FROM PUBLIC, %I', sch, sch);
  EXECUTE format('GRANT SELECT ON %I.workspace_removals TO %I', sch, sch);  -- only the functions change it
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_fence(), %1$I.kelso_removal_begin(text, bigint, interval, interval, text),
    %1$I.kelso_removal_undo(text, bigint), %1$I.kelso_removal_seal(text, bigint), %1$I.kelso_removal_note(text, bigint, text) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_begin(text, bigint, interval, interval, text),
    %1$I.kelso_removal_undo(text, bigint), %1$I.kelso_removal_seal(text, bigint), %1$I.kelso_removal_note(text, bigint, text) TO %1$I', sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
