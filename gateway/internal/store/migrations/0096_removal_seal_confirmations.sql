-- +goose Up
-- A store's return before the seal invalidates the outside result. Keep the epoch and the operator's word for former stores too.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

ALTER TABLE former_pool_stores
  ADD COLUMN gone_epoch bigint CHECK (gone_epoch > 0),
  ADD COLUMN gone_at timestamptz,
  ADD COLUMN settled_at timestamptz,
  ADD CHECK ((gone_epoch IS NULL) = (gone_at IS NULL));

CREATE INDEX former_pool_stores_pool ON former_pool_stores (pool_id, enrolment_id);

-- Earlier rows have no epoch or settlement in these columns. An unsealed deletion needs a new word; sealed records are history.

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_stores(wsp text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      -- Store rows before pool epochs, all before the fence and removal row, as for the outside note. A return or a new
      -- pool connection waits until the seal commits; one that committed first is included in this decision.
      PERFORM 1 FROM %1$I.pool_stores x WHERE x.workspace_id = wsp FOR UPDATE;
      PERFORM 1 FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp ORDER BY x.enrolment_id FOR UPDATE;
      PERFORM 1 FROM %1$I.broker_pools p WHERE p.id IN (
        SELECT x.pool_id FROM %1$I.pool_stores x WHERE x.workspace_id = wsp
        UNION SELECT x.pool_id FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp
      ) ORDER BY p.id FOR SHARE;
      RETURN NOT EXISTS (
        SELECT 1 FROM %1$I.pool_stores x JOIN %1$I.broker_pools p ON p.id = x.pool_id
        WHERE x.workspace_id = wsp AND x.app_id <> '' AND NOT coalesce(x.state = 'removed' AND
          (x.enrolment_id IS NULL OR x.settled_at IS NOT NULL OR x.gone_at IS NOT NULL AND x.gone_epoch = p.epoch), false)
      ) AND NOT EXISTS (
        SELECT 1 FROM %1$I.former_pool_stores x JOIN %1$I.broker_pools p ON p.id = x.pool_id
        WHERE x.workspace_id = wsp AND x.app_id <> '' AND NOT coalesce(x.settled_at IS NOT NULL OR
          x.state = 'removed' AND x.gone_at IS NOT NULL AND x.gone_epoch = p.epoch, false)
      );
    END
    $body$ $fn$, sch);
  REVOKE ALL ON FUNCTION kelso_removal_stores(text) FROM PUBLIC;
  EXECUTE $fn$
    CREATE FUNCTION kelso_removal_seal_fence(wsp text) RETURNS void
    LANGUAGE sql SET search_path = pg_catalog, pg_temp SET lock_timeout = '400ms' AS $body$
      SELECT pg_advisory_xact_lock(hashtextextended('kelso_fence_identity:' || wsp, 0));
    $body$
  $fn$;
  REVOKE ALL ON FUNCTION kelso_removal_seal_fence(text) FROM PUBLIC;

  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION kelso_removal_note(wsp text, gen bigint, step text, detail jsonb) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      at timestamptz := clock_timestamp();
      f %1$I.workspace_removals;
      ok boolean;
      done boolean;
      m %1$I.managed_workspaces;
      s %1$I.pool_stores;
      epoch bigint;
      word text;
      gone timestamptz;
      stores_ready boolean;
      hosts timestamptz := detail ->> 'confirmed_at';
    BEGIN
      -- Until the commit the pool can't connect again and the store can't come back: what is read here still holds when it is
      -- recorded. The store first, as whatever changes a store does, and both before the record: a deletion ordered again
      -- holds the fence while it waits for the record, and a store being bound waits for the fence.
      IF step = 'outside' THEN
        stores_ready := %1$I.kelso_removal_stores(wsp);
        SELECT * INTO s FROM %1$I.pool_stores x WHERE x.workspace_id = wsp;
        SELECT p.epoch INTO epoch FROM %1$I.broker_pools p WHERE p.id = s.pool_id;
        at := clock_timestamp();
      END IF;
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.generation = gen FOR UPDATE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'there is no deletion at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      CASE step
      WHEN 'final' THEN
        done := f.final_at IS NOT NULL;
        ok := f.state = 'closed' AND f.rows_after <= at;
      WHEN 'outside' THEN
        done := f.outside_at IS NOT NULL;
        ok := f.state = 'closed' AND f.final_at IS NOT NULL AND jsonb_typeof(detail -> 'unconfirmed') = 'boolean';
        IF s.state = 'removed' AND s.gone_epoch = epoch THEN
          gone := least(s.gone_at, at);
        END IF;
        IF NOT done AND NOT stores_ready THEN
          RAISE EXCEPTION 'its store in a broker pool hasn''t ended' USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
        word := CASE
          WHEN (detail ->> 'unconfirmed')::boolean OR s.enrolment_id IS NOT NULL AND gone IS NULL
            OR EXISTS (SELECT 1 FROM %1$I.former_pool_stores x JOIN %1$I.broker_pools p ON p.id = x.pool_id
              WHERE x.workspace_id = wsp AND NOT coalesce(x.state = 'removed' AND x.gone_at IS NOT NULL AND x.gone_epoch = p.epoch, false)) THEN 'not_confirmed'
          WHEN s.enrolment_id IS NOT NULL OR hosts IS NOT NULL OR EXISTS (SELECT 1 FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp) THEN 'destroyed'
          ELSE 'none' END;
        SELECT greatest(gone, max(least(x.gone_at, at))) INTO gone
          FROM %1$I.former_pool_stores x JOIN %1$I.broker_pools p ON p.id = x.pool_id
          WHERE x.workspace_id = wsp AND x.state = 'removed' AND x.gone_epoch = p.epoch;
        IF hosts IS NOT NULL THEN
          gone := CASE WHEN gone IS NULL AND EXISTS (SELECT 1 FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp) THEN at
            ELSE greatest(gone, least(hosts, at)) END;
        END IF;
      WHEN 'log_kept' THEN
        done := f.log_kept_at IS NOT NULL;
        ok := f.state = 'sealed' AND jsonb_typeof(detail -> 'checkpoint') = 'string' AND jsonb_typeof(detail -> 'keys') = 'array';
      WHEN 'keys_destroyed' THEN
        done := f.keys_destroyed_at IS NOT NULL;
        ok := f.state = 'sealed' AND f.log_kept_at IS NOT NULL;
      WHEN 'rows_removed' THEN
        done := f.rows_removed_at IS NOT NULL;
        SELECT * INTO m FROM %1$I.managed_workspaces x WHERE x.workspace_id = wsp FOR UPDATE;
        ok := f.keys_destroyed_at IS NOT NULL
          AND (m.workspace_id IS NULL OR m.state = 'deleting')
          AND NOT EXISTS (SELECT 1 FROM %1$I.session_grants g WHERE g.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.memberships b WHERE b.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.credential_locators l WHERE l.workspace_id = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.account_passkeys p WHERE p.idp_workspace = wsp)
          AND NOT EXISTS (SELECT 1 FROM %1$I.account_emails e WHERE e.verified_by = 'idp:' || wsp);
      WHEN 'log_removed' THEN
        done := f.log_removed_at IS NOT NULL;
        ok := f.rows_removed_at IS NOT NULL AND f.log_after <= at
          AND NOT EXISTS (SELECT 1 FROM %1$I.workspace_directory d WHERE d.workspace_id = wsp);
      ELSE
        RAISE EXCEPTION 'kelso_removal_note: no such step' USING ERRCODE = 'invalid_parameter_value';
      END CASE;
      IF done THEN
        RETURN false;
      END IF;
      IF ok IS NOT TRUE THEN
        RAISE EXCEPTION 'the deletion isn''t there yet: %%', step USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_removals x SET
        credentials_destroyed_at = CASE WHEN step = 'outside' AND word = 'destroyed' THEN coalesce(gone, at) ELSE x.credentials_destroyed_at END,
        credentials              = CASE step WHEN 'outside' THEN word ELSE x.credentials END,
        final_at                 = CASE step WHEN 'final' THEN at ELSE x.final_at END,
        outside_at               = CASE step WHEN 'outside' THEN at ELSE x.outside_at END,
        log_kept_at              = CASE step WHEN 'log_kept' THEN at ELSE x.log_kept_at END,
        log_checkpoint           = CASE step WHEN 'log_kept' THEN detail ->> 'checkpoint' ELSE x.log_checkpoint END,
        log_keys                 = CASE step WHEN 'log_kept' THEN detail -> 'keys' ELSE x.log_keys END,
        keys_destroyed_at        = CASE step WHEN 'keys_destroyed' THEN at ELSE x.keys_destroyed_at END,
        rows_removed_at          = CASE step WHEN 'rows_removed' THEN at ELSE x.rows_removed_at END,
        log_removed_at           = CASE step WHEN 'log_removed' THEN at ELSE x.log_removed_at END
      WHERE x.workspace_id = wsp;
      IF step = 'rows_removed' THEN
        UPDATE %1$I.managed_workspaces x SET state = 'deleted', external_id = NULL, restorable_until = NULL, changed_at = at
        WHERE x.workspace_id = wsp;
      END IF;
      RETURN true;
    END
    $body$ $fn$, sch);
  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION kelso_removal_seal(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
      at timestamptz;
      still text;
      stores_ready boolean;
    BEGIN
      IF wsp IS NULL OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_removal_seal: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF EXISTS (SELECT 1 FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.state = 'sealed' AND x.generation = gen) THEN
        RETURN;
      END IF;
      IF current_setting('transaction_isolation') <> 'read committed' OR pg_current_xact_id_if_assigned() IS NOT NULL THEN
        RAISE EXCEPTION 'the mark of a workspace is changed in a transaction of its own, under read committed'
          USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      stores_ready := %1$I.kelso_removal_stores(wsp);
      -- These row locks assign a transaction id, so kelso_fence_alone's no-prior-work check belongs before them.
      -- As there, a contended fence ends this attempt quickly; the entire seal transaction is retried.
      PERFORM %1$I.kelso_removal_seal_fence(wsp);
      at := clock_timestamp();
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp;
      IF f.state = 'sealed' AND f.generation = gen THEN
        RETURN;
      END IF;
      IF f.state = 'closed' AND f.generation = gen AND f.outside_at IS NOT NULL AND NOT stores_ready THEN
        UPDATE %1$I.workspace_removals x SET outside_at = NULL, credentials = NULL, credentials_destroyed_at = NULL
          WHERE x.workspace_id = wsp;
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
    $body$ $fn$, sch, current_setting('kelso.migrate_main_schema'));

  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
