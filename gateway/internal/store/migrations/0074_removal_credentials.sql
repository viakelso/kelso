-- +goose Up
-- What the record of a deletion says of the workspace's credentials (docs/design/11-data-model-and-keys.md, Deletion and
-- crypto-shredding).
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

--   destroyed      every store that a broker pool had for the workspace is gone, by the pools' word, and nobody else had any;
--   not_confirmed  kelso has nobody's word for some of them: a broker or a browser host that people run themselves, a store that the
--                  operator settled, or one whose pool was revoked;
--   none           no broker or browser host ever joined it.
ALTER TABLE workspace_removals
  ADD COLUMN credentials text CHECK (credentials IN ('destroyed', 'not_confirmed', 'none')),
  ADD CHECK (credentials IS NULL OR outside_at IS NOT NULL),
  ADD CHECK (credentials_destroyed_at IS NULL OR coalesce(credentials = 'destroyed', false));

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  -- As in 0045, but the step "outside" looks for itself whether the workspace's store in a pool has ended, and writes down what
  -- that says of the credentials. The pool's word counts only while it is of its present connection: at a later one a backup may
  -- have brought the store back. detail says with "unconfirmed" whether somebody else had credentials. The separate step for the
  -- credentials is gone: between the two the pool could have connected again.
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
    BEGIN
      -- Until the commit the pool can't connect again and the store can't come back: what is read here still holds when it is
      -- recorded. The store first, as whatever changes a store does, and both before the record: a deletion ordered again
      -- holds the fence while it waits for the record, and a store being bound waits for the fence.
      IF step = 'outside' THEN
        SELECT * INTO s FROM %1$I.pool_stores x WHERE x.workspace_id = wsp FOR UPDATE;
        SELECT p.epoch INTO epoch FROM %1$I.broker_pools p WHERE p.id = s.pool_id FOR SHARE;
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
        IF NOT done AND s.app_id <> '' AND NOT coalesce(s.state = 'removed' AND (gone IS NOT NULL OR s.settled_at IS NOT NULL OR s.enrolment_id IS NULL), false) THEN
          RAISE EXCEPTION 'its store in a broker pool hasn''t ended' USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
        word := CASE
          WHEN (detail ->> 'unconfirmed')::boolean OR s.enrolment_id IS NOT NULL AND gone IS NULL
            OR EXISTS (SELECT 1 FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp AND x.state <> 'removed') THEN 'not_confirmed'
          WHEN s.enrolment_id IS NOT NULL OR EXISTS (SELECT 1 FROM %1$I.former_pool_stores x WHERE x.workspace_id = wsp) THEN 'destroyed'
          ELSE 'none' END;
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
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
