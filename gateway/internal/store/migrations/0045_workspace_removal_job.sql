-- +goose Up
-- What the job that deletes a workspace needs beyond 0020 (11 Deletion and crypto-shredding): the moment from which a deletion
-- can't be taken back, what its record keeps of the audit log, and a workspace's own row without its settings.

-- kelso_clear_workspace takes from a sealed workspace's own row what somebody chose. The row stays as long as the audit log,
-- which refers to it. The settings are found in the catalog, so that one a later migration adds is taken too.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_clear_workspace(wsp text, gen bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      chosen text;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL THEN
        RAISE EXCEPTION 'kelso_clear_workspace: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      IF NOT EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      SELECT string_agg(format('%%I = DEFAULT', a.attname), ', ') INTO chosen FROM pg_attribute a
      WHERE a.attrelid = '%1$I.workspaces'::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
        AND a.attname NOT IN ('workspace_id', 'name', 'slug', 'plan', 'created_at');
      EXECUTE format('UPDATE %%I.workspaces SET name = ''deleted'', slug = replace($1, ''_'', ''-''), %%s WHERE workspace_id = $1',
        %1$L, chosen) USING wsp;
    END
    $body$ $fn$, current_schema());
  REVOKE ALL ON FUNCTION kelso_clear_workspace(text, bigint) FROM PUBLIC;
  GRANT EXECUTE ON FUNCTION kelso_clear_workspace(text, bigint) TO kelso_app;

  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

ALTER TABLE workspace_removals
  -- From here on the deletion can't be taken back: what is outside the database is being removed.
  ADD COLUMN final_at           timestamptz,
  -- The last checkpoint of the audit log, a signed note, and the public keys it is checked with. With them a log that is kept
  -- longer can be verified without any secret key, and so can an export up to that size. Empty when the log had no entry.
  ADD COLUMN log_checkpoint     text,
  ADD COLUMN log_keys           jsonb,
  ADD COLUMN log_kept_at        timestamptz,
  ADD CHECK (outside_at IS NULL OR final_at IS NOT NULL),
  ADD CHECK ((log_kept_at IS NULL) = (log_checkpoint IS NULL) AND (log_kept_at IS NULL) = (log_keys IS NULL)),
  ADD CHECK (keys_destroyed_at IS NULL OR log_kept_at IS NOT NULL);

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  -- As before, and no longer once the deletion is final. That is decided in the update itself, which waits for a step being
  -- recorded at the same time and then sees it: exactly one of the two wins.
  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION kelso_removal_undo(wsp text, gen bigint) RETURNS void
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
      UPDATE %1$I.workspace_removals x SET state = 'open', generation = gen
      WHERE x.workspace_id = wsp AND x.state = 'closed' AND x.generation < gen AND x.final_at IS NULL;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'the workspace can''t be restored' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
    END
    $body$ $fn$, sch, current_setting('kelso.migrate_main_schema'));

  -- kelso_removal_note writes down that a step is done, with the database's time, once, and none before the one it needs. It
  -- answers whether it was this call that did, so that what belongs to a step happens once too. detail is what the record
  -- keeps of the log: "checkpoint" and "keys". A managed workspace becomes "deleted" with its rows, and nothing is kept of the
  -- app's name for it, not even a hash: that may stand for a person. It locks nothing but the
  -- record's row and the managed workspace's.
  EXECUTE format('DROP FUNCTION %I.kelso_removal_note(text, bigint, text)', sch);
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_note(wsp text, gen bigint, step text, detail jsonb) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      at timestamptz := clock_timestamp();
      f %1$I.workspace_removals;
      ok boolean;
      done boolean;
      m %1$I.managed_workspaces;
    BEGIN
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.generation = gen FOR UPDATE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'there is no deletion at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      CASE step
      WHEN 'credentials_destroyed' THEN
        done := f.credentials_destroyed_at IS NOT NULL;
        ok := f.state = 'closed';
      WHEN 'final' THEN
        done := f.final_at IS NOT NULL;
        ok := f.state = 'closed' AND f.rows_after <= at;
      WHEN 'outside' THEN
        done := f.outside_at IS NOT NULL;
        ok := f.state = 'closed' AND f.final_at IS NOT NULL;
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
          AND NOT EXISTS (SELECT 1 FROM %1$I.memberships s WHERE s.workspace_id = wsp)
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
        credentials_destroyed_at = CASE step WHEN 'credentials_destroyed' THEN at ELSE x.credentials_destroyed_at END,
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
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_removal_note(text, bigint, text, jsonb) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_note(text, bigint, text, jsonb) TO %1$I', sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
