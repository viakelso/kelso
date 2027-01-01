-- +goose Up
-- The owner runs this recovery offline. Runtime roles may read the cutoff but cannot move it or the history.
CREATE FUNCTION kelso_restored_at() RETURNS timestamptz LANGUAGE sql STABLE AS 'SELECT ''epoch''::timestamptz';
REVOKE ALL ON FUNCTION kelso_restored_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_restored_at() TO kelso_app;

-- +goose StatementBegin
DO $$
DECLARE
  main text := current_schema();
  idn text := current_schema() || '_identity';
BEGIN
  EXECUTE format('CREATE FUNCTION %I.kelso_restored_at() RETURNS timestamptz LANGUAGE sql STABLE AS %L', idn, 'SELECT ''epoch''::timestamptz');
  EXECUTE format('REVOKE ALL ON FUNCTION %I.kelso_restored_at() FROM PUBLIC', idn);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_restored_at() TO %1$I', idn);
  EXECUTE format($fn$
    CREATE FUNCTION kelso_restore_lock() RETURNS void
    LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
      SELECT pg_advisory_xact_lock(hashtextextended(%L, 0))
    $body$ $fn$, 'kelso_restore:' || main);
  REVOKE ALL ON FUNCTION kelso_restore_lock() FROM PUBLIC;
  EXECUTE format($fn$
    CREATE FUNCTION kelso_restore_managed(home text, history text, at timestamptz, earlier_time_was_wrong boolean)
    RETURNS TABLE (families bigint, approvals bigint, apps bigint, recorded_at timestamptz, applied boolean)
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      workspaces text[];
      wsp text;
      app record;
      changed bigint;
    BEGIN
      IF home IS NULL OR home NOT LIKE 'wsp\_%%' OR history IS NULL OR history !~ '^hst_[a-z2-7]{26}$' OR at IS NULL OR at <= 'epoch'::timestamptz THEN
        RAISE EXCEPTION 'kelso_restore_managed: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM %1$I.kelso_restore_lock();
      families := 0; approvals := 0; apps := 0; applied := false;
      recorded_at := greatest(%1$I.kelso_restored_at(), %2$I.kelso_restored_at());
      IF at < recorded_at AND NOT coalesce(earlier_time_was_wrong, false) THEN
        RETURN NEXT;
        RETURN;
      END IF;
      PERFORM set_config('kelso.workspace', home, true);
      IF NOT EXISTS (SELECT 1 FROM %1$I.workspaces w WHERE w.workspace_id=home) THEN
        RAISE EXCEPTION 'the home workspace is not in this installation' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      -- Only the owner can cross the two schemas. The table lock hides this temporary lifting of FORCE from runtime
      -- readers; each workspace's data below is still read and written under its forced policy.
      ALTER TABLE %1$I.workspace_manager NO FORCE ROW LEVEL SECURITY;
      SELECT array_agg(DISTINCT x.workspace_id) INTO workspaces FROM (
        SELECT workspace_id FROM %1$I.workspace_manager
        UNION SELECT workspace_id FROM %2$I.managed_workspaces
      ) x WHERE x.workspace_id <> home;
      ALTER TABLE %1$I.workspace_manager FORCE ROW LEVEL SECURITY;
      FOREACH wsp IN ARRAY coalesce(workspaces, ARRAY[]::text[]) LOOP
        PERFORM set_config('kelso.workspace', wsp, true);
        IF EXISTS (SELECT 1 FROM %1$I.workspace_fences f WHERE f.workspace_id=wsp AND f.state='sealed') THEN
          CONTINUE;
        END IF;
        UPDATE %1$I.token_families SET revoked_at=at, revoked_reason='restored'
          WHERE workspace_id=wsp AND revoked_at IS NULL;
        GET DIAGNOSTICS changed = ROW_COUNT;
        families := families + changed;
        UPDATE %1$I.approvals SET status=CASE WHEN status='executing' THEN 'unknown' ELSE 'cancelled' END,
          input_enc=NULL, input_wdek=NULL, input_kref=NULL, result_code='app_stopped',
          decided_at=CASE WHEN status IN ('pending','approved') THEN at ELSE decided_at END,
          executed_at=CASE WHEN status='executing' THEN at ELSE executed_at END
          WHERE workspace_id=wsp AND status IN ('pending','approved','executing');
        GET DIAGNOSTICS changed = ROW_COUNT;
        approvals := approvals + changed;
      END LOOP;
      FOR app IN UPDATE %2$I.managing_apps SET status='stopped', stops=stops+1, changed_at=at
        WHERE status='active' RETURNING id, stops LOOP
        INSERT INTO %2$I.audit_outbox (workspace_id, entry, created_at)
          VALUES (home, jsonb_build_object('workspace',home,'kind','admin','event','managing_app.stopped','time',at,
            'fields',jsonb_build_object('app',app.id,'stop',app.stops,'via','host','reason','restored')), at);
        apps := apps + 1;
      END LOOP;
      -- Both histories become visible with the reset, in this one owner transaction. A killed command rolls it all back.
      EXECUTE format('CREATE OR REPLACE FUNCTION %1$I.kelso_history() RETURNS text LANGUAGE sql STABLE AS %%L', format('SELECT %%L::text',history));
      EXECUTE format('CREATE OR REPLACE FUNCTION %2$I.kelso_history() RETURNS text LANGUAGE sql STABLE AS %%L', format('SELECT %%L::text',history));
      EXECUTE format('CREATE OR REPLACE FUNCTION %1$I.kelso_restored_at() RETURNS timestamptz LANGUAGE sql STABLE AS %%L', format('SELECT %%L::timestamptz',at));
      EXECUTE format('CREATE OR REPLACE FUNCTION %2$I.kelso_restored_at() RETURNS timestamptz LANGUAGE sql STABLE AS %%L', format('SELECT %%L::timestamptz',at));
      applied := true;
      RETURN NEXT;
    END
    $body$ $fn$, main, idn);
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_restore_managed(text, text, timestamptz, boolean) FROM PUBLIC;

-- +goose Down
SELECT 1;
