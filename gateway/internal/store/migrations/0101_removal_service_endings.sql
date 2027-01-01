-- +goose Up
-- Service outcomes travel with existing store confirmations; only counts survive the seal.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

ALTER TABLE pool_stores ADD COLUMN service_endings jsonb;
ALTER TABLE former_pool_stores ADD COLUMN service_endings jsonb;

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION kelso_removal_services(wsp text, gen bigint, items jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF jsonb_typeof(items) IS DISTINCT FROM 'array' OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(items) e WHERE CASE WHEN jsonb_typeof(e) <> 'object' THEN true ELSE
          e - 'service' - 'not_ended' - 'ended' - 'not_known' - 'page' - 'instructions' <> '{}'
          OR jsonb_typeof(e -> 'service') IS DISTINCT FROM 'string'
          OR length(e ->> 'service') NOT BETWEEN 1 AND 200
          OR jsonb_typeof(e -> 'not_ended') IS DISTINCT FROM 'number'
          OR coalesce(e ->> 'not_ended', '') !~ '^[0-9]+$'
          OR e ? 'ended' AND (jsonb_typeof(e -> 'ended') <> 'number' OR e ->> 'ended' !~ '^[0-9]+$')
          OR e ? 'not_known' AND (jsonb_typeof(e -> 'not_known') <> 'number' OR e ->> 'not_known' !~ '^[0-9]+$')
          OR jsonb_typeof(e -> 'page') IS DISTINCT FROM 'string'
          OR jsonb_typeof(e -> 'instructions') IS DISTINCT FROM 'string'
          OR length(e ->> 'instructions') NOT BETWEEN 1 AND 1024 END) THEN
        RAISE EXCEPTION 'kelso_removal_services: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      -- Called in the outside note's transaction. A returned store resets that step; its next note replaces this snapshot.
      UPDATE %1$I.workspace_removals x SET service_access = items
      WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'closed' AND x.outside_at IS NOT NULL;
    END
    $body$ $fn$, sch);
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_removal_services(text, bigint, jsonb) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_services(text, bigint, jsonb) TO %1$I', sch);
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
        UPDATE %1$I.workspace_removals x SET outside_at = NULL, credentials = NULL, credentials_destroyed_at = NULL, service_access = NULL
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
      -- A settled former store can still be active. Its fence rejects updates once the seal is published, even
      -- when no receipt was kept. Clear under the store locks before sealing, all in this transaction.
      UPDATE %1$I.pool_stores SET service_endings=NULL WHERE workspace_id=wsp;
      UPDATE %1$I.former_pool_stores SET service_endings=NULL WHERE workspace_id=wsp;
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
