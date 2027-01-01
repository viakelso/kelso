-- +goose Up
-- Service-level guidance outlives the workspace, without account names or connection ids.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

ALTER TABLE workspace_removals ADD COLUMN service_access jsonb CHECK (jsonb_typeof(service_access) = 'array');

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_services(wsp text, gen bigint, items jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF jsonb_typeof(items) IS DISTINCT FROM 'array' OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(items) e WHERE CASE WHEN jsonb_typeof(e) <> 'object' THEN true ELSE
          e - 'service' - 'not_ended' - 'page' - 'instructions' <> '{}'
          OR jsonb_typeof(e -> 'service') IS DISTINCT FROM 'string'
          OR coalesce(e ->> 'service', '') !~ '^[a-z][a-z0-9_-]*$'
          OR jsonb_typeof(e -> 'not_ended') IS DISTINCT FROM 'number'
          OR coalesce(e ->> 'not_ended', '') !~ '^[1-9][0-9]*$'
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
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
