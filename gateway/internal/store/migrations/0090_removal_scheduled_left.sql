-- +goose Up
-- The scheduled items that a deletion couldn't end at their services, in its record, for the app that manages the workspace
-- (docs/design/37-managed-workspaces.md): the workspace and its own log are gone by the time that they go out.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- How many, and the first 100 of them with their connection and time: [{"connection": "con_…", "acts_at": "…"}]. NULL: none.
ALTER TABLE workspace_removals
  ADD COLUMN scheduled_left  integer CHECK (scheduled_left > 0),
  ADD COLUMN scheduled_items jsonb CHECK (jsonb_typeof(scheduled_items) = 'array' AND jsonb_array_length(scheduled_items) BETWEEN 1 AND 100),
  ADD CHECK ((scheduled_left IS NULL) = (scheduled_items IS NULL));

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  -- Written before the step "drafts" and in its transaction. Once that step is done nothing changes any more. The record outlives
  -- the workspace, so it takes nothing of an item but these two.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_scheduled(wsp text, gen bigint, n integer, items jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF jsonb_typeof(items) IS DISTINCT FROM 'array' OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(items) e WHERE CASE WHEN jsonb_typeof(e) <> 'object' THEN true ELSE
          e - 'connection' - 'acts_at' <> '{}' OR jsonb_typeof(e -> 'connection') IS DISTINCT FROM 'string'
          OR coalesce(jsonb_typeof(e -> 'acts_at'), 'null') NOT IN ('string', 'null')
          OR e ->> 'acts_at' !~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$' END) THEN
        RAISE EXCEPTION 'kelso_removal_scheduled: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      UPDATE %1$I.workspace_removals x SET scheduled_left = n, scheduled_items = items
      WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'closed' AND x.drafts_in IS DISTINCT FROM gen;
    END
    $body$ $fn$, sch);
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_removal_scheduled(text, bigint, integer, jsonb) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_scheduled(text, bigint, integer, jsonb) TO %1$I', sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
