-- +goose Up
-- What beginning a deletion, and restoring the workspace, need beyond 0020 and 0045 (11 Deletion and crypto-shredding).

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- Which generation a step was done for. A later deletion of the same workspace has another one, so nothing is cleared.
ALTER TABLE workspace_removals
  ADD COLUMN operators_in bigint, -- the operator ordered it too, after the app
  ADD COLUMN stopped_in  bigint,  -- tokens, sign-ins and approvals have ended
  ADD COLUMN settled_in  bigint,  -- no call runs any more, or the open ones were named; the connections are stopped
  ADD COLUMN drafts_in   bigint,  -- what kelso kept at services is ended, or given up and named
  ADD COLUMN reopened_in bigint;  -- the workspace side is open again too

-- The state a restore brings back.
ALTER TABLE managed_workspaces ADD COLUMN state_before text CHECK (state_before IN ('creating', 'active'));

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  -- As before, and only while the grace period lasts. That too is decided in the update itself: a restore can wait for the mark
  -- until the time is over.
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
      WHERE x.workspace_id = wsp AND x.state = 'closed' AND x.generation < gen AND x.final_at IS NULL
        AND x.rows_after > clock_timestamp();
      IF NOT FOUND THEN
        RAISE EXCEPTION 'the workspace can''t be restored' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
    END
    $body$ $fn$, sch, current_setting('kelso.migrate_main_schema'));

  -- kelso_removal_step writes down that one of these steps is done, none before the one it needs, and answers whether it was
  -- this call that did. It locks nothing but the record's row.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_removal_step(wsp text, gen bigint, step text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
      ok boolean;
      done boolean;
    BEGIN
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.generation = gen FOR UPDATE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'there is no deletion at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      CASE step
      WHEN 'operators' THEN
        done := f.operators_in = gen;
        ok := f.state = 'closed';
      WHEN 'stopped' THEN
        done := f.stopped_in = gen;
        ok := f.state = 'closed';
      WHEN 'settled' THEN
        done := f.settled_in = gen;
        ok := f.state = 'closed' AND f.stopped_in = gen;
      WHEN 'drafts' THEN
        done := f.drafts_in = gen;
        ok := f.state = 'closed' AND f.settled_in = gen;
      WHEN 'reopened' THEN
        done := f.reopened_in = gen;
        ok := f.state = 'open';
      ELSE
        RAISE EXCEPTION 'kelso_removal_step: no such step' USING ERRCODE = 'invalid_parameter_value';
      END CASE;
      IF done THEN
        RETURN false;
      END IF;
      IF ok IS NOT TRUE THEN
        RAISE EXCEPTION 'the deletion isn''t there yet: %%', step USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_removals x SET
        operators_in = CASE step WHEN 'operators' THEN gen ELSE x.operators_in END,
        stopped_in  = CASE step WHEN 'stopped' THEN gen ELSE x.stopped_in END,
        settled_in  = CASE step WHEN 'settled' THEN gen ELSE x.settled_in END,
        drafts_in   = CASE step WHEN 'drafts' THEN gen ELSE x.drafts_in END,
        reopened_in = CASE step WHEN 'reopened' THEN gen ELSE x.reopened_in END
      WHERE x.workspace_id = wsp;
      RETURN true;
    END
    $body$ $fn$, sch);
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_removal_step(text, bigint, text) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_step(text, bigint, text) TO %1$I', sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
