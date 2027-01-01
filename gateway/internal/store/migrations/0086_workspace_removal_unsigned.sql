-- +goose Up
-- A deletion whose audit log can't be signed to its end stops, because afterwards nobody could tell what it said. An operator can
-- decide that it goes on without (docs/design/11-data-model-and-keys.md, Deletion and crypto-shredding).

-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

ALTER TABLE workspace_removals
  -- The deletion, by its generation, that may end without a signed log, since when, by whose word and for what reason, and the
  -- number of the first entry that no checkpoint vouches for any more. A restore voids it: the next deletion has another generation.
  ADD COLUMN unsigned_in bigint,
  ADD COLUMN unsigned_at timestamptz,
  ADD COLUMN unsigned_by text,
  ADD COLUMN unsigned_why text,
  ADD COLUMN unsigned_from bigint CHECK (unsigned_from > 0),
  ADD CHECK (num_nulls(unsigned_in, unsigned_at, unsigned_by, unsigned_why, unsigned_from) IN (0, 5));

-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
  main text := current_setting('kelso.migrate_main_schema');
BEGIN
  -- kelso_removal_unsigned writes the decision down, once for a deletion, and only until the record has what the log is verified
  -- with. It answers whether it was this call that did. Only the identity side can, so the login that writes to the log can't do
  -- without its signature.
  EXECUTE format($fn$
    CREATE FUNCTION %1$I.kelso_removal_unsigned(wsp text, gen bigint, who text, why text, from_seq bigint) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_removals;
    BEGIN
      IF wsp IS NULL OR gen IS NULL OR who IS NULL OR btrim(who) = '' OR length(who) > 200 OR coalesce(why, '') = '' OR from_seq IS NULL OR from_seq < 1 THEN
        RAISE EXCEPTION 'kelso_removal_unsigned: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      SELECT * INTO f FROM %1$I.workspace_removals x WHERE x.workspace_id = wsp AND x.generation = gen FOR UPDATE;
      IF NOT FOUND OR f.state = 'open' OR f.log_kept_at IS NOT NULL THEN
        RAISE EXCEPTION 'there is no deletion at this generation that still needs its log' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      IF f.unsigned_in = gen THEN
        RETURN false;
      END IF;
      UPDATE %1$I.workspace_removals x SET unsigned_in = gen, unsigned_at = clock_timestamp(), unsigned_by = who,
        unsigned_why = why, unsigned_from = from_seq WHERE x.workspace_id = wsp;
      RETURN true;
    END
    $body$ $fn$, sch);
  EXECUTE format('REVOKE ALL ON FUNCTION %1$I.kelso_removal_unsigned(text, bigint, text, text, bigint) FROM PUBLIC', sch);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %1$I.kelso_removal_unsigned(text, bigint, text, text, bigint) TO %1$I', sch);

  -- As before, but a log that isn't signed to its end doesn't hold up the deletion for which that was decided.
  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION %1$I.kelso_seal(wsp text, gen bigint) RETURNS void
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
        WHEN NOT EXISTS (SELECT 1 FROM %2$I.workspace_removals r WHERE r.workspace_id = wsp AND r.unsigned_in = gen) AND (
          EXISTS (SELECT 1 FROM %1$I.audit_entries x WHERE x.workspace_id = wsp AND x.seq IS NULL)
          OR EXISTS (SELECT 1 FROM %1$I.audit_heads h WHERE h.workspace_id = wsp AND h.tree_size > coalesce(
            (SELECT max(c.tree_size) FROM %1$I.audit_checkpoints c WHERE c.workspace_id = wsp), 0))) THEN 'its audit log isn''t signed to the end'
      END;
      IF still IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be sealed: %%', still USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.workspace_fences x SET state = 'sealed', sealed_at = at WHERE x.workspace_id = wsp;
    END
    $body$ $fn$, main, sch);
  PERFORM set_config('search_path', quote_ident(main), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
