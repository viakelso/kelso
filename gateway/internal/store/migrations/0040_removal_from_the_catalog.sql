-- +goose Up
-- kelso_remove_rows no longer has a list of tables to keep up to date (11 Deletion and crypto-shredding). It takes the tables
-- that carry the fence, which kelso_workspace_table gives to every new one, and finds references of a table to itself in the
-- catalog. So a later migration never replaces it: two that did would leave different lists behind, depending on which
-- one an install got first.
--
-- A table with the fence whose rows must outlive the workspace says so in its own migration, with the reason:
--   COMMENT ON TRIGGER kelso_fence ON <table> IS 'stays: <reason>';
-- One whose rows belong to the audit log, and must not go before it, says 'waits for the log: <reason>' in the same way.
--
-- The function acts as the tables' owner, and a delete runs the triggers of the table. So it takes only tables of that owner:
-- where the gateway's login may create tables in the schema, one of its own would run its code with the owner's rights.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE OR REPLACE FUNCTION kelso_remove_rows(wsp text, gen bigint, tbl text, lim integer) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      f %1$I.workspace_fences;
      rel oid;
      divided boolean;
      note text;
      unnamed text;
      remain boolean;
      n bigint;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR lim IS NULL OR lim NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'kelso_remove_rows: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      -- One removal after the other: one that waited for another's rows would find them gone, and take that for no progress.
      PERFORM pg_advisory_xact_lock(hashtextextended('kelso_remove_rows:' || wsp, 0));
      SELECT * INTO f FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp;
      IF f.state IS DISTINCT FROM 'sealed' OR f.generation <> gen THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      SELECT c.oid, obj_description(g.oid, 'pg_trigger'),
        c.relkind = 'p' OR EXISTS (SELECT 1 FROM pg_inherits h WHERE c.oid IN (h.inhrelid, h.inhparent)) INTO rel, note, divided
      FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace JOIN pg_trigger g ON g.tgrelid = c.oid AND g.tgname = 'kelso_fence'
      WHERE s.nspname = %1$L AND c.relname = tbl AND pg_get_userbyid(c.relowner) = current_user;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'kelso_remove_rows: not a table of a workspace' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      IF divided THEN  -- a ctid names a row only within one table
        RAISE EXCEPTION 'kelso_remove_rows: %% is partitioned or inherits', tbl USING ERRCODE = 'feature_not_supported';
      END IF;
      IF note LIKE 'stays:%%' THEN
        RAISE EXCEPTION 'the rows of %% stay when a workspace is deleted (%%)', tbl, note USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      -- The audit log and the workspace's own row, to which the log refers.
      IF (tbl IN ('audit_cosignatures', 'audit_checkpoints', 'audit_tree_hashes', 'audit_entries', 'audit_heads',
          'audit_outbox_delivered', 'workspaces') OR note LIKE 'waits for the log:%%') AND f.log_after > clock_timestamp() THEN
        RAISE EXCEPTION 'the audit log stays until %%', f.log_after USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      IF tbl IN ('workspace_keys', 'workspace_key_material') AND (
          EXISTS (SELECT 1 FROM %1$I.workspace_keys x WHERE x.workspace_id = wsp AND x.status <> 'destroyed')
          OR EXISTS (SELECT 1 FROM %1$I.workspace_key_material x WHERE x.workspace_id = wsp AND x.state <> 'destroyed')) THEN
        RAISE EXCEPTION 'the workspace''s keys aren''t destroyed' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      -- In a table that refers to itself, a row that another one names goes after that one: a batch could hold it alone.
      SELECT string_agg(format(' AND NOT EXISTS (SELECT 1 FROM %%I.%%I c WHERE c.ctid <> t.ctid AND %%s)', %1$L, tbl, (
          SELECT string_agg(format('c.%%I = t.%%I', a.attname, b.attname), ' AND ' ORDER BY x.i)
          FROM unnest(k.conkey, k.confkey) WITH ORDINALITY x (ca, pa, i)
            JOIN pg_attribute a ON a.attrelid = rel AND a.attnum = x.ca
            JOIN pg_attribute b ON b.attrelid = rel AND b.attnum = x.pa)), '' ORDER BY k.oid) INTO unnamed
      FROM pg_constraint k WHERE k.contype = 'f' AND k.conrelid = rel AND k.confrelid = rel;
      EXECUTE format('DELETE FROM %%1$I.%%2$I d WHERE d.workspace_id = $1 AND d.ctid = ANY (ARRAY(
          SELECT t.ctid FROM %%1$I.%%2$I t WHERE t.workspace_id = $1%%3$s LIMIT $2))', %1$L, tbl, coalesce(unnamed, '')) USING wsp, lim;
      GET DIAGNOSTICS n = ROW_COUNT;
      -- 0 tells the caller that the table is empty.
      IF n = 0 THEN
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %%I.%%I t WHERE t.workspace_id = $1)', %1$L, tbl) INTO remain USING wsp;
        IF remain THEN
          RAISE EXCEPTION 'rows of %% remain and none can go first: they refer to each other in a circle', tbl
            USING ERRCODE = 'object_not_in_prerequisite_state';
        END IF;
      END IF;
      RETURN n;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
