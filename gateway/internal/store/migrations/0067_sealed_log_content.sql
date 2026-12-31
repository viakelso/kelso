-- +goose Up
-- Taking single contents out of the audit log of a sealed workspace (11 Deletion and crypto-shredding). Nothing is written to
-- such a log any more, so the record of it is in the home workspace's log.

-- As in 0041, but the content alone may go where kelso_remove_log_content takes it: by the table's owner, in a sealed workspace.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_audit_entry_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  sealed boolean := false;
BEGIN
  IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.commit_hash IS DISTINCT FROM OLD.commit_hash
     OR NEW.leaf_hash IS DISTINCT FROM OLD.leaf_hash OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'audit entry %: identity and commitment are immutable', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.seq IS NOT NULL AND (NEW.seq IS DISTINCT FROM OLD.seq OR NEW.prev_hash IS DISTINCT FROM OLD.prev_hash
     OR NEW.sequenced_at IS DISTINCT FROM OLD.sequenced_at) THEN
    RAISE EXCEPTION 'audit entry %: already sequenced', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.seq IS NULL AND NEW.seq IS NOT NULL AND (NEW.prev_hash IS NULL OR NEW.sequenced_at IS NULL) THEN
    RAISE EXCEPTION 'audit entry %: sequencing sets seq, prev_hash and sequenced_at', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF (OLD.erased_at IS NOT NULL AND (NEW.erased_at IS DISTINCT FROM OLD.erased_at OR NEW.erased_by IS DISTINCT FROM OLD.erased_by
      OR NEW.erase_reason IS DISTINCT FROM OLD.erase_reason))
     OR (OLD.pruned_at IS NOT NULL AND NEW.pruned_at IS DISTINCT FROM OLD.pruned_at) THEN
    RAISE EXCEPTION 'audit entry %: erasure and pruning are final', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.body IS NULL THEN
    NEW.content := NULL;
    NEW.content_salt := NULL;
  ELSIF NEW.content IS DISTINCT FROM OLD.content OR NEW.content_salt IS DISTINCT FROM OLD.content_salt THEN
    IF NEW.content IS NULL AND NEW.content_salt IS NULL
       AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
      EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.workspace_fences f WHERE f.workspace_id = $1 AND f.state = ''sealed'')',
        TG_TABLE_SCHEMA) INTO sealed USING OLD.workspace_id;
    END IF;
    IF NOT sealed THEN
      RAISE EXCEPTION 'audit entry %: its content is immutable', OLD.id USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF NEW.body IS DISTINCT FROM OLD.body OR NEW.entry IS DISTINCT FROM OLD.entry OR NEW.salt IS DISTINCT FROM OLD.salt THEN
    IF NEW.body IS NOT NULL OR NEW.entry IS NOT NULL OR NEW.salt IS NOT NULL OR OLD.seq IS NULL
       OR (NEW.erased_at IS NULL AND NEW.pruned_at IS NULL) THEN
      RAISE EXCEPTION 'audit entry %: a body may only be dropped, whole, by erasure or pruning of a sequenced entry', OLD.id
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF (NEW.erased_at IS NOT NULL OR NEW.pruned_at IS NOT NULL)
     AND (NEW.body IS NOT NULL OR NEW.entry IS NOT NULL OR NEW.salt IS NOT NULL) THEN
    RAISE EXCEPTION 'audit entry %: an erased or pruned entry has no body', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
  -- kelso_remove_log_content takes the contents of the entries with these numbers, with their salts, and returns how many it
  -- took. The caller has recorded the numbers before.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_remove_log_content(wsp text, gen bigint, seqs bigint[]) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      n bigint;
    BEGIN
      IF wsp IS DISTINCT FROM current_setting('kelso.workspace', true) OR gen IS NULL OR coalesce(cardinality(seqs), 0) NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION 'kelso_remove_log_content: bad arguments' USING ERRCODE = 'invalid_parameter_value';
      END IF;
      PERFORM pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || wsp, 0));
      IF NOT EXISTS (SELECT 1 FROM %1$I.workspace_fences x WHERE x.workspace_id = wsp AND x.generation = gen AND x.state = 'sealed') THEN
        RAISE EXCEPTION 'the workspace isn''t sealed at this generation' USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      UPDATE %1$I.audit_entries x SET content = NULL, content_salt = NULL
      WHERE x.workspace_id = wsp AND x.seq = ANY (seqs) AND x.content IS NOT NULL;
      GET DIAGNOSTICS n = ROW_COUNT;
      RETURN n;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_remove_log_content(text, bigint, bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_remove_log_content(text, bigint, bigint[]) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
