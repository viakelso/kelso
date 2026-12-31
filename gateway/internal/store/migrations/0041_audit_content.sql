-- +goose Up
-- The second part of an audit entry (12 The entry): body holds what stays and commits to content with a salt of its own.
-- Both are NULL for an entry from before the split, which is one body, and once the body is pruned or erased.
ALTER TABLE audit_entries ADD COLUMN content bytea, ADD COLUMN content_salt bytea;
-- NOT VALID: no row has a content yet, and the check of a large log would hold up every call.
ALTER TABLE audit_entries ADD CONSTRAINT audit_entries_content
  CHECK ((content IS NULL) = (content_salt IS NULL)) NOT VALID;

-- As before, and a content never changes and never outlives the body.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_audit_entry_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
    RAISE EXCEPTION 'audit entry %: its content is immutable', OLD.id USING ERRCODE = 'check_violation';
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

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
