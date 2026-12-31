-- +goose Up
-- Browsers at a provider when their workspace is deleted (11 Deletion and crypto-shredding). A closed workspace starts none,
-- also not for a session that was queued before. The seal waits until none runs or may still run: afterwards nothing here
-- could end one.

-- Who said that the browser is gone when the provider didn't, for a workspace that is being deleted.
ALTER TABLE browser_runs ADD COLUMN gone_by text CHECK (gone_by <> '');

-- +goose StatementBegin
DO $$
BEGIN
  -- Only a start is refused. A browser that is found, or that a restore has to reckon with, is still recorded, so that it is ended.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_fence_browser() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      IF EXISTS (SELECT 1 FROM %1$I.workspace_fences f WHERE f.workspace_id = NEW.workspace_id AND f.state <> 'open') THEN
        RAISE EXCEPTION 'the workspace is being deleted' USING ERRCODE = 'KW001', TABLE = TG_TABLE_NAME;
      END IF;
      RETURN NEW;
    END
    $body$ $fn$, current_schema());

  -- A trigger of its own and not a part of kelso_seal, so that no migration has to replace that function. A profile that was
  -- freed by itself had its time. One that a person freed early can still get its browser, for as long as an unclear start
  -- counts (38 Starting without an answer).
  EXECUTE format($fn$
    CREATE FUNCTION kelso_seal_browsers() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      run text;
    BEGIN
      SELECT min(r.id) INTO run FROM %1$I.browser_runs r WHERE r.workspace_id = NEW.workspace_id AND r.gone_by IS NULL
        AND (r.state IN ('sending', 'unclear', 'running', 'ending') OR (r.state = 'freed' AND r.freed_by IS NOT NULL
          AND (r.limit_s IS NULL OR r.sent_at + make_interval(secs => r.limit_s) + interval '1 hour' > clock_timestamp())));
      IF run IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be sealed: the browser %% runs or may still run', run
          USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      RETURN NEW;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_fence_browser(), kelso_seal_browsers() FROM PUBLIC;
CREATE TRIGGER kelso_fence_browser BEFORE INSERT ON browser_runs FOR EACH ROW WHEN (NEW.state = 'sending')
  EXECUTE FUNCTION kelso_fence_browser();
CREATE TRIGGER kelso_seal_browsers BEFORE UPDATE ON workspace_fences FOR EACH ROW WHEN (NEW.state = 'sealed' AND OLD.state <> 'sealed')
  EXECUTE FUNCTION kelso_seal_browsers();

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
