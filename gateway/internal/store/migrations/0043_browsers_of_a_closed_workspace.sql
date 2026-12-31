-- +goose Up
-- Browsers at a provider when their workspace is deleted (11 Deletion and crypto-shredding). A closed workspace starts none,
-- also not for a session that was queued before. The seal waits until none runs or may still run: afterwards nothing here
-- could end one.

-- Who said that the browser is gone when the provider didn't. It keeps nobody else's browser from starting after that.
ALTER TABLE browser_runs ADD COLUMN gone_by text CHECK (gone_by <> '');
-- The provider's profile that the browser was listed with, if it isn't the one it was started in: it may write either.
ALTER TABLE browser_runs ADD COLUMN listed_as text;

-- Whether a browser runs or may still come. A profile that was freed by itself had its time. One that a person freed early can
-- still get its browser, for as long as an unclear start counts (38 Starting without an answer).
CREATE FUNCTION kelso_browser_open(state text, freed_by text, gone_by text, limit_s integer, sent_at timestamptz, at timestamptz)
  RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
  RETURN state IN ('sending', 'unclear', 'running', 'ending') OR (state = 'freed' AND freed_by IS NOT NULL AND gone_by IS NULL
    AND (limit_s IS NULL OR sent_at + make_interval(secs => limit_s) + interval '1 hour' > at));
-- Whether the credential of a provider's connection is still needed, to find and end browsers and to see their profiles saved.
CREATE FUNCTION kelso_browsers_left(workspace text, provider text, at timestamptz) RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
  RETURN EXISTS (SELECT 1 FROM browser_runs r WHERE r.workspace_id = workspace AND r.provider_id = provider
    AND (r.state = 'ended' OR kelso_browser_open(r.state, r.freed_by, r.gone_by, r.limit_s, r.sent_at, at)));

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

  -- A trigger of its own and not a part of kelso_seal, so that no migration has to replace that function.
  EXECUTE format($fn$
    CREATE FUNCTION kelso_seal_browsers() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      run text;
    BEGIN
      SELECT min(r.id) INTO run FROM %1$I.browser_runs r WHERE r.workspace_id = NEW.workspace_id
        AND %1$I.kelso_browser_open(r.state, r.freed_by, r.gone_by, r.limit_s, r.sent_at, clock_timestamp());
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
