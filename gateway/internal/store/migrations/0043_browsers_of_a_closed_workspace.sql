-- +goose Up
-- Browsers at a provider when their workspace is deleted (11 Deletion and crypto-shredding). A closed workspace starts none,
-- also not for a session that was queued before. The seal waits until none runs or may still run: afterwards nothing here
-- could end one.

-- gone_by is who said that the browser is gone when the provider didn't, for a workspace that is being deleted. over_at is from when
-- on no browser of the start can run any more, by the provider's own guarantee, null without one. uncertain_since is since when
-- nobody can tell what the browser does.
ALTER TABLE browser_runs
  ADD COLUMN gone_by         text CHECK (gone_by <> ''),
  ADD COLUMN over_at         timestamptz,
  ADD COLUMN uncertain_since timestamptz;
-- For a browser provider: how many browsers its last search listed that kelso can't tell to be its own, or can't end.
ALTER TABLE connections ADD COLUMN browsers_unknown integer NOT NULL DEFAULT 0;

-- Whether a browser keeps its profile from the next one: it has the profile, or it turned up beside the one that has it and hasn't
-- ended. Not once a person has freed the profile.
CREATE FUNCTION kelso_browser_keeps(holds boolean, state text, freed_by text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE
  RETURN holds OR (state IN ('ending', 'ended') AND freed_by IS NULL);
-- Whether a browser runs or may still come. A start that was freed by itself is over. One that a person freed counts until the
-- provider guarantees that, or else until somebody says that it is gone.
CREATE FUNCTION kelso_browser_open(state text, freed_by text, gone_by text, over_at timestamptz, at timestamptz)
  RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
  RETURN gone_by IS NULL AND (state IN ('sending', 'unclear', 'running', 'ending')
    OR (state = 'freed' AND freed_by IS NOT NULL AND coalesce(over_at > at, true)));
-- Whether the credential of a provider's connection is still needed, to find and end browsers and to see their profiles saved.
-- A known browser needs it until its end and saving are settled, also after a person freed its profile. A start whose browser
-- nobody ever saw, and whose profile a person freed, only for as long as the provider guarantees that it is over, or a removed
-- connection would keep its credential for good.
CREATE FUNCTION kelso_browsers_left(workspace text, provider text, at timestamptz) RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
  RETURN EXISTS (SELECT 1 FROM browser_runs r WHERE r.workspace_id = workspace AND r.provider_id = provider
    AND (r.state = 'ended' OR kelso_browser_open(r.state, r.freed_by, r.gone_by, r.over_at, at))
    AND (r.state <> 'freed' OR r.over_at > at));

-- As in 0037, but a person can also free a profile whose browser is known and never confirmed to have ended or saved.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_browser_run() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.sent_at <> OLD.sent_at OR (OLD.external_id IS NOT NULL AND NEW.external_id IS DISTINCT FROM OLD.external_id)
     OR NEW.over_at IS DISTINCT FROM OLD.over_at
     OR (NEW.holds AND NOT OLD.holds)
     OR (OLD.holds AND NOT NEW.holds AND NEW.state NOT IN ('refused', 'saved', 'freed')
         AND NOT (NEW.state IN ('ending', 'ended') AND NEW.freed_by IS NOT NULL))
     OR (OLD.connection_id IS NOT NULL AND NEW.connection_id IS DISTINCT FROM OLD.connection_id)
     OR (NEW.state <> OLD.state AND NOT CASE OLD.state
           WHEN 'sending' THEN NEW.state IN ('unclear', 'refused', 'running', 'ending')
           WHEN 'unclear' THEN NEW.state IN ('refused', 'running', 'ending', 'freed')
           WHEN 'running' THEN NEW.state IN ('ending', 'ended')
           WHEN 'ending'  THEN NEW.state = 'ended'
           WHEN 'ended'   THEN NEW.state IN ('saved', 'ending')
           WHEN 'saved'   THEN NEW.state = 'ending'
           WHEN 'freed'   THEN NEW.state = 'ending'
           ELSE false END) THEN
    RAISE EXCEPTION 'a browser run can''t go back' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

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
        AND %1$I.kelso_browser_open(r.state, r.freed_by, r.gone_by, r.over_at, clock_timestamp());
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
