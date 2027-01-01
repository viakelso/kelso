-- +goose Up
-- Browser profiles on kelso's own workers whose browser nobody can tell to be gone (38 Ending). The end of a lease ends access.
-- Only the worker's word frees the profile.

-- uncertain_since is since when nobody can tell whether a browser of the profile runs on its worker; null while that is known,
-- and at a provider, where browser_runs says so. Nobody gets the profile while it is set.
ALTER TABLE browser_profiles ADD COLUMN uncertain_since timestamptz;

-- As kelso_seal_browsers, for the workers. One that is gone never gives its word: somebody has said that it doesn't come back.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_seal_browser_profiles() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
    DECLARE
      profile text;
    BEGIN
      SELECT min(p.connection_id) INTO profile FROM %1$I.browser_profiles p
        JOIN %1$I.connections c ON c.workspace_id = p.workspace_id AND c.id = p.connection_id
        JOIN %1$I.browser_hosts h ON h.workspace_id = c.workspace_id AND h.id = c.browser_host_id
        WHERE p.workspace_id = NEW.workspace_id AND (p.session_id IS NOT NULL OR p.uncertain_since IS NOT NULL) AND h.status <> 'gone';
      IF profile IS NOT NULL THEN
        RAISE EXCEPTION 'the workspace can''t be sealed: the browser profile %% has a browser on its worker, or may have one', profile
          USING ERRCODE = 'object_not_in_prerequisite_state';
      END IF;
      RETURN NEW;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_seal_browser_profiles() FROM PUBLIC;
CREATE TRIGGER kelso_seal_browser_profiles BEFORE UPDATE ON workspace_fences FOR EACH ROW WHEN (NEW.state = 'sealed' AND OLD.state <> 'sealed')
  EXECUTE FUNCTION kelso_seal_browser_profiles();

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
