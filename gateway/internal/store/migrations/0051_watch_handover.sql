-- +goose Up
-- subscriptions.read_by: the token family that read the subscription last. When the access of a watch on it ends, that one's
-- takes the watch over (05 The live check). NULL until somebody reads it.
ALTER TABLE subscriptions ADD COLUMN read_by text;
-- Who read it until now isn't known: of the accesses that may, the one used last. An agent's own is under its id, an app's under
-- the app's, any other under its client's.
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
ALTER TABLE workspaces NO FORCE ROW LEVEL SECURITY;
ALTER TABLE subscriptions NO FORCE ROW LEVEL SECURITY;
UPDATE subscriptions s SET read_by = (
  SELECT f.id FROM token_families f JOIN workspaces w ON w.workspace_id = f.workspace_id
  WHERE f.workspace_id = s.workspace_id AND f.root_principal_id = s.root_principal_id AND f.parent_family_id IS NULL
    AND s.client = CASE WHEN f.principal_id LIKE 'agt\_%' THEN f.principal_id ELSE coalesce(f.app_id, f.client_id, f.principal_id) END
    AND f.refreshable AND f.revoked_at IS NULL AND kelso_family_end(f, w) > clock_timestamp()
  ORDER BY f.last_used_at DESC NULLS LAST, f.id LIMIT 1);
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;
ALTER TABLE subscriptions FORCE ROW LEVEL SECURITY;

-- event_queue.held: a reader came to the event, and the policy says no for now (23 Who sees what). Reads and acks pass it over;
-- when it may go it gets a new position at the end, since a reader's cursor may be past its old one.
ALTER TABLE event_queue ADD COLUMN held boolean NOT NULL DEFAULT false;
CREATE INDEX event_queue_held ON event_queue (workspace_id, subscription_id, source_id) WHERE held;

-- Whether somebody closed a work session, or one that it went on in: whoever works in it is stopped for good. One that only ran
-- out isn't closed.
CREATE FUNCTION kelso_session_closed(wsp text, session text) RETURNS boolean LANGUAGE sql STABLE AS $$
  WITH RECURSIVE s AS (
    SELECT closed_at, continued_by FROM work_sessions WHERE workspace_id = wsp AND id = session
    UNION ALL
    SELECT w.closed_at, w.continued_by FROM s JOIN work_sessions w ON w.workspace_id = wsp AND w.id = s.continued_by
  )
  SELECT EXISTS (SELECT 1 FROM s WHERE closed_at IS NOT NULL)
$$;
REVOKE ALL ON FUNCTION kelso_session_closed(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_session_closed(text, text) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
