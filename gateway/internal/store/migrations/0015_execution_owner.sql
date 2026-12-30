-- +goose Up
-- executor is the gateway process that took the approval to execute it (08 rule 1), by its lease in gateway_leases. An
-- execution whose executor holds no lease any more is over and becomes unknown. NULL: taken before there were leases.
ALTER TABLE approvals ADD COLUMN executor text;

-- kelso_open_executions returns who executes approvals in the named workspaces, and kelso_notify_work those of them where
-- a notification is due: an approval waits that a user wasn't told of (every message that failed or was never begun, and
-- new settings, leave it so), one the user was told of no longer waits, or a reminder's time has come. Whether the user
-- may decide it is left to the dispatch. Both are asked for all workspaces at once every few seconds, for what another
-- process left. They run with the caller's rights and leave kelso.workspace as it was, like kelso_audit_work.
-- +goose StatementBegin
CREATE FUNCTION kelso_open_executions(workspaces text[]) RETURNS TABLE (workspace text, executor text)
LANGUAGE plpgsql AS $$
DECLARE
  w      text;
  before text := coalesce(current_setting('kelso.workspace', true), '');
BEGIN
  FOREACH w IN ARRAY workspaces LOOP
    PERFORM set_config('kelso.workspace', w, true);
    RETURN QUERY SELECT DISTINCT a.workspace_id, a.executor FROM approvals a
                 WHERE a.workspace_id = w AND a.status = 'executing';
  END LOOP;
  PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION kelso_notify_work(workspaces text[], at timestamptz) RETURNS SETOF text
LANGUAGE plpgsql AS $$
DECLARE
  w      text;
  before text := coalesce(current_setting('kelso.workspace', true), '');
BEGIN
  FOREACH w IN ARRAY workspaces LOOP
    PERFORM set_config('kelso.workspace', w, true);
    IF EXISTS (SELECT 1 FROM notify_settings n
               WHERE n.workspace_id = w AND n.enabled AND NOT n.failing
                 AND (n.lease_until IS NULL OR n.lease_until < at) AND (n.retry_at IS NULL OR n.retry_at <= at)
                 AND (n.reminder_due <= at
                   OR EXISTS (SELECT 1 FROM approvals a
                              WHERE a.workspace_id = w AND a.status = 'pending' AND a.expires_at > at
                                AND a.id <> ALL (n.notified_ids))
                   OR EXISTS (SELECT 1 FROM unnest(n.notified_ids) AS told (id)
                              WHERE NOT EXISTS (SELECT 1 FROM approvals a
                                                WHERE a.workspace_id = w AND a.id = told.id AND a.status = 'pending'
                                                  AND a.expires_at > at)))) THEN
      RETURN NEXT w;
    END IF;
  END LOOP;
  PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_open_executions(text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION kelso_notify_work(text[], timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_open_executions(text[]) TO kelso_app;
GRANT EXECUTE ON FUNCTION kelso_notify_work(text[], timestamptz) TO kelso_app;

-- gateway_leases holds the gateway processes that run on this database (16 Background work). Each renews its row, and one
-- whose time is over counts as gone. It is on the identity side because it belongs to no workspace.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd
CREATE TABLE gateway_leases (
  instance text        NOT NULL,
  until    timestamptz NOT NULL,
  PRIMARY KEY (instance)
);
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.gateway_leases FROM PUBLIC', sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.gateway_leases TO %I', sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- kelso_lease_live tells whether executor holds a lease at this moment (clock_timestamp(), not the transaction's start). An
-- approval is claimed only while it does, in the claiming statement itself: before that the gateway may have waited for the
-- row longer than its lease lasts. kelso_app can't read the identity side, so the function runs as the tables' owner and
-- answers this one question. The table is named with its schema and the search path is pinned, as in kelso_root_key_usage.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_lease_live(executor text) RETURNS boolean
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
      SELECT EXISTS (SELECT 1 FROM %I.gateway_leases l WHERE l.instance = executor AND l.until > clock_timestamp())
    $body$ $fn$, current_schema() || '_identity');
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_lease_live(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_lease_live(text) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
