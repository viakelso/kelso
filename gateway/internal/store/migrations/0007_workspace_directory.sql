-- +goose Up
-- kelso_audit_work returns those of the named workspaces whose audit log has work: entries without a number, or numbered
-- ones that no checkpoint covers, the last one being from signed_before or earlier, or missing (12 Write path). The gateway
-- asks for all its workspaces at once every few seconds, for what another process left: it wrote entries, or it ended
-- before the wake-up or the checkpoint it had in mind. It runs with the caller's rights, so row-level security holds: it
-- looks into one workspace after another and answers with ids only. At its end it puts kelso.workspace back; if it fails,
-- the rollback of the transaction or savepoint does, since the value is set for the transaction only.
-- +goose StatementBegin
CREATE FUNCTION kelso_audit_work(workspaces text[], signed_before timestamptz) RETURNS SETOF text
LANGUAGE plpgsql AS $$
DECLARE
  w      text;
  before text := coalesce(current_setting('kelso.workspace', true), '');
BEGIN
  FOREACH w IN ARRAY workspaces LOOP
    PERFORM set_config('kelso.workspace', w, true);
    IF EXISTS (SELECT 1 FROM audit_entries e WHERE e.workspace_id = w AND e.seq IS NULL)
       OR EXISTS (SELECT 1 FROM audit_heads h
                  LEFT JOIN LATERAL (SELECT c.tree_size, c.created_at FROM audit_checkpoints c
                                     WHERE c.workspace_id = w ORDER BY c.tree_size DESC LIMIT 1) l ON true
                  WHERE h.workspace_id = w AND h.tree_size > coalesce(l.tree_size, 0)
                    AND (l.created_at IS NULL OR l.created_at <= signed_before)) THEN
      RETURN NEXT w;
    END IF;
  END LOOP;
  PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_audit_work(text[], timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_audit_work(text[], timestamptz) TO kelso_app;

-- workspace_directory lists the workspaces of this install (29 The identity schema): kelso_app can't list them, and the
-- background work has to know them all. A row is written before its workspace and removed after everything else of it,
-- so a workspace is never without one. A row alone proves nothing: its workspace may never have been made.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd
CREATE TABLE workspace_directory (
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id)
);
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_schema();
BEGIN
  EXECUTE format('REVOKE ALL ON %I.workspace_directory FROM PUBLIC', sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I.workspace_directory TO %I', sch, sch);
  -- The workspaces there are already. Row-level security is forced on their owner too, who runs this and may lift it for
  -- the statement; the transaction holds the table's lock meanwhile.
  EXECUTE format('ALTER TABLE %I.workspaces NO FORCE ROW LEVEL SECURITY', current_setting('kelso.migrate_main_schema'));
  EXECUTE format('INSERT INTO workspace_directory (workspace_id, created_at) SELECT workspace_id, created_at FROM %I.workspaces',
    current_setting('kelso.migrate_main_schema'));
  EXECUTE format('ALTER TABLE %I.workspaces FORCE ROW LEVEL SECURITY', current_setting('kelso.migrate_main_schema'));
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
