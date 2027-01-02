-- +goose Up
-- A live question can end as unknown before anybody answers it. Its call is still to be ended, so the recovery search
-- must find it; the function is otherwise that of 0095.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_open_executions(workspaces text[]) RETURNS TABLE (workspace text, executor text)
LANGUAGE plpgsql AS $$
DECLARE
 w text;
 before text := coalesce(current_setting('kelso.workspace', true), '');
BEGIN
 FOREACH w IN ARRAY workspaces LOOP
  PERFORM set_config('kelso.workspace', w, true);
  RETURN QUERY SELECT DISTINCT a.workspace_id, a.executor FROM approvals a
   WHERE a.workspace_id = w AND a.status = 'executing'
   UNION
   SELECT c.workspace_id, CASE WHEN c.status = 'pending' THEN NULL::text ELSE c.executor END
   FROM service_question_calls c JOIN approvals a ON a.workspace_id = c.workspace_id AND a.id = c.active_approval
   WHERE c.workspace_id = w AND (c.status = 'executing' OR c.status = 'pending' AND a.status IN ('approved', 'denied', 'expired', 'cancelled', 'failed', 'unknown'));
 END LOOP;
 PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
