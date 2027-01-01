-- +goose Up
-- A service question is a human decision about one exact, interrupted call. The normal approval supplies its inbox,
-- eligibility and decision record. Private words, operation journals, selections and results use the workspace data key.
CREATE TABLE service_question_calls (
  workspace_id text NOT NULL,
  call_id text NOT NULL,
  connection_id text NOT NULL,
  requester_leaf text NOT NULL,
  requester_app text NOT NULL DEFAULT '',
  original_approval text,
  active_approval text NOT NULL,
  executor text,
  status text NOT NULL CHECK (status IN ('pending', 'executing', 'completed', 'refused', 'unknown')),
  version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
  payload_enc bytea NOT NULL,
  payload_wdek bytea NOT NULL,
  payload_kref text NOT NULL,
  created_at timestamptz NOT NULL,
  ended_at timestamptz,
  result_code text,
  result_summary text,
  drop_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, call_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, original_approval) REFERENCES approvals (workspace_id, id),
  FOREIGN KEY (workspace_id, active_approval) REFERENCES approvals (workspace_id, id)
);
SELECT kelso_workspace_table('service_question_calls');
CREATE INDEX service_question_calls_expiry ON service_question_calls (workspace_id, drop_at, call_id);

CREATE TABLE service_questions (
  workspace_id text NOT NULL,
  approval_id text NOT NULL,
  call_id text NOT NULL,
  broker_id text NOT NULL,
  connection_id text NOT NULL,
  continuation text NOT NULL,
  question_digest bytea NOT NULL CHECK (octet_length(question_digest) = 32),
  decision_nonce bytea,
  question_enc bytea NOT NULL,
  question_wdek bytea NOT NULL,
  question_kref text NOT NULL,
  deadline timestamptz NOT NULL,
  drop_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, approval_id),
  UNIQUE (workspace_id, broker_id, connection_id, continuation),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES approvals (workspace_id, id),
  FOREIGN KEY (workspace_id, call_id) REFERENCES service_question_calls (workspace_id, call_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
SELECT kelso_workspace_table('service_questions');
CREATE INDEX service_questions_expiry ON service_questions (workspace_id, drop_at, approval_id);

-- A choice belongs to the exact statement nonce, not to a mutable selection shared by browser tabs. No text or wire
-- value is logged in the row; its digest and original ordinal are the decision's public binding.
CREATE TABLE service_question_answers (
  workspace_id text NOT NULL,
  approval_id text NOT NULL,
  nonce bytea NOT NULL,
  answer_digest bytea NOT NULL CHECK (octet_length(answer_digest) = 32),
  answer_enc bytea NOT NULL,
  answer_wdek bytea NOT NULL,
  answer_kref text NOT NULL,
  created_at timestamptz NOT NULL,
  drop_at timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, approval_id, nonce),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES service_questions (workspace_id, approval_id),
  FOREIGN KEY (workspace_id, approval_id, nonce) REFERENCES approval_statements (workspace_id, approval_id, nonce)
);
SELECT kelso_workspace_table('service_question_answers');
CREATE INDEX service_question_answers_expiry ON service_question_answers (workspace_id, drop_at, approval_id);

-- Service work participates in the existing cross-workspace recovery search. It returns only workspace and
-- executor identifiers under each workspace's row-level policy, with no second polling request.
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
   WHERE c.workspace_id = w AND (c.status = 'executing' OR c.status = 'pending' AND a.status IN ('approved', 'denied', 'expired', 'cancelled', 'failed'));
 END LOOP;
 PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd
