-- +goose Up
-- A person's response to a service's own question is an answer, not an approval: it may say no.
ALTER TABLE approval_decisions DROP CONSTRAINT approval_decisions_verdict_check;
ALTER TABLE approval_decisions ADD CONSTRAINT approval_decisions_verdict_check CHECK (verdict IN ('approve', 'answer', 'deny'));

ALTER TABLE approval_decisions NO FORCE ROW LEVEL SECURITY;
ALTER TABLE approvals NO FORCE ROW LEVEL SECURITY;
UPDATE approval_decisions d SET verdict = 'answer' FROM approvals a
 WHERE a.workspace_id = d.workspace_id AND a.id = d.approval_id AND d.verdict = 'approve' AND a.context->'service_question' = 'true'::jsonb;
ALTER TABLE approvals FORCE ROW LEVEL SECURITY;
ALTER TABLE approval_decisions FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
