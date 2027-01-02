-- Private service questions and interrupted calls (08 Approvals). Every row is workspace-owned and every payload
-- is sealed before this layer receives it. A versioned compare-and-set commits each resumed step before dispatch.

-- name: ServiceQuestionCallGet :many
SELECT * FROM service_question_calls WHERE workspace_id = @workspace_id AND call_id = @call_id;

-- name: ServiceQuestionCallLock :many
SELECT * FROM service_question_calls WHERE workspace_id = @workspace_id AND call_id = @call_id FOR UPDATE;

-- name: ServiceQuestionCallInsert :exec
INSERT INTO service_question_calls (workspace_id, call_id, connection_id, requester_leaf, requester_app, original_approval, active_approval,
                                   status, payload_enc, payload_wdek, payload_kref, created_at, drop_at)
VALUES (@workspace_id, @call_id, @connection_id, @requester_leaf, @requester_app, sqlc.narg(original_approval), @active_approval,
        'pending', @payload_enc, @payload_wdek, @payload_kref, @now, @drop_at);

-- name: ServiceQuestionCallSwap :execrows
UPDATE service_question_calls
SET payload_enc = @payload_enc, payload_wdek = @payload_wdek, payload_kref = @payload_kref,
    result_code = sqlc.narg(result_code), result_summary = sqlc.narg(result_summary),
    status = @status, active_approval = @active_approval, executor = sqlc.narg(executor), version = version + 1, ended_at = sqlc.narg(ended_at), drop_at = @drop_at
WHERE workspace_id = @workspace_id AND call_id = @call_id AND version = @version AND status = @from_status
  AND (sqlc.narg(executor)::text IS NULL OR kelso_lease_live(sqlc.narg(executor)::text));

-- name: ServiceQuestionInsert :exec
INSERT INTO service_questions (workspace_id, approval_id, call_id, broker_id, connection_id, continuation, question_digest,
                               question_enc, question_wdek, question_kref, deadline, drop_at)
VALUES (@workspace_id, @approval_id, @call_id, @broker_id, @connection_id, @continuation, @question_digest,
        @question_enc, @question_wdek, @question_kref, @deadline, @drop_at);

-- name: ServiceQuestionGet :many
SELECT * FROM service_questions WHERE workspace_id = @workspace_id AND approval_id = @approval_id;

-- name: ServiceQuestionFind :many
SELECT * FROM service_questions
WHERE workspace_id = @workspace_id AND broker_id = @broker_id AND connection_id = @connection_id AND continuation = @continuation;

-- name: ServiceQuestionAnswerInsert :exec
INSERT INTO service_question_answers (workspace_id, approval_id, nonce, answer_digest, answer_enc, answer_wdek, answer_kref, created_at, drop_at)
VALUES (@workspace_id, @approval_id, @nonce, @answer_digest, @answer_enc, @answer_wdek, @answer_kref, @now, @drop_at);

-- name: ServiceQuestionAnswerGet :many
SELECT * FROM service_question_answers WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce;

-- name: ServiceQuestionAnswersDrop :exec
DELETE FROM service_question_answers a WHERE a.workspace_id = @workspace_id AND a.drop_at <= @now
 AND NOT EXISTS (SELECT 1 FROM service_questions q JOIN service_question_calls c
 ON c.workspace_id = q.workspace_id AND c.call_id = q.call_id
 WHERE q.workspace_id = a.workspace_id AND q.approval_id = a.approval_id
 AND c.status = 'executing' AND kelso_lease_live(c.executor));

-- name: ServiceQuestionsDrop :exec
DELETE FROM service_questions q WHERE q.workspace_id = @workspace_id AND q.drop_at <= @now
  AND NOT EXISTS (SELECT 1 FROM service_question_calls c WHERE c.workspace_id = q.workspace_id AND c.call_id = q.call_id
 AND c.status = 'executing' AND kelso_lease_live(c.executor))
  AND NOT EXISTS (SELECT 1 FROM service_question_answers a WHERE a.workspace_id = q.workspace_id AND a.approval_id = q.approval_id);

-- name: ServiceQuestionCallsDrop :exec
DELETE FROM service_question_calls c WHERE c.workspace_id = @workspace_id AND c.drop_at <= @now
 AND NOT (c.status = 'executing' AND kelso_lease_live(c.executor))
  AND NOT EXISTS (SELECT 1 FROM service_questions q WHERE q.workspace_id = c.workspace_id AND q.call_id = c.call_id);

-- name: ServiceQuestionCallsExecuting :many
SELECT * FROM service_question_calls WHERE workspace_id = @workspace_id AND status = 'executing' AND call_id > @after
ORDER BY call_id LIMIT @lim FOR UPDATE SKIP LOCKED;

-- name: ServiceQuestionRoundsEnd :exec
UPDATE service_questions SET drop_at = @drop_at WHERE workspace_id = @workspace_id AND call_id = @call_id;

-- name: ServiceQuestionRoundAnswersEnd :exec
UPDATE service_question_answers a SET drop_at = @drop_at
FROM service_questions q WHERE a.workspace_id = @workspace_id AND q.workspace_id = a.workspace_id
AND q.approval_id = a.approval_id AND q.call_id = @call_id;

-- name: ServiceQuestionMayCount :one
SELECT EXISTS(SELECT 1 FROM service_question_calls
WHERE workspace_id = @workspace_id AND active_approval = @approval_id AND status = 'executing')::boolean;

-- name: RewrapServiceCalls :many
SELECT * FROM service_question_calls WHERE workspace_id = @workspace_id AND payload_kref <> @keep AND call_id > @after
ORDER BY call_id LIMIT @lim;

-- name: RewrapServiceCallsSwap :execrows
UPDATE service_question_calls SET payload_wdek = @wdek, payload_kref = @kref
WHERE workspace_id = @workspace_id AND call_id = @call_id AND payload_kref = @old_kref AND payload_wdek = @old_wdek;

-- name: RewrapServiceCallsLeft :one
SELECT count(*) FROM service_question_calls WHERE workspace_id = @workspace_id AND payload_kref <> @keep;

-- name: RewrapServiceQuestions :many
SELECT * FROM service_questions WHERE workspace_id = @workspace_id AND question_kref <> @keep AND approval_id > @after
ORDER BY approval_id LIMIT @lim;

-- name: RewrapServiceQuestionsSwap :execrows
UPDATE service_questions SET question_wdek = @wdek, question_kref = @kref
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND question_kref = @old_kref AND question_wdek = @old_wdek;

-- name: RewrapServiceQuestionsLeft :one
SELECT count(*) FROM service_questions WHERE workspace_id = @workspace_id AND question_kref <> @keep;

-- name: RewrapServiceAnswers :many
SELECT *, (approval_id || '/' || encode(nonce, 'hex'))::text AS row_id FROM service_question_answers
WHERE workspace_id = @workspace_id AND answer_kref <> @keep AND approval_id || '/' || encode(nonce, 'hex') > @after
ORDER BY approval_id, nonce LIMIT @lim;

-- name: RewrapServiceAnswersSwap :execrows
UPDATE service_question_answers SET answer_wdek = @wdek, answer_kref = @kref
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce AND answer_kref = @old_kref AND answer_wdek = @old_wdek;

-- name: RewrapServiceAnswersLeft :one
SELECT count(*) FROM service_question_answers WHERE workspace_id = @workspace_id AND answer_kref <> @keep;

-- name: ServiceQuestionChooseAnswer :execrows
UPDATE service_questions sq SET decision_nonce = @nonce
WHERE sq.workspace_id = @workspace_id AND sq.approval_id = @approval_id
  AND (decision_nonce IS NULL OR EXISTS (SELECT 1 FROM approval_statements old
       WHERE old.workspace_id = sq.workspace_id AND old.approval_id = sq.approval_id
         AND old.nonce = sq.decision_nonce AND old.exp <= @now))
  AND EXISTS (SELECT 1 FROM service_question_calls c WHERE c.workspace_id = sq.workspace_id
              AND c.active_approval = sq.approval_id AND c.status = 'pending');

-- name: ServiceQuestionCallForApproval :many
SELECT c.* FROM service_question_calls c
WHERE c.workspace_id = @workspace_id AND (c.original_approval = @approval_id OR EXISTS (
 SELECT 1 FROM service_questions q WHERE q.workspace_id = c.workspace_id AND q.call_id = c.call_id AND q.approval_id = @approval_id));

-- name: ServiceQuestionWork :many
SELECT c.call_id, c.active_approval FROM service_question_calls c
JOIN approvals a ON a.workspace_id = c.workspace_id AND a.id = c.active_approval
WHERE c.workspace_id = @workspace_id AND c.call_id > @after
  AND (c.status = 'pending' AND a.status IN ('approved', 'denied', 'expired', 'cancelled', 'failed', 'unknown')
       OR c.status = 'executing' AND NOT kelso_lease_live(c.executor))
ORDER BY c.call_id LIMIT @lim;

-- name: ServiceQuestionExecutorLive :one
SELECT kelso_lease_live(@executor::text)::boolean
FROM workspaces WHERE workspace_id = @workspace_id;

-- name: ServiceQuestionRecoverSwap :execrows
UPDATE service_question_calls
SET payload_enc = @payload_enc, payload_wdek = @payload_wdek, payload_kref = @payload_kref,
    executor = @executor::text, version = version + 1, drop_at = @drop_at
WHERE workspace_id = @workspace_id AND call_id = @call_id AND version = @version AND status = 'executing'
  AND NOT kelso_lease_live(executor) AND kelso_lease_live(@executor::text);

-- name: ServiceQuestionLinkParent :execrows
-- A service child links only to the same call's still-executing kelso approval, locked by holdService.
UPDATE approvals SET context = @context
WHERE workspace_id = @workspace_id AND id = @id AND call_id = @call_id AND status = 'executing';

-- name: ServiceQuestionsOpen :many
-- Questions that still wait for a person, or for the gateway to send what a person chose.
SELECT a.id FROM service_question_calls c
JOIN approvals a ON a.workspace_id = c.workspace_id AND a.id = c.active_approval
WHERE c.workspace_id = @workspace_id AND c.status = 'pending' AND a.status IN ('pending', 'approved')
  AND a.expires_at > @now AND a.id > @after
ORDER BY a.id LIMIT @lim;
