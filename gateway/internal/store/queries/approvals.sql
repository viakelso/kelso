-- Approvals (gateway/internal/approvals; docs/design/08-approvals.md). Every query runs inside store.WithWorkspace:
-- row-level security limits it to the transaction's workspace, and each query also filters by @workspace_id. Times come
-- from the caller's clock (@now), so expiry is testable and the same on every instance. Lookups that may find nothing
-- are :many (zero or one row), so callers outside store need no driver error types.

-- name: ApprovalLock :exec
-- Serialises Hold for one requester root for the rest of the transaction: joining an identical pending request and
-- the per-principal cap are decided under it, so a burst of calls can't overshoot either.
SELECT pg_advisory_xact_lock(hashtextextended('kelso.approval:' || t.workspace_id || ':' || @lock_key::text, 0))
FROM workspaces t WHERE t.workspace_id = @workspace_id;

-- name: ApprovalFindPending :many
-- Identical pending requests (same chain root and descriptor hash) that haven't expired (08 rule 4), oldest first.
-- The caller joins the first whose session, taint and approver requirements match the new call's.
SELECT * FROM approvals
WHERE workspace_id = @workspace_id AND requester_root = @requester_root AND dh = @dh AND status = 'pending'
  AND expires_at > @now
ORDER BY created_at, id
LIMIT 50;

-- name: ApprovalCountPending :one
SELECT count(*)::integer AS n FROM approvals
WHERE workspace_id = @workspace_id AND requester_leaf = @requester_leaf AND status = 'pending' AND expires_at > @now;

-- name: ApprovalInsert :one
INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id,
                       session_id, connection_id, op, tier, action, dh, rh, bind, bh, n, effects, critical, summary,
                       preview, context, input_enc, input_wdek, input_kref, rules, policy_version, approvers, quorum,
                       status, created_at, expires_at, managed_epoch, managed_narrowings)
VALUES (@workspace_id, @id, @call_id, @requester_leaf, @requester_root, @chain, @chain_hash, @family_id,
        sqlc.narg(session_id), NULLIF(@connection_id::text, ''), @op, @tier, @action, @dh, sqlc.narg(rh), @bind, @bh, @n, @effects,
        @critical, @summary, @preview, @context, @input_enc, @input_wdek, @input_kref, @rules, @policy_version,
        @approvers, @quorum, 'pending', @now, @expires_at, @managed_epoch, @managed_narrowings)
RETURNING *;

-- name: ApprovalGet :many
SELECT * FROM approvals WHERE workspace_id = @workspace_id AND id = @id;

-- name: ApprovalGetForUpdate :many
-- Locks the row for the rest of the transaction: decisions, claims and expiries of one approval are serialised.
SELECT * FROM approvals WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ApprovalList :many
-- Newest first, strictly after the (created_at, id) cursor; pass a far-future time and '' for the first page.
-- An empty status list means every status; an empty filter (connection, op, requester) matches every row; op
-- matches an op id at any version or one op@version; since is inclusive (pass the zero time for none).
-- An open approval whose expiry is over at now counts as expired (the zero time: as it is stored).
SELECT * FROM approvals
WHERE workspace_id = @workspace_id
  AND (created_at, id) < (@before_created::timestamptz, @before_id::text)
  AND (cardinality(@statuses::text[]) = 0 OR
    CASE WHEN status IN ('pending', 'approved') AND expires_at <= @now::timestamptz THEN 'expired' ELSE status END = ANY(@statuses::text[]))
  AND (@connection_id::text = '' OR connection_id = @connection_id::text)
  AND (@op::text = '' OR op = @op::text OR (position('@' in @op::text) = 0 AND split_part(op, '@', 1) = @op::text))
  AND (@requester::text = '' OR @requester::text = ANY(chain))
  AND created_at >= @since::timestamptz
ORDER BY created_at DESC, id DESC
LIMIT @lim;

-- name: ApprovalApprove :execrows
-- pending → approved once the quorum is reached; names the broker of the statement that completed it.
UPDATE approvals SET status = 'approved', decided_at = @now::timestamptz, broker_id = @broker_id
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending' AND expires_at > @now;

-- name: ApprovalSetContext :execrows
-- Records the requester chains that joined a pending approval (08 rule 4) in its context.
UPDATE approvals SET context = @context
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: ApprovalRetouch :execrows
-- A new passkey touch on an approved approval whose statement expired (08 rule 3): the newest statement's broker.
UPDATE approvals SET broker_id = @broker_id
WHERE workspace_id = @workspace_id AND id = @id AND status = 'approved';

-- name: ApprovalEnd :many
-- Moves an approval from one of @from to a terminal status and deletes its sealed input (08 rule 6). Returns the
-- row when the transition happened, nothing otherwise (compare-and-set).
UPDATE approvals
SET status = @status::text, input_enc = NULL, input_wdek = NULL, input_kref = NULL,
    decided_at = CASE WHEN @status::text IN ('denied', 'cancelled') THEN @now::timestamptz ELSE decided_at END,
    executed_at = CASE WHEN @status::text IN ('executed', 'failed', 'unknown') THEN @now::timestamptz ELSE executed_at END,
    result_code = sqlc.narg(result_code), result_summary = sqlc.narg(result_summary)
WHERE workspace_id = @workspace_id AND id = @id AND status = ANY(@from_status::text[])
RETURNING *;

-- name: ApprovalEndRead :exec
-- The long read this approval holds for gave its requester the last page: it covers no page any more.
UPDATE approvals SET context = context || '{"read_ended": true}'::jsonb
WHERE workspace_id = @workspace_id AND id = @id AND status = 'executed' AND chain = @chain::text[]
  AND context @> '{"long_read": true}'::jsonb;

-- name: ApprovalClaim :execrows
-- approved → executing, exactly once (08 rule 1). The sealed input is deleted in the same statement: whoever wins
-- the compare-and-set has already read it under the row lock, and nobody can run it again. @executor is the gateway
-- process that executes it, and holds its lease at this moment.
UPDATE approvals SET status = 'executing', executor = @executor::text, input_enc = NULL, input_wdek = NULL, input_kref = NULL
WHERE workspace_id = @workspace_id AND id = @id AND status = 'approved' AND expires_at > @now
  AND kelso_lease_live(@executor::text);

-- name: ApprovalDueExpiry :many
-- Open approvals past their expiry (sweeps), the oldest first and from one on, so that one that can't be ended isn't read again and again.
SELECT o.id FROM approvals o
WHERE o.workspace_id = @workspace_id AND o.status IN ('pending', 'approved') AND o.expires_at <= @now
  AND (@after::text = '' OR (o.expires_at, o.id) > (SELECT a.expires_at, a.id FROM approvals a WHERE a.workspace_id = @workspace_id AND a.id = @after))
ORDER BY o.expires_at, o.id
LIMIT @lim;

-- name: ApprovalsFromBefore :many
-- Open approvals asked for before the app's or the workspace's last stop, or before something was last taken out of the
-- app's ceiling (37 The ceiling and the stop), from one on. One past its expiry is left to the expiry.
SELECT o.id, o.managed_epoch < @stops::bigint AS stopped FROM approvals o
WHERE o.workspace_id = @workspace_id AND o.status IN ('pending', 'approved') AND o.expires_at > @now
  AND (o.managed_epoch < @stops OR o.managed_narrowings < @narrowings::bigint)
  AND (@after::text = '' OR (o.expires_at, o.id) > (SELECT a.expires_at, a.id FROM approvals a WHERE a.workspace_id = @workspace_id AND a.id = @after))
ORDER BY o.expires_at, o.id
LIMIT @lim;

-- name: ApprovalLockHolder :many
-- An approval of the connection holding one of the lock keys (context.locks, manifest locks) while it is approved
-- and not expired, or executing.
SELECT id FROM approvals
WHERE workspace_id = @workspace_id AND connection_id = @connection_id::text
  AND (status = 'executing' OR (status = 'approved' AND expires_at > @now))
  AND jsonb_exists_any(context -> 'locks', @keys::text[])
ORDER BY created_at
LIMIT 1;

-- name: ApprovalExecuting :many
-- Approvals that execute, with who executes them, by id after @after. One whose call is recorded (call_starts) ends with
-- the call. One that somebody holds is passed over: it may be ending.
SELECT a.id, a.executor FROM approvals a
WHERE a.workspace_id = @workspace_id AND a.status = 'executing' AND a.id > @after
  AND NOT EXISTS (SELECT 1 FROM call_starts s WHERE s.workspace_id = a.workspace_id AND s.approval_id = a.id)
  AND NOT EXISTS (SELECT 1 FROM service_question_calls q WHERE q.workspace_id = a.workspace_id
                  AND (q.original_approval = a.id OR q.active_approval = a.id) AND q.status IN ('pending', 'executing') AND q.drop_at > @now)
ORDER BY a.id LIMIT @lim FOR UPDATE OF a SKIP LOCKED;

-- name: ApprovalInsertStatement :exec
INSERT INTO approval_statements (workspace_id, approval_id, nonce, statement, batch_index, broker_id, iat, exp, n,
                                 client_app, client_user)
VALUES (@workspace_id, @approval_id, @nonce, @statement, sqlc.narg(batch_index), @broker_id, @iat, @exp, @n,
        sqlc.narg(client_app), sqlc.narg(client_user));

-- name: ApprovalGetStatement :many
SELECT * FROM approval_statements WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce;

-- name: ApprovalConsumeStatement :execrows
-- (aid, nonce) is consumed once, before exp (06 Consumption at the gateway).
UPDATE approval_statements SET consumed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce AND consumed_at IS NULL
  AND exp > @now;

-- name: ApprovalLiveStatement :many
-- The newest consumed statement of an approval: executing needs it unexpired.
SELECT a.* FROM approval_statements a
WHERE a.workspace_id = @workspace_id AND a.approval_id = @approval_id AND a.consumed_at IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM service_questions q WHERE q.workspace_id = a.workspace_id
                  AND q.approval_id = a.approval_id AND q.decision_nonce IS DISTINCT FROM a.nonce)
ORDER BY a.consumed_at DESC, a.exp DESC
LIMIT 1;

-- name: ApprovalUseGrant :execrows
-- Counts one grant signed under a consumed, unexpired statement; at most n (06 Consumption at the gateway).
UPDATE approval_statements SET grants_used = grants_used + 1
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce AND consumed_at IS NOT NULL
  AND grants_used < n AND exp > @now;

-- name: ApprovalReturnGrant :execrows
-- Gives back one grant ApprovalUseGrant counted when no broker executed it: the router refused it before sending,
-- or the broker refused it rate_limited or endpoint_unreachable (06 Held requests). Only on the statement that
-- counted it.
UPDATE approval_statements SET grants_used = grants_used - 1
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND nonce = @nonce AND consumed_at IS NOT NULL
  AND grants_used > 0;

-- name: ApprovalInsertDecision :exec
INSERT INTO approval_decisions (workspace_id, id, approval_id, by_principal, level, verdict, comment, statement,
                                evidence, credential_id, preview_opened, preview_ms, at, via_app, step_up)
VALUES (@workspace_id, @id, @approval_id, @by_principal, @level, @verdict, sqlc.narg(comment), sqlc.narg(statement),
        sqlc.narg(evidence), sqlc.narg(credential_id), @preview_opened, sqlc.narg(preview_ms), @now, sqlc.narg(via_app),
        sqlc.narg(step_up)::text[]);

-- name: ApprovalDecisions :many
SELECT * FROM approval_decisions WHERE workspace_id = @workspace_id AND approval_id = @approval_id ORDER BY at, id;

-- name: ApprovalUserState :many
-- A user's status and workspace-wide roles, for the re-decision at claim (08 rule 3): the deciders must still satisfy
-- the approver spec, and a requester without a token family must still be an active user. Connection-scoped roles
-- act through connection membership, not approver specs (as in a web session's principal).
SELECT u.status,
       coalesce(array_agg(DISTINCT r.name) FILTER (WHERE b.scope = 'workspace'), '{}')::text[] AS roles
FROM users u
LEFT JOIN role_bindings b ON b.workspace_id = u.workspace_id AND b.user_id = u.id
LEFT JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
WHERE u.workspace_id = @workspace_id AND u.id = @user_id
GROUP BY u.status;

-- Team approvals (08 Who may decide, Team mode).

-- name: ApprovalActiveUsers :many
-- The workspace's active users and their workspace-wide roles, for the approver resolver: a spec's roles and users
-- resolve to these (a disabled or left user decides nothing).
SELECT u.id,
       coalesce(array_agg(DISTINCT r.name) FILTER (WHERE b.scope = 'workspace'), '{}')::text[] AS roles
FROM users u
LEFT JOIN role_bindings b ON b.workspace_id = u.workspace_id AND b.user_id = u.id
LEFT JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
WHERE u.workspace_id = @workspace_id AND u.status = 'active'
GROUP BY u.id
ORDER BY u.id;

-- name: ApprovalConnectionOwner :many
-- A connection's scope and owner, for the approver resolver (a personal connection's approvals go to its owner).
SELECT scope, owner_user_id FROM connections WHERE workspace_id = @workspace_id AND id = @id;

-- name: ApprovalPendingIDs :many
-- Every pending approval of the workspace, for the leave procedure's reassignment (ApprovalService.ReassignFor).
SELECT id FROM approvals WHERE workspace_id = @workspace_id AND status = 'pending' ORDER BY created_at, id;

-- name: ApprovalSetApprovers :execrows
-- The resolved approver spec of a pending approval, after a reassignment.
UPDATE approvals SET approvers = @approvers
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: TeamSettingsGet :one
-- The two-person rule's stored value ('' when nobody has chosen: off), the active users holding
-- owner or admin, and the invite lifetime in seconds (NULL when unset: team.DefaultInviteTTL).
SELECT coalesce(w.settings->'team'->>'two_person', '')::text AS two_person, w.invite_ttl_s,
       (SELECT count(DISTINCT u.id) FROM users u
        JOIN role_bindings b ON b.workspace_id = u.workspace_id AND b.user_id = u.id AND b.scope = 'workspace'
        JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
        WHERE u.workspace_id = w.workspace_id AND u.status = 'active' AND r.name IN ('owner', 'admin'))::integer AS admins
FROM workspaces w WHERE w.workspace_id = @workspace_id;

-- name: TeamSettingsLock :one
-- TeamSettingsGet with the workspace's row locked until the transaction ends: a change is decided against the
-- settings it replaces.
SELECT coalesce(w.settings->'team'->>'two_person', '')::text AS two_person, w.invite_ttl_s,
       (SELECT count(DISTINCT u.id) FROM users u
        JOIN role_bindings b ON b.workspace_id = u.workspace_id AND b.user_id = u.id AND b.scope = 'workspace'
        JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
        WHERE u.workspace_id = w.workspace_id AND u.status = 'active' AND r.name IN ('owner', 'admin'))::integer AS admins
FROM workspaces w WHERE w.workspace_id = @workspace_id
FOR UPDATE OF w;

-- name: TeamInviteTTLSet :execrows
UPDATE workspaces SET invite_ttl_s = @invite_ttl_s::integer WHERE workspace_id = @workspace_id;

-- name: TeamSettingsSet :execrows
UPDATE workspaces
SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{team}',
                         coalesce(settings->'team', '{}'::jsonb) || jsonb_build_object('two_person', @two_person::text))
WHERE workspace_id = @workspace_id;

-- name: ApprovalPendingTop :many
-- The 20 principals (requester leaves) holding the most pending approvals: the admin's highlight of those near the
-- pending_approvals_per_principal setting. root, when not empty, keeps that chain root's alone: a caller who isn't a
-- workspace admin sees only their own.
SELECT requester_leaf, count(*)::int AS pending FROM approvals
WHERE workspace_id = @workspace_id AND status = 'pending' AND expires_at > @now
    AND (@root::text = '' OR requester_root = @root)
GROUP BY requester_leaf
ORDER BY pending DESC, requester_leaf LIMIT 20;

-- name: ApprovalJoinersMost :one
-- The most chains joined to one pending approval (context.joiners): the use of the joiners_per_approval setting.
-- root, when not empty, counts that chain root's approvals alone.
SELECT coalesce(max(jsonb_array_length(coalesce(context->'joiners', '[]'::jsonb))), 0)::int AS joiners FROM approvals
WHERE workspace_id = @workspace_id AND status = 'pending' AND expires_at > @now
    AND (@root::text = '' OR requester_root = @root);

-- name: ApprovalStatementsOf :many
-- Every statement built for an approval, newest first: a client's decision names one by its hash (35 Client
-- approvals).
SELECT * FROM approval_statements WHERE workspace_id = @workspace_id AND approval_id = @approval_id ORDER BY iat DESC;

-- name: ServiceQuestionEndedWork :many
-- A notice is bound to the broker's current run and exact active round. A new run ends its older pending live
-- questions; an executor already owns a response's durable outcome. Without a broker, only pending deadlines are swept.
SELECT s.approval_id FROM service_questions s
JOIN approvals a ON a.workspace_id = s.workspace_id AND a.id = s.approval_id
JOIN service_question_calls c ON c.workspace_id = s.workspace_id AND c.call_id = s.call_id AND c.active_approval = s.approval_id
WHERE s.workspace_id = @workspace_id
  AND (@approval_id::text = '' OR s.approval_id = @approval_id)
  AND (c.status = 'pending' OR @continuation::text <> '' AND c.status = 'executing')
  AND CASE WHEN @broker_id::text = '' THEN s.deadline <= @now::timestamptz
    ELSE s.broker_id = @broker_id AND EXISTS (
      SELECT 1 FROM brokers b WHERE b.workspace_id = s.workspace_id AND b.id = s.broker_id AND b.runs = @run::bigint)
      AND COALESCE((a.context->>'service_broker_run')::bigint, 0) > 0
      AND CASE WHEN @continuation::text = '' THEN (a.context->>'service_broker_run')::bigint < @run
        ELSE s.continuation = @continuation AND (a.context->>'service_broker_run')::bigint = @run END
    END
ORDER BY s.approval_id LIMIT @page_size;
