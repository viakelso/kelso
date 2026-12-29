-- Account sign-in (29 Account, Passkey provenance, Web sessions): an account's passkeys,
-- the sign-in and registration ceremonies, web sessions and their workspace grants. Run only through
-- Identity.WithIdentity, as the install's identity role. Times come from the caller's clock (@now), so expiry is
-- testable and the same on every gateway instance.
--
-- A passkey reaches a workspace when its provenance is 'account', or it is an 'idp' passkey of that workspace
-- (29 Passkey provenance); the queries that take a workspace apply that rule.

-- name: CreateCeremony :one
INSERT INTO webauthn_ceremonies (id, kind, challenge, account_id, session_id, enrol_code_id, expires_at, created_at)
VALUES (@id, @kind, @challenge, sqlc.narg(account_id), sqlc.narg(session_id), sqlc.narg(enrol_code_id), @expires_at, @now)
RETURNING *;

-- name: ConsumeCeremony :one
-- Marks a ceremony used, once: a second consume, an expired ceremony or another kind finds no row.
UPDATE webauthn_ceremonies SET used_at = @now::timestamptz
WHERE id = @id AND kind = @kind AND used_at IS NULL AND expires_at > @now
RETURNING *;

-- name: SweepCeremonies :execrows
DELETE FROM webauthn_ceremonies WHERE expires_at < @before::timestamptz;

-- name: GetActiveAccountByEmail :many
-- The active accounts with this address (normalised by the caller), for `kelso-gateway admin enrol-code --account`.
-- Only a verified address names an account: anyone may add an address to their own account.
SELECT a.* FROM accounts a JOIN account_emails e ON e.account_id = a.id
WHERE e.address = @address AND e.verified_at IS NOT NULL AND a.status = 'active'
ORDER BY a.id;

-- name: LockAccount :one
-- Locks the account's row for the transaction: removals of its passkeys run one at a time, so two at once can't
-- take the last one.
SELECT id FROM accounts WHERE id = @id FOR UPDATE;

-- name: TouchAccountSignIn :exec
UPDATE accounts SET last_sign_in = @now::timestamptz WHERE id = @id;

-- name: ListActiveMemberships :many
-- The account's active index rows: the workspaces account events are logged in (29 Account events in workspace logs).
SELECT * FROM memberships WHERE account_id = @account_id AND status = 'active' ORDER BY workspace_id;

-- name: InsertAccountPasskey :one
INSERT INTO account_passkeys (id, account_id, credential_id, public_key, alg, sign_count, transports, aaguid,
                              backup_eligible, backup_state, name, provenance, idp_workspace, created_at)
VALUES (@id, @account_id, @credential_id, @public_key, @alg, @sign_count, @transports, sqlc.narg(aaguid),
        @backup_eligible, @backup_state, @name, @provenance, sqlc.narg(idp_workspace), @now)
RETURNING *;

-- name: GetAccountPasskeyByCredential :one
-- A credential id names one passkey on the instance for good, removed or not.
SELECT * FROM account_passkeys WHERE credential_id = @credential_id;

-- name: GetAccountPasskey :one
SELECT * FROM account_passkeys WHERE id = @id;

-- name: ListReachingPasskeys :many
-- The account's active passkeys that reach the workspace: not one whose passkey.registered for it is still in the
-- audit outbox (PasskeyRegistrationPending).
SELECT * FROM account_passkeys p
WHERE p.account_id = @account_id AND p.removed_at IS NULL
  AND (p.provenance = 'account' OR p.idp_workspace = @workspace_id::text)
  AND NOT EXISTS (SELECT 1 FROM audit_outbox o WHERE o.passkey_id = p.id AND o.workspace_id = @workspace_id::text)
ORDER BY p.created_at, p.id;

-- name: PasskeyRegistrationPending :one
-- Whether the passkey's passkey.registered for the workspace waits in the audit outbox: until it is in the
-- workspace's log the passkey doesn't reach it.
SELECT EXISTS (SELECT 1 FROM audit_outbox WHERE passkey_id = @passkey_id::text AND workspace_id = @workspace_id::text);

-- name: ListAccountPasskeys :many
-- Every active passkey of the account, whatever it reaches: a registration excludes them all (credential ids are
-- unique per instance).
SELECT * FROM account_passkeys WHERE account_id = @account_id AND removed_at IS NULL ORDER BY created_at, id;

-- name: CountAccountPasskeys :one
SELECT count(*) FROM account_passkeys WHERE account_id = @account_id AND removed_at IS NULL;

-- name: CountAccountSessions :one
-- The account's live web sessions (unrevoked, inside both expiries), across every workspace: what a recovery ends.
SELECT count(*) FROM account_sessions
WHERE account_id = @account_id AND revoked_at IS NULL AND idle_expires_at > @now::timestamptz
  AND absolute_expires_at > @now::timestamptz;

-- name: RecordAccountPasskeyUse :one
-- Stores the sign counter of a verified assertion. The counter must increase (or stay 0 for authenticators that
-- don't count), so two concurrent uses of one assertion can't both pass. The backup state follows the authenticator.
UPDATE account_passkeys SET sign_count = @sign_count, backup_state = @backup_state, last_used_at = @now::timestamptz
WHERE id = @id AND removed_at IS NULL
  AND (sign_count < @sign_count OR (sign_count = 0 AND @sign_count::bigint = 0))
RETURNING id;

-- name: RemoveAccountPasskey :execrows
UPDATE account_passkeys SET removed_at = @now::timestamptz
WHERE id = @id AND account_id = @account_id AND removed_at IS NULL;

-- name: RemoveAccountPasskeys :execrows
-- Recovery: every passkey of the account stops working.
UPDATE account_passkeys SET removed_at = @now::timestamptz WHERE account_id = @account_id AND removed_at IS NULL;

-- name: InsertAccountSession :one
INSERT INTO account_sessions (id, id_hash, account_id, passkey_id, dpop_jkt, created_at, last_seen_at, idle_expires_at,
                              absolute_expires_at)
VALUES (@id, @id_hash, @account_id, sqlc.narg(passkey_id), sqlc.narg(dpop_jkt), @now, @now, @idle_expires_at,
        @absolute_expires_at)
RETURNING *;

-- name: InsertSessionGrant :exec
INSERT INTO session_grants (session_id, workspace_id, method, idp_id, granted_at, expires_at)
VALUES (@session_id, @workspace_id, @method, sqlc.narg(idp_id), @now, @expires_at);

-- name: GetSessionForWorkspace :one
-- The session for a cookie hash with its grant for the workspace: the session unrevoked and inside both expiries,
-- the grant not ended and unexpired, with the account's status, how the grant was given and the provenance of the
-- passkey that admitted the session (NULL without one).
SELECT s.id, s.account_id, s.passkey_id, s.dpop_jkt, s.created_at, s.last_seen_at, s.idle_expires_at,
       s.absolute_expires_at, a.status AS account_status, g.method, g.idp_id,
       p.provenance AS passkey_provenance, p.idp_workspace AS passkey_idp_workspace
FROM account_sessions s
JOIN accounts a ON a.id = s.account_id
JOIN session_grants g ON g.session_id = s.id AND g.workspace_id = @workspace_id::text
LEFT JOIN account_passkeys p ON p.id = s.passkey_id
WHERE s.id_hash = @id_hash AND s.revoked_at IS NULL AND s.idle_expires_at > @now AND s.absolute_expires_at > @now
  AND g.ended_at IS NULL AND g.expires_at > @now;

-- name: GetSessionByID :one
-- A session by id with its grant for the workspace, whatever their state (callers check revoked_at, ended_at and the
-- expiries), the provenance of the passkey that admitted it (NULL without one) and the account's status.
SELECT s.id, s.account_id, s.passkey_id, s.dpop_jkt, s.created_at, s.idle_expires_at, s.absolute_expires_at,
       s.revoked_at, g.method, g.idp_id, g.expires_at AS grant_expires_at, g.ended_at AS grant_ended_at,
       p.provenance AS passkey_provenance, p.idp_workspace AS passkey_idp_workspace, a.status AS account_status
FROM account_sessions s
JOIN accounts a ON a.id = s.account_id
JOIN session_grants g ON g.session_id = s.id AND g.workspace_id = @workspace_id::text
LEFT JOIN account_passkeys p ON p.id = s.passkey_id
WHERE s.id = @id;

-- name: TouchAccountSession :exec
UPDATE account_sessions
SET last_seen_at = @now, idle_expires_at = least(@idle_expires_at::timestamptz, absolute_expires_at)
WHERE id = @id AND revoked_at IS NULL;

-- name: RevokeAccountSession :one
-- Ends one session and its grants; returns how many sessions ended (0 or 1).
WITH s AS (
  UPDATE account_sessions SET revoked_at = @now::timestamptz WHERE id = @id AND revoked_at IS NULL RETURNING id
), g AS (
  UPDATE session_grants SET ended_at = @now::timestamptz, ended_reason = @reason::text
  WHERE session_id IN (SELECT id FROM s) AND ended_at IS NULL RETURNING session_id
)
SELECT count(*) FROM s;

-- name: RevokeAccountSessions :one
-- Ends every session of the account and their grants (sign out everywhere, recovery); returns how many of them were
-- live (an expired one ended already).
WITH s AS (
  UPDATE account_sessions SET revoked_at = @now::timestamptz
  WHERE account_id = @account_id AND revoked_at IS NULL RETURNING id,
    idle_expires_at > @now::timestamptz AND absolute_expires_at > @now::timestamptz AS live
), g AS (
  UPDATE session_grants SET ended_at = @now::timestamptz, ended_reason = @reason::text
  WHERE session_id IN (SELECT id FROM s) AND ended_at IS NULL RETURNING session_id
)
SELECT count(*) FILTER (WHERE live) FROM s;

-- name: RevokePasskeySessions :one
-- Ends the sessions a removed passkey admitted and their grants; returns how many of them were live.
WITH s AS (
  UPDATE account_sessions SET revoked_at = @now::timestamptz
  WHERE passkey_id = @passkey_id::text AND revoked_at IS NULL RETURNING id,
    idle_expires_at > @now::timestamptz AND absolute_expires_at > @now::timestamptz AS live
), g AS (
  UPDATE session_grants SET ended_at = @now::timestamptz, ended_reason = @reason::text
  WHERE session_id IN (SELECT id FROM s) AND ended_at IS NULL RETURNING session_id
)
SELECT count(*) FILTER (WHERE live) FROM s;

-- name: EnqueueAuditEntry :one
-- An audit entry for workspace_id's log, written in the transaction of the change it records;
-- passkey_id names the passkey a passkey.registered entry introduces.
INSERT INTO audit_outbox (workspace_id, entry, passkey_id, created_at)
VALUES (@workspace_id, @entry, sqlc.narg(passkey_id), @now::timestamptz)
RETURNING id;

-- name: ListAuditOutbox :many
-- A page of the entries not yet delivered, oldest first, after id @after.
SELECT id, workspace_id, entry, attempts, (entry->>'event')::text AS event, created_at FROM audit_outbox
WHERE id > @after ORDER BY id LIMIT @page_size;

-- name: ListAuditOutboxStatus :many
-- The entries not yet delivered, oldest first, as `kelso-gateway admin audit-outbox` shows them.
SELECT id, workspace_id, (entry->>'event')::text AS event, attempts, created_at, last_error FROM audit_outbox
ORDER BY id LIMIT @page_size;

-- name: CountAuditOutbox :one
-- How many entries wait, for a listing that shows a page of them.
SELECT count(*) FROM audit_outbox;

-- name: DropAuditOutbox :one
-- The operator's remedy for an entry that can't be delivered: it leaves the outbox undelivered, and the stored
-- entry comes back for the drop's own audit record.
DELETE FROM audit_outbox WHERE id = @id
RETURNING id, workspace_id, (entry->>'event')::text AS event, attempts, created_at, last_error, entry::text AS entry;

-- name: CountStuckAuditOutbox :one
-- The workspace's stuck entries (readiness: audit_outbox): delivery failed at least once, and the entry is older
-- than @before.
SELECT count(*) FROM audit_outbox WHERE workspace_id = @workspace_id AND attempts >= 1 AND created_at < @before::timestamptz;

-- name: CountPendingPasskeys :one
-- The account's active passkeys kept from the workspace because their passkey.registered for it is pending.
SELECT count(*) FROM account_passkeys p
JOIN audit_outbox o ON o.passkey_id = p.id AND o.workspace_id = @workspace_id::text
WHERE p.account_id = @account_id AND p.removed_at IS NULL;

-- name: OldestAuditOutbox :one
-- The id below which no entry waits in the outbox (the largest bigint when none does): the delivery markers of
-- older ones can go.
SELECT coalesce(min(id), 9223372036854775807)::bigint FROM audit_outbox;

-- name: DeleteAuditOutbox :exec
-- The entry is in its workspace's log.
DELETE FROM audit_outbox WHERE id = @id;

-- name: RecordAuditOutboxFailure :exec
-- A delivery that failed; it is tried again later.
UPDATE audit_outbox SET attempts = attempts + 1, last_error = @last_error WHERE id = @id;

-- name: EndSessionGrant :execrows
-- Ends a session's grant for one workspace (the upstream provider no longer vouches for it); the session's other
-- grants stay.
UPDATE session_grants SET ended_at = @now::timestamptz, ended_reason = @reason::text
WHERE session_id = @session_id AND workspace_id = @workspace_id AND ended_at IS NULL;
