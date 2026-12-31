-- Accounts that belong to no workspace and that nobody can sign in to (29 Accounts nobody can reach). Run only through
-- Identity.WithIdentity. All times are the database's, so that gateways whose clocks differ count one time.

-- name: ForgetReachable :execrows
-- Also when what kept the account came and went between two rounds: then the time starts again.
-- now(): a clock that was ahead can have left a since that is still to come.
DELETE FROM unreachable_accounts u
WHERE EXISTS (SELECT 1 FROM account_keepers k WHERE k.account_id = u.account_id AND (k.ends_at > u.since OR k.ends_at > now()));

-- name: CountUnreachable :exec
-- A longer gap than max_gap_secs is time in which no gateway ran, or a clock that was set, and doesn't count. seen_at never goes
-- back, though a round that began earlier can come here later, and a clock can be set back: the time up to it was counted.
UPDATE unreachable_accounts SET seen_at = greatest(seen_at, now()),
  waited = waited + CASE WHEN now() - seen_at BETWEEN '0' AND make_interval(secs => @max_gap_secs::float8) THEN now() - seen_at ELSE '0' END;

-- name: FindUnreachable :execrows
INSERT INTO unreachable_accounts (account_id, since, seen_at)
SELECT a.id, now(), now() FROM accounts a
WHERE NOT EXISTS (SELECT 1 FROM account_keepers k WHERE k.account_id = a.id AND k.ends_at > now())
ON CONFLICT (account_id) DO NOTHING;

-- name: DueUnreachable :many
SELECT account_id FROM unreachable_accounts
WHERE waited >= make_interval(secs => @wait_secs::float8) ORDER BY account_id LIMIT @most;

-- name: StillUnreachable :one
-- Asked with the account locked (LockAccount), which nothing can be added to then.
SELECT EXISTS (SELECT 1 FROM unreachable_accounts u
  WHERE u.account_id = @account_id AND u.waited >= make_interval(secs => @wait_secs::float8)
    AND NOT EXISTS (SELECT 1 FROM account_keepers k WHERE k.account_id = u.account_id AND (k.ends_at > u.since OR k.ends_at > now())));

-- name: RestartUnreachable :exec
-- The account was a member until ended_at, so its time starts there. What it waited before is taken off as if a gateway had run
-- for all of it, so that what is left is never too much.
UPDATE unreachable_accounts u SET since = e.at, waited = greatest('0', u.waited - (e.at - u.since))
FROM (SELECT @ended_at::timestamptz AS at) e
WHERE u.account_id = @account_id AND u.since < e.at;

-- name: UnreachablePage :many
SELECT account_id FROM unreachable_accounts WHERE account_id > @after ORDER BY account_id LIMIT @most;

-- name: ForgetUnreachable :exec
DELETE FROM unreachable_accounts WHERE account_id = @account_id;

-- name: ListUnreachable :many
SELECT u.account_id, u.since, extract(epoch FROM u.waited)::float8 AS waited_secs, a.last_sign_in
FROM unreachable_accounts u JOIN accounts a ON a.id = u.account_id
ORDER BY u.waited DESC, u.account_id LIMIT @most;

-- name: CountAllUnreachable :one
SELECT count(*) FROM unreachable_accounts;

-- name: DeleteAccountGrants :exec
DELETE FROM session_grants g USING account_sessions s WHERE s.id = g.session_id AND s.account_id = @account_id;

-- name: DeleteAccountSessions :exec
DELETE FROM account_sessions WHERE account_id = @account_id;

-- name: DeleteAccountCeremonies :exec
DELETE FROM webauthn_ceremonies WHERE account_id = @account_id::text;

-- name: DeleteAccountPasskeys :exec
DELETE FROM account_passkeys WHERE account_id = @account_id;

-- name: DeleteAccountEmails :exec
DELETE FROM account_emails WHERE account_id = @account_id;

-- name: DeleteAccountMemberships :exec
DELETE FROM memberships WHERE account_id = @account_id;

-- name: DeleteAccount :execrows
DELETE FROM accounts WHERE id = @id;
