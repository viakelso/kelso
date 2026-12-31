-- The upstream OpenID relying party (ADR-0026, 29 Workspace identity providers): a workspace's provider rows, its
-- links, the authorization requests in flight, the ID tokens kept for logout, and the provider keys kelso accepted a
-- token under. Every query filters by workspace_id explicitly; row-level security is the second line of defence. Times
-- come from the caller's clock (@now).

-- name: UpstreamProviderInsert :one
INSERT INTO identity_providers (workspace_id, id, display_name, issuer, client_id, client_auth, secret_enc,
                                secret_wdek, secret_kref, allowed_hosts, settings, created_by, created_at, updated_at)
VALUES (@workspace_id, @id, @display_name, @issuer, @client_id, @client_auth, sqlc.narg(secret_enc),
        sqlc.narg(secret_wdek), sqlc.narg(secret_kref), @allowed_hosts, @settings, @created_by, @now, @now)
RETURNING *;

-- name: UpstreamProviderGet :one
SELECT * FROM identity_providers WHERE workspace_id = @workspace_id AND id = @id;

-- name: UpstreamProviderList :many
SELECT * FROM identity_providers WHERE workspace_id = @workspace_id ORDER BY created_at, id;

-- name: UpstreamProviderLock :one
-- The provider row, held until the transaction ends (a change reads, checks and writes under it).
SELECT * FROM identity_providers WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: UpstreamProviderUpdate :one
-- Replaces what a change may change; the secret columns only when @set_secret.
UPDATE identity_providers SET display_name = @display_name, issuer = @issuer, client_id = @client_id,
  client_auth = @client_auth, allowed_hosts = @allowed_hosts, settings = @settings,
  secret_enc = CASE WHEN @set_secret::boolean THEN sqlc.narg(secret_enc) ELSE secret_enc END,
  secret_wdek = CASE WHEN @set_secret::boolean THEN sqlc.narg(secret_wdek) ELSE secret_wdek END,
  secret_kref = CASE WHEN @set_secret::boolean THEN sqlc.narg(secret_kref) ELSE secret_kref END,
  updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id
RETURNING *;

-- name: UpstreamProviderSetEventsSecret :execrows
-- Sets (or, with nulls, clears) the shared secret of the provider's signed deprovisioning events.
UPDATE identity_providers SET events_secret_enc = sqlc.narg(enc), events_secret_wdek = sqlc.narg(wdek),
  events_secret_kref = sqlc.narg(kref)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: UpstreamProviderDelete :execrows
DELETE FROM identity_providers WHERE workspace_id = @workspace_id AND id = @id;

-- What belongs to a provider goes before the provider row itself: its links, keys, requests and logout tokens, and
-- the provider reference of the confirmation challenges that name it.

-- name: UpstreamForgetLinks :exec
DELETE FROM oidc_links WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamForgetKeys :exec
DELETE FROM upstream_keys WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamForgetRequests :exec
DELETE FROM upstream_requests WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamForgetSessions :exec
DELETE FROM upstream_sessions WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamForgetEvents :exec
DELETE FROM upstream_events WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamForgetChallenges :exec
UPDATE confirm_challenges SET idp_id = NULL WHERE workspace_id = @workspace_id AND idp_id = @idp_id;

-- name: UpstreamLinkInsert :one
-- signed_in_at is the database's clock (now()), as signin_required_at is: the two are compared, and may be written
-- by different gateway instances.
INSERT INTO oidc_links (workspace_id, id, user_id, idp_id, issuer, subject, last_auth_at, signed_in_at, created_at)
VALUES (@workspace_id, @id, @user_id, @idp_id, @issuer, @subject, sqlc.narg(last_auth_at), now(), @now::timestamptz)
RETURNING *;

-- name: UpstreamLinkBySubject :one
-- The link of (iss, sub) at one of the workspace's providers: sign-in resolves only among this workspace's links.
SELECT * FROM oidc_links WHERE workspace_id = @workspace_id AND idp_id = @idp_id AND issuer = @issuer
  AND subject = @subject;

-- name: UpstreamLinkGet :one
SELECT * FROM oidc_links WHERE workspace_id = @workspace_id AND id = @id;

-- name: UpstreamLinksForUser :many
SELECT * FROM oidc_links WHERE workspace_id = @workspace_id AND user_id = @user_id ORDER BY created_at, id;

-- name: UpstreamLinkUsersForProvider :many
SELECT DISTINCT user_id FROM oidc_links WHERE workspace_id = @workspace_id AND idp_id = @idp_id ORDER BY user_id;

-- name: UpstreamLinkDelete :execrows
DELETE FROM oidc_links WHERE workspace_id = @workspace_id AND id = @id AND user_id = @user_id;

-- name: UpstreamLinkSignedIn :exec
-- Records an accepted sign-in on the link: last_auth_at only moves forward, signed_in_at is the database's now() (only
-- a sign-in sets it, never a confirmation; on the database's clock, as signin_required_at is, so no gateway
-- instance's clock decides which came first), and a refresh token the provider issued replaces the one kept (the
-- backstop's next recheck uses it); the link counts as checked now.
UPDATE oidc_links SET last_auth_at = GREATEST(last_auth_at, @auth_at::timestamptz), last_checked_at = @now::timestamptz,
  signed_in_at = now(),
  idp_refresh_token_enc = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_enc) ELSE idp_refresh_token_enc END,
  idp_refresh_token_wdek = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_wdek) ELSE idp_refresh_token_wdek END,
  idp_refresh_token_kref = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_kref) ELSE idp_refresh_token_kref END
WHERE workspace_id = @workspace_id AND id = @id;

-- name: UpstreamLinkChecked :exec
-- Records a recheck the provider answered: the time, and the refresh token it rotated to (if any).
UPDATE oidc_links SET last_checked_at = @now::timestamptz,
  idp_refresh_token_enc = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_enc) ELSE idp_refresh_token_enc END,
  idp_refresh_token_wdek = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_wdek) ELSE idp_refresh_token_wdek END,
  idp_refresh_token_kref = CASE WHEN @set_refresh::boolean THEN sqlc.narg(refresh_kref) ELSE idp_refresh_token_kref END
WHERE workspace_id = @workspace_id AND id = @id;

-- name: UpstreamRequestInsert :exec
INSERT INTO upstream_requests (workspace_id, state_hash, idp_id, purpose, challenge_id, user_id, session_id,
                               enrol_code_id, binder_hash, nonce, pkce_enc, pkce_wdek, pkce_kref, dpop_jkt, return_to,
                               created_at, expires_at)
VALUES (@workspace_id, @state_hash, @idp_id, @purpose, sqlc.narg(challenge_id), sqlc.narg(user_id),
        sqlc.narg(session_id), sqlc.narg(enrol_code_id), @binder_hash, @nonce, @pkce_enc, @pkce_wdek, @pkce_kref,
        sqlc.narg(dpop_jkt), @return_to, @now, @expires_at);

-- name: UpstreamRequestSpend :one
-- Spends the request a callback's state names, once: a reused, expired or unknown state finds no row.
UPDATE upstream_requests SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND state_hash = @state_hash AND used_at IS NULL AND expires_at > @now
RETURNING *;

-- name: UpstreamRequestBegun :one
-- Whether a state is one the gateway handed out that still waits for its callback.
SELECT EXISTS (SELECT 1 FROM upstream_requests WHERE workspace_id = @workspace_id AND state_hash = @state_hash
  AND used_at IS NULL AND expires_at > @now);

-- name: UpstreamRequestSweep :execrows
DELETE FROM upstream_requests WHERE workspace_id = @workspace_id AND expires_at <= @before;

-- name: UpstreamSessionInsert :exec
INSERT INTO upstream_sessions (workspace_id, session_id, idp_id, user_id, id_token_enc, id_token_wdek, id_token_kref,
                               created_at, expires_at)
VALUES (@workspace_id, @session_id, @idp_id, @user_id, @id_token_enc, @id_token_wdek, @id_token_kref, @now,
        @expires_at);

-- name: UpstreamSessionTake :one
-- The logout token of a web session, removed as it is read: sign-out uses it once.
DELETE FROM upstream_sessions WHERE workspace_id = @workspace_id AND session_id = @session_id RETURNING *;

-- name: UpstreamSessionSweep :execrows
DELETE FROM upstream_sessions WHERE workspace_id = @workspace_id AND expires_at <= @before;

-- name: UpstreamKeySeen :one
-- Records a provider key (and the kid it was published under) an accepted token was signed under. inserted is true
-- the first time for the pair: the caller then appends upstream.key_seen in the same transaction.
INSERT INTO upstream_keys (workspace_id, idp_id, thumbprint, kid, jwk, jwks_uri, first_seen_at, last_seen_at)
VALUES (@workspace_id, @idp_id, @thumbprint, @kid, @jwk, @jwks_uri, @now, @now)
ON CONFLICT (workspace_id, idp_id, thumbprint, kid) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
RETURNING (xmax = 0) AS inserted;

-- name: UpstreamLinkSignInRequired :one
-- The provider's definitive answer at a recheck (ADR-0026 §6): the refresh token is dropped and signin_required_at
-- set to the database's now(), so the link needs a sign-in the gateway accepts after it (signed_in_at, on the same
-- clock), and the sessions that began before it end; it returns the time set. last_auth_at stays: it is also the
-- floor a confirmation's auth_time must pass (ADR-0027 §2.4), so one authentication at the provider never confirms
-- twice. Only while the link still holds the refresh token that got the answer: a sign-in that stored a new one
-- meanwhile is not undone (no row).
UPDATE oidc_links SET idp_refresh_token_enc = NULL, idp_refresh_token_wdek = NULL, idp_refresh_token_kref = NULL,
  last_checked_at = @now::timestamptz, signin_required_at = now()
WHERE workspace_id = @workspace_id AND id = @id
  AND idp_refresh_token_kref IS NOT DISTINCT FROM sqlc.narg(asked_kref)::text
  AND idp_refresh_token_wdek IS NOT DISTINCT FROM sqlc.narg(asked_wdek)::bytea
RETURNING signin_required_at::timestamptz AS required_at;

-- name: UpstreamLinkEnd :one
-- The provider said the person is gone (a deprovisioning event, or the host's offboarding; ADR-0027 §8): as the
-- recheck's definitive answer, but whatever refresh token the link holds. The refresh token is dropped and
-- signin_required_at set to the database's now(), so the sessions that began before end and the link needs a sign-in
-- the gateway accepts after it. Returns the time set.
UPDATE oidc_links SET idp_refresh_token_enc = NULL, idp_refresh_token_wdek = NULL, idp_refresh_token_kref = NULL,
  last_checked_at = @now::timestamptz, signin_required_at = now()
WHERE workspace_id = @workspace_id AND id = @id
RETURNING signin_required_at::timestamptz AS required_at;

-- name: UpstreamEventSeen :one
-- Records a delivered event by its body's SHA-256 until expires_at; no row when it was delivered before.
INSERT INTO upstream_events (workspace_id, idp_id, body_hash, expires_at, created_at)
VALUES (@workspace_id, @idp_id, @body_hash, @expires_at, @now)
ON CONFLICT (workspace_id, idp_id, body_hash) DO NOTHING
RETURNING body_hash;

-- name: UpstreamEventSweep :execrows
-- Forgets delivered events whose time can't be accepted any more.
DELETE FROM upstream_events WHERE workspace_id = @workspace_id AND expires_at < @before;

-- name: UpstreamNotifyEnded :exec
-- Tells every gateway process that user's links changed (pg_notify on upstream_ended, payload "<workspace>:<user>", sent
-- when the transaction commits): each serving that workspace drops what it cached of the user's recheck.
SELECT pg_notify('upstream_ended', @workspace_id::text || ':' || @user_id::text);

-- name: RewrapIdPEventSecrets :many
SELECT id, events_secret_wdek::bytea AS wdek, events_secret_kref::text AS kref FROM identity_providers
WHERE workspace_id = @workspace_id AND events_secret_kref IS NOT NULL AND events_secret_kref <> @keep::text AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapIdPEventSecretSwap :execrows
UPDATE identity_providers SET events_secret_wdek = @wdek, events_secret_kref = @kref::text
WHERE workspace_id = @workspace_id AND id = @id AND events_secret_kref = @old_kref::text AND events_secret_wdek = @old_wdek;

-- name: RewrapIdPEventSecretsLeft :one
SELECT count(*) FROM identity_providers
WHERE workspace_id = @workspace_id AND events_secret_kref IS NOT NULL AND events_secret_kref <> @keep::text;

-- name: DatabaseClock :one
-- The database's clock, on which signed_in_at and signin_required_at are written: the recheck compares a web
-- session's start (the gateway's clock) with signin_required_at through the difference. The chosen end of an access is set
-- and judged by it too (05 The clock).
SELECT now()::timestamptz AS now FROM workspaces WHERE workspace_id = @workspace_id;

-- name: UpstreamRevokeUserFamilies :many
-- Revokes every token family rooted at the users (a link of theirs was removed: what it admitted ends) and returns
-- their ids.
UPDATE token_families tf SET revoked_at = @now::timestamptz, revoked_reason = @reason::text
WHERE tf.workspace_id = @workspace_id AND tf.id IN (
  SELECT f.id FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.root_principal_id = ANY(@users::text[]) AND f.revoked_at IS NULL
  ORDER BY f.depth, f.id
  FOR NO KEY UPDATE)
RETURNING id;

-- The re-wrap job's sources (internal/upstream/rewrap.go; ADR-0053): each scans the rows whose data key is wrapped
-- under another KEK version than keep, in key order, and swaps one only if it is unchanged.

-- name: RewrapIdPSecrets :many
SELECT id, secret_wdek::bytea AS wdek, secret_kref::text AS kref FROM identity_providers
WHERE workspace_id = @workspace_id AND secret_kref IS NOT NULL AND secret_kref <> @keep::text AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapIdPSecretSwap :execrows
UPDATE identity_providers SET secret_wdek = @wdek, secret_kref = @kref::text
WHERE workspace_id = @workspace_id AND id = @id AND secret_kref = @old_kref::text AND secret_wdek = @old_wdek;

-- name: RewrapIdPSecretsLeft :one
SELECT count(*) FROM identity_providers
WHERE workspace_id = @workspace_id AND secret_kref IS NOT NULL AND secret_kref <> @keep::text;

-- name: RewrapLinkRefreshTokens :many
SELECT id, idp_refresh_token_wdek::bytea AS wdek, idp_refresh_token_kref::text AS kref FROM oidc_links
WHERE workspace_id = @workspace_id AND idp_refresh_token_kref IS NOT NULL AND idp_refresh_token_kref <> @keep::text
  AND id > @after
ORDER BY id LIMIT @lim;

-- name: RewrapLinkRefreshTokenSwap :execrows
UPDATE oidc_links SET idp_refresh_token_wdek = @wdek, idp_refresh_token_kref = @kref::text
WHERE workspace_id = @workspace_id AND id = @id AND idp_refresh_token_kref = @old_kref::text
  AND idp_refresh_token_wdek = @old_wdek;

-- name: RewrapLinkRefreshTokensLeft :one
SELECT count(*) FROM oidc_links
WHERE workspace_id = @workspace_id AND idp_refresh_token_kref IS NOT NULL AND idp_refresh_token_kref <> @keep::text;

-- name: RewrapUpstreamRequests :many
-- Keyed by the state hash in hex, whose order is the bytes' order.
SELECT encode(state_hash, 'hex')::text AS id, pkce_wdek, pkce_kref FROM upstream_requests
WHERE workspace_id = @workspace_id AND pkce_kref <> @keep AND encode(state_hash, 'hex') > @after::text
ORDER BY state_hash LIMIT @lim;

-- name: RewrapUpstreamRequestSwap :execrows
UPDATE upstream_requests SET pkce_wdek = @wdek, pkce_kref = @kref
WHERE workspace_id = @workspace_id AND state_hash = decode(@id::text, 'hex') AND pkce_kref = @old_kref
  AND pkce_wdek = @old_wdek;

-- name: RewrapUpstreamRequestsLeft :one
SELECT count(*) FROM upstream_requests WHERE workspace_id = @workspace_id AND pkce_kref <> @keep;

-- name: RewrapUpstreamSessions :many
SELECT session_id, id_token_wdek, id_token_kref FROM upstream_sessions
WHERE workspace_id = @workspace_id AND id_token_kref <> @keep AND session_id > @after
ORDER BY session_id LIMIT @lim;

-- name: RewrapUpstreamSessionSwap :execrows
UPDATE upstream_sessions SET id_token_wdek = @wdek, id_token_kref = @kref
WHERE workspace_id = @workspace_id AND session_id = @session_id AND id_token_kref = @old_kref
  AND id_token_wdek = @old_wdek;

-- name: RewrapUpstreamSessionsLeft :one
SELECT count(*) FROM upstream_sessions WHERE workspace_id = @workspace_id AND id_token_kref <> @keep;
