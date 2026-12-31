-- Credential locators (29 How a request names its workspace): the workspace of an opaque credential by its public id,
-- never a secret or its hash. Written in the same request as the credential (Identity.AddLocator says when); looked up
-- before the secret is checked, inside the located workspace only.

-- name: InsertCredentialLocator :exec
INSERT INTO credential_locators (kind, public_id, workspace_id, expires_at)
VALUES (@kind, @public_id, @workspace_id, sqlc.narg('expires_at')::timestamptz);

-- name: GetCredentialLocator :one
SELECT * FROM credential_locators WHERE kind = @kind AND public_id = @public_id;

-- name: ListCredentialLocatorIDs :many
SELECT public_id FROM credential_locators WHERE kind = @kind ORDER BY public_id;

-- name: KeepCredentialLocator :exec
UPDATE credential_locators SET expires_at = NULL
WHERE kind = @kind AND public_id = @public_id AND expires_at IS NOT NULL;

-- name: ExpireCredentialLocator :exec
UPDATE credential_locators SET expires_at = @expires_at::timestamptz
WHERE kind = @kind AND public_id = @public_id;

-- name: DeleteCredentialLocator :execrows
DELETE FROM credential_locators WHERE kind = @kind AND public_id = @public_id;

-- name: SweepCredentialLocators :execrows
-- By the database's clock, which dates the chosen end of an access.
DELETE FROM credential_locators
WHERE expires_at IS NOT NULL AND expires_at < clock_timestamp() - make_interval(secs => @spare_s::float8);
