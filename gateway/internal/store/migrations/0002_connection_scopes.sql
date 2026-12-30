-- +goose Up
-- connections.credential_scopes: the scopes the service granted the default slot's sign-in, as the broker reported them
-- with a sign-in, a check or a renewal. NULL when they aren't known (a pasted token): then no op is held back for its
-- scopes. Empty when the service granted none. The broker and the service decide what a call may do; this only
-- keeps agents from being offered ops that would fail.
ALTER TABLE connections ADD COLUMN credential_scopes text[];
-- connections.scopes_revision: the broker's revision of the credential the scopes belong to (CredentialResult.revision),
-- 0 when none was reported. Scopes of a lower revision never replace them.
ALTER TABLE connections ADD COLUMN scopes_revision bigint NOT NULL DEFAULT 0;
