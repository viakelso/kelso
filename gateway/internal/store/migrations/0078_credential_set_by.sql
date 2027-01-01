-- +goose Up
-- connection_activity.credential_set_by: the user who last signed in or pasted the credential of the connection's default slot
-- through the gateway. NULL when the gateway doesn't know: it was set on the broker's host, or before this column. A renewal by the
-- broker or a check isn't a new sign-in and leaves it as it is.
ALTER TABLE connection_activity ADD COLUMN credential_set_by text CHECK (credential_set_by LIKE 'usr\_%');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
