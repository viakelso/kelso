-- +goose Up
-- The locator kind broker_ca (29 How a request names its workspace): a tunnel's workspace is that of the broker CA that
-- verified the client's chain, found by the CA's key id before any workspace is known. The table is in the identity
-- schema.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($sql$
    ALTER TABLE %I.credential_locators
      DROP CONSTRAINT credential_locators_kind_check,
      ADD CONSTRAINT credential_locators_kind_check
        CHECK (kind IN ('refresh_token', 'pat', 'device_code', 'user_code', 'authorization_code', 'join_token', 'invite',
                        'enrol_code', 'app_client', 'oauth_flow', 'broker_ca'))
  $sql$, current_schema() || '_identity');
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
