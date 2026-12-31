-- +goose Up
-- oauth_flows.detail says which host the broker couldn't reach and how, for reason endpoint_unreachable (06 OAuth apps:
-- Errors the setup wizard explains): the broker's refusal_detail, which only who began the sign-in reads. NULL otherwise.
ALTER TABLE oauth_flows ADD COLUMN detail text;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
