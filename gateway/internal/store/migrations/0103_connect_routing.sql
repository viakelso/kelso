-- +goose Up
-- Sign-in availability follows the same report order as credential consent. NULL is unknown, not an empty offer.
ALTER TABLE broker_consents ADD COLUMN sign_ins jsonb;
CREATE INDEX connect_sessions_broker_connection ON connect_sessions
  (workspace_id, (binding ->> 'broker'), (binding ->> 'connection'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
