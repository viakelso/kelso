-- +goose Up
-- connections.deleted_at_broker: the broker said that it has no such connection (ChangeOutcome connection_unknown,
-- RecordAnswer.no_connection): it was deleted on the broker's host. A connection's id is never used again, so that also
-- confirms every stop. A record the broker reports from a later place takes it back (a restored store).
ALTER TABLE connections ADD COLUMN deleted_at_broker boolean NOT NULL DEFAULT false;
-- A gateway before 0016 told a broker of a removal only if it was connected just then. What it removed (end_stop 0) gets one
-- stop, which the broker is told of until it confirms. end_stop stays 0, so nothing holds that stop back. A creation the
-- broker refused is removed too, but no broker ever reported a record of it; and a revoked broker is told nothing.
-- FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
ALTER TABLE brokers NO FORCE ROW LEVEL SECURITY;
UPDATE connections c SET stops = c.stops + 1
WHERE c.status = 'removed' AND c.end_stop = 0 AND c.stops_confirmed = c.stops AND c.record_digest IS NOT NULL AND EXISTS (
  SELECT 1 FROM brokers b WHERE b.workspace_id = c.workspace_id AND b.id = c.broker_id AND b.status <> 'revoked');
ALTER TABLE brokers FORCE ROW LEVEL SECURITY;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
