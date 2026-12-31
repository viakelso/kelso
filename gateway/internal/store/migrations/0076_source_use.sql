-- +goose Up
-- sources.without_agent: for what use the source's reads are (05 The use of a caller): true for the watches of an app or a device
-- of which somebody stated that no AI agent or model is behind it. It is part of the key, so that a service's rule about agents
-- doesn't end somebody else's watch. Without such a rule each source counts as an agent's, like those from before.
ALTER TABLE sources ADD COLUMN without_agent boolean NOT NULL DEFAULT false;
DROP INDEX sources_key;
CREATE UNIQUE INDEX sources_key ON sources (workspace_id, connection_id, kind, args_hash, root_principal_id, consumer, without_agent)
  WHERE status <> 'removed';
ALTER TABLE watches
  DROP CONSTRAINT watches_paused_reason_check,
  ADD CONSTRAINT watches_paused_reason_check CHECK (paused_reason IN ('user', 'policy', 'revoked', 'connection', 'membership', 'source_failing', 'consent', 'stopped', 'reset', 'provider_rule', 'no_room'));

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
