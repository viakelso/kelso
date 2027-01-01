-- +goose Up
-- For whom people agreed to a connection's credentials, and who withdrew, as the broker last said (40 Where it is decided). The
-- gateway decides by it before it hands out content that it has already, also while the broker isn't connected. A slot without
-- a row refuses nobody and isn't known to hold a credential.
--
--   credential_consents.consents  an appuse.Slot
--   withheld_items.origin         what the value came by, a core.Origin. NULL for a value from before this: it counts as for
--                                 whoever asks, by the connection's own credential
--   broker_consents.run, number    the place of the report they are from: the broker's run and ConsentReport.number. An earlier
--                                 one that comes late changes nothing.
-- broker_consents doesn't refer to brokers, and isn't two columns there: either would lock brokers after connections, which an
-- earlier migration of the same run may hold, and a gateway that still runs locks them the other way round when it stores a report.
CREATE TABLE broker_consents (
  workspace_id text   NOT NULL REFERENCES workspaces (workspace_id),
  broker_id    text   NOT NULL,
  run          bigint NOT NULL,
  number       bigint NOT NULL,
  PRIMARY KEY (workspace_id, broker_id)
);
SELECT kelso_workspace_table('broker_consents');
CREATE TABLE credential_consents (
  workspace_id  text  NOT NULL,
  connection_id text  NOT NULL,
  slot          text  NOT NULL,
  consents      jsonb NOT NULL,
  PRIMARY KEY (workspace_id, connection_id, slot),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('credential_consents');
ALTER TABLE withheld_items ADD COLUMN origin jsonb;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
